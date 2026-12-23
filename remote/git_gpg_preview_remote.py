#!/usr/bin/env python3
"""Remote Git OpenPGP signing for hosts that have no key of their own.

Two roles, one file, standard library only:

``serve`` runs on the machine that holds the hardware key (the operator's Mac).
It listens on that machine's Tailscale address, accepts signing requests only
from tailnet nodes the operator allowed, shows the same review window the
local ``git-gpg-preview`` wrapper shows, waits for the hardware touch, and
returns the signature.

``client`` runs on a host such as a Linux dev VM as Git's ``gpg.openpgp.program``.
Signing requests are captured, described from the host's own Git objects, and
sent to the service; everything else (``--verify``, key listing) is handed to
the host's real ``gpg``.

Nothing except real GPG output is ever written to the client's stdout, and the
exact captured payload bytes are the only thing GPG ever signs.
"""
from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

PROGRAM = 'git-gpg-preview-remote'
PROTOCOL_VERSION = 1
DEFAULT_PORT = 24824
# Single source of truth for rejected fixture-style commits; both must match
# FIXTURE_SUBJECTS and FIXTURE_EMAIL_DOMAINS in the git-gpg-preview wrapper.
FIXTURE_SUBJECTS = frozenset('base|fixture|init|initial|initial commit|main|production|seed|work|more|msg|message|x|pr head|mr head'.split('|'))
# Blocked documentation, testing, and local-use domains (RFC 2606, 6761, 6762).
# This fixture heuristic deliberately includes .local, even though legitimate
# identities can use it. A listed domain or any subdomain matches.
FIXTURE_EMAIL_DOMAINS = ('example.com', 'example.net', 'example.org', 'example', 'invalid', 'localhost', 'test', 'local')
TAILNET_V4 = ipaddress.ip_network('100.64.0.0/10')
TAILNET_V6 = ipaddress.ip_network('fd7a:115c:a1e0::/48')
# A rejection is recorded as a marker and then the decision itself. The dialog
# is terminated as soon as GPG exits, possibly between the two, so an answer in
# flight gets this long to land before the outcome is read.
DECISION_GRACE_SECONDS = 2.0

EX_CANCELLED = 1
EX_POLICY = 65
EX_SOFTWARE = 70
MAX_PAYLOAD = 64 * 1024 * 1024
MAX_CONTEXT_TEXT = 4 * 1024 * 1024


class RemoteError(Exception):
    def __init__(self, message: str, status: int = EX_SOFTWARE) -> None:
        super().__init__(message)
        self.status = status


def error(message: str) -> None:
    sys.stderr.write(f'{PROGRAM}: {message}\n')
    sys.stderr.flush()


def config_home() -> Path:
    return Path(os.environ.get('XDG_CONFIG_HOME', str(Path.home() / '.config'))) / 'git-gpg-preview'


def read_kv(path: Path) -> dict[str, str]:
    """The wrapper's ``key=value`` config format; unknown keys are kept."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for line in path.read_text().splitlines():
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        values[key.strip()] = value.strip()
    return values


def write_kv(path: Path, values: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    tmp = Path(tempfile.mkstemp(dir=path.parent, prefix='.config.')[1])
    tmp.write_text(''.join(f'{k}={v}\n' for k, v in values.items()))
    tmp.chmod(0o600)
    tmp.replace(path)


# --- Git's GPG interface ----------------------------------------------------

def is_signing_request(args: list[str]) -> bool:
    verify = signing = False
    for arg in args:
        if arg == '--':
            break
        if arg == '--verify':
            verify = True
        elif arg in ('--sign', '--detach-sign', '--clear-sign', '--clearsign'):
            signing = True
        elif arg.startswith('-') and not arg.startswith('--'):
            if 's' in arg[1:] or 'b' in arg[1:]:
                signing = True
    return signing and not verify


def key_selector(args: list[str]) -> str:
    expect = False
    for arg in args:
        if expect:
            return arg
        if arg in ('-u', '--local-user', '--default-key'):
            expect = True
        elif arg.startswith('--local-user=') or arg.startswith('--default-key='):
            return arg.split('=', 1)[1]
        elif arg.startswith('-') and not arg.startswith('--') and arg.endswith('u'):
            expect = True
    return '(not supplied)'


def validate_signing_args(args: list[str]) -> None:
    """Accept only the argument shapes Git uses to sign; refuse anything that
    could redirect output, change the GnuPG home, or alter the key policy. At most
    one key is named, since GPG signs with every key named. In a bundle of short
    options u must come last: GPG reads -ub as -u b, a key of the request's own
    choosing beside the one the service pins."""
    if not is_signing_request(args):
        raise RemoteError('not a signing request', EX_POLICY)
    expect_value = False
    selectors = 0
    for arg in args:
        if expect_value:
            if arg.startswith('-'):
                raise RemoteError(f'key selector must not be an option: {arg!r}', EX_POLICY)
            expect_value = False
            continue
        if re.fullmatch(r'--status-fd=[0-9]+', arg) or arg in ('--detach-sign', '--sign', '--armor'):
            continue
        if arg == '--status-fd':
            expect_value = True
            continue
        if arg == '--local-user' or re.fullmatch(r'-[bsa]*u', arg):
            selectors += 1
            expect_value = True
        elif arg.startswith('--local-user='):
            selectors += 1
        elif not re.fullmatch(r'-[bsa]+', arg):
            raise RemoteError(f'unsupported gpg argument for remote signing: {arg!r}', EX_POLICY)
        if selectors > 1:
            raise RemoteError(f'more than one key selector for remote signing: {arg!r}', EX_POLICY)
    if expect_value:
        raise RemoteError('key selector missing', EX_POLICY)


def pin_key_selector(args: list[str], fingerprint: str) -> list[str]:
    """Replace the request's key selector with the service fingerprint.
    Refuses a selector that does not name that key."""
    pinned: list[str] = []
    selector = None
    expect = False
    for arg in args:
        if expect:
            selector = arg
            expect = False
            continue
        if arg in ('-u', '--local-user'):
            expect = True
            continue
        if arg.startswith('--local-user='):
            selector = arg.split('=', 1)[1]
            continue
        if re.fullmatch(r'-[bsa]*u', arg):          # -bsau: the u takes the next arg
            pinned.append(arg[:-1] if len(arg) > 2 else '-a')
            if len(arg) == 2:
                pinned.pop()
            expect = True
            continue
        pinned.append(arg)
    if selector is not None:
        wanted = selector.rstrip('!').upper().removeprefix('0X')
        if not wanted or not fingerprint.upper().endswith(wanted):
            raise RemoteError(f'this service signs with {fingerprint}, not the requested key {selector!r}', EX_POLICY)
    return [*pinned, '--local-user', fingerprint]


def sanitize(text: str) -> str:
    return ''.join('?' if (ord(c) < 32 and c not in '\n\t') or ord(c) == 127 else c for c in text)


# Characters that break a line, reorder text or drive a terminal where a fact is
# shown or logged, though sanitize leaves them: the C1 controls U+0080-U+009F, of
# which U+009B is the 8-bit CSI and NSTextView starts a new line at U+0085, as it
# does at U+2028 and U+2029; the rest are bidirectional controls. As the wrapper's
# sanitize_one_line, they become '?'.
ONE_LINE_UNSAFE = frozenset(''.join(map(chr, range(0x80, 0xa0))) + '\u2028\u2029\u061c\u200e\u200f'
                            + ''.join(map(chr, range(0x202a, 0x202f))) + ''.join(map(chr, range(0x2066, 0x206a))))


def one_line(text: str) -> str:
    text = sanitize(text).replace('\n', ' ').replace('\r', ' ').replace('\t', ' ')
    return ''.join('?' if c in ONE_LINE_UNSAFE else c for c in text)


def limited(text: str, limit: int) -> str:
    if len(text) <= limit:
        return sanitize(text)
    return sanitize(text[:limit]) + '\n[truncated in summary; View Details shows the complete report]\n'


def hexdump(data: bytes) -> str:
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        left = ' '.join(f'{b:02x}' for b in chunk[:8])
        right = ' '.join(f'{b:02x}' for b in chunk[8:])
        text = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f'{offset:08x}  {left:<23}  {right:<23}  |{text}|')
    lines.append(f'{len(data):08x}')
    return '\n'.join(lines) + '\n'


def parse_payload(payload: bytes) -> dict:
    """Classify a Git signing payload the way the wrapper does."""
    text = payload.decode('utf-8', 'replace')
    header, _, message = text.partition('\n\n')
    first = header.split('\n', 1)[0]
    info = {'type': 'unknown', 'tree': '', 'parents': [], 'object': '', 'header': header, 'message': message}
    fields = [line.split(' ', 1) for line in header.split('\n') if ' ' in line]
    if first.startswith('tree '):
        info['type'] = 'commit'
        info['tree'] = next((v for k, v in fields if k == 'tree'), '')
        info['parents'] = [v for k, v in fields if k == 'parent']
    elif first.startswith('object ') and any(k == 'tag' for k, _ in fields):
        info['type'] = 'tag'
        info['object'] = next((v for k, v in fields if k == 'object'), '')
    elif first.startswith('certificate version '):
        info['type'] = 'push certificate'
    return info


def fixture_subject(message: str) -> str | None:
    for line in message.splitlines():
        subject = line.strip().lower()
        if not subject:
            continue
        return subject if subject in FIXTURE_SUBJECTS else None
    return None


def fixture_identity(header: str) -> str | None:
    """Match the wrapper's LC_ALL=C awk parser, including malformed identities."""
    for line in header.split('\n'):
        if not line:
            break
        if not re.match(r'^[ \t]*(author|committer)(?:[ \t]|$)', line) or '<' not in line:
            continue
        email, close, _ = line.rpartition('<')[2].partition('>')
        if not close:
            continue
        email = email.strip(' \t').translate(str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz'))
        domain = email.rpartition('@')[2].removesuffix('.')
        if any(domain == d or (len(domain) > len(d) + 1 and domain.endswith('.' + d))
               for d in FIXTURE_EMAIL_DOMAINS):
            return email
    return None


def fixture_reason(info: dict) -> str | None:
    """Why a commit payload looks like it came from a test repository."""
    if info['type'] != 'commit':
        return None
    subject = fixture_subject(info['message'])
    if subject:
        return f"subject '{subject}'"
    email = fixture_identity(info['header'])
    return f"identity '{email}'" if email else None


def spam_subject(payload: bytes) -> bytes:
    """Literal first nonempty commit subject; match the wrapper's C-locale awk."""
    if not payload.startswith(b'tree ') or b'\0' in payload:
        return b''
    for line in payload.partition(b'\n\n')[2].split(b'\n'):
        subject = line.removesuffix(b'\r').strip(b' \t')
        if subject:
            return b'' if any(c < 32 or c == 127 for c in subject) else subject.lower()
    return b''


def read_spam_subjects(path: Path) -> bytes:
    try:
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise OSError('spam subject list must be a regular file')
        return path.read_bytes()
    except FileNotFoundError:
        return b''
    except OSError as exc:
        raise RemoteError(f'cannot read spam subject list: {path}; refusing to sign') from exc


def remember_spam_subject(path: Path, subject: bytes) -> None:
    """Atomic replacement under the shared dialog lock; repeated marks are safe."""
    if not subject:
        raise RemoteError('no usable commit subject to mark as spam')
    previous = read_spam_subjects(path)
    if subject in previous.split(b'\n'):
        return
    fd, name = tempfile.mkstemp(prefix='.spam-subjects.', dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(previous)
            if previous and not previous.endswith(b'\n'):
                stream.write(b'\n')
            stream.write(subject + b'\n')
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def valid_oid(value: str) -> bool:
    return bool(re.fullmatch(r'[0-9a-fA-F]{40}|[0-9a-fA-F]{64}', value))


# --- Tailscale --------------------------------------------------------------

def tailscale_binary() -> str:
    for candidate in ('tailscale', '/Applications/Tailscale.app/Contents/MacOS/Tailscale',
                      '/usr/local/bin/tailscale', '/opt/homebrew/bin/tailscale'):
        found = shutil.which(candidate) if '/' not in candidate else (candidate if os.access(candidate, os.X_OK) else None)
        if found:
            return found
    raise RemoteError('tailscale CLI not found; the signing service only speaks over the tailnet')


def tailscale_json(*args: str) -> dict:
    result = subprocess.run([tailscale_binary(), *args], capture_output=True, text=True, timeout=15)
    if result.returncode:
        raise RemoteError(f'tailscale {" ".join(args)} failed: {result.stderr.strip()}')
    return json.loads(result.stdout)


def tailnet_ip(value: str) -> str | None:
    try:
        ip = ipaddress.ip_address(value.split('/')[0])
    except ValueError:
        return None
    return str(ip) if ip in TAILNET_V4 or ip in TAILNET_V6 else None


def resolve_peer(dns_name: str, port: int) -> tuple[str, int]:
    """Address of the unique online peer with this DNS name, from the local
    daemon's authenticated netmap; never from ordinary DNS."""
    hostname = dns_name.rstrip('.').lower()
    if not hostname.endswith('.ts.net'):
        raise RemoteError('server must be a full Tailscale DNS name ending in .ts.net')
    netmap = tailscale_json('status', '--json')
    if netmap.get('BackendState') != 'Running':
        raise RemoteError('Tailscale is not running on this host')
    peers = [p for p in netmap.get('Peer', {}).values()
             if p.get('DNSName', '').rstrip('.').lower() == hostname]
    if len(peers) != 1 or not peers[0].get('ID'):
        raise RemoteError(f'{hostname} is not a unique Tailscale peer')
    if peers[0].get('Online') is not True:
        raise RemoteError(f'{hostname} is offline; the signing service needs the Mac awake and online')
    for value in peers[0].get('TailscaleIPs', []):
        ip = tailnet_ip(value)
        if ip and ':' not in ip:
            return ip, port
    raise RemoteError(f'{hostname} has no IPv4 Tailscale address')


def self_identity() -> dict:
    netmap = tailscale_json('status', '--json')
    me = netmap.get('Self', {})
    user = netmap.get('User', {}).get(str(me.get('UserID')), {})
    ips = [tailnet_ip(v) for v in me.get('TailscaleIPs', [])]
    return {
        'node': me.get('DNSName', '').rstrip('.').lower(),
        'user_id': str(me.get('UserID', '')),
        'login': user.get('LoginName', ''),
        'ips': [ip for ip in ips if ip],
    }


def whois(ip: str) -> dict:
    data = tailscale_json('whois', '--json', ip)
    node = data.get('Node', {})
    profile = data.get('UserProfile', {})
    return {
        'node': node.get('Name', '').rstrip('.').lower(),
        'user_id': str(node.get('User', '')),
        'login': profile.get('LoginName', ''),
    }


# --- serve ------------------------------------------------------------------

def secret_key_blocks(real_gpg: str, selector: str = '') -> list[list[str]]:
    """Fingerprints of each secret key gpg lists: the primary, then its subkeys."""
    listing = subprocess.run([real_gpg, '--batch', '--with-colons', '--list-secret-keys', *([selector] if selector else [])],
                             stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    blocks: list[list[str]] = []
    for line in listing.stdout.splitlines():
        fields = line.split(':')
        if fields[0] == 'sec':
            blocks.append([])
        elif fields[0] == 'fpr' and blocks and len(fields) > 9:
            blocks[-1].append(fields[9].upper())
    return [block for block in blocks if block]


def resolve_signing_key(real_gpg: str, configured: str = '') -> tuple[str, str]:
    """The fingerprint of the one key the service signs with, and what named it.

    A configured selector wins, then Git's global ``user.signingkey`` (the key
    the operator's own commits carry), then a GnuPG home's only secret key.
    Several secret keys with nothing naming one is refused: the order gpg
    lists them in says nothing about which one the operator signs with.
    A trailing ``!`` is dropped; hosts are handed a plain fingerprint.
    """
    selector, source = configured.strip(), 'signing_key'
    if not selector:
        try:
            git_key = subprocess.run(['git', 'config', '--global', '--get', 'user.signingkey'],
                                     stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
            selector = git_key.stdout.strip() if git_key.returncode == 0 else ''
        except (OSError, subprocess.TimeoutExpired):
            selector = ''
        source = "Git's global user.signingkey"
    if selector:
        wanted = selector.rstrip('!')
        blocks = secret_key_blocks(real_gpg, wanted)
        if len(blocks) != 1:
            found = 'no' if not blocks else 'more than one'
            raise RemoteError(f'{source} {selector!r} names {found} secret key in this GnuPG home; '
                              'set signing_key in the serve config to a full fingerprint (serve-install --signing-key FPR)')
        hexed = wanted.upper().removeprefix('0X')
        if re.fullmatch(r'[0-9A-F]{8,}', hexed):
            # A subkey named by id or fingerprint stays that subkey.
            exact = [fpr for fpr in blocks[0] if fpr.endswith(hexed)]
            if exact:
                return exact[0], source
        return blocks[0][0], source
    blocks = secret_key_blocks(real_gpg)
    if not blocks:
        raise RemoteError('no secret key to sign with; add one to this GnuPG home')
    if len(blocks) > 1:
        raise RemoteError(f'{len(blocks)} secret keys in this GnuPG home and nothing says which one signs '
                          f'({", ".join(block[0] for block in blocks)}); set signing_key in the serve config '
                          "(serve-install --signing-key FPR) or Git's global user.signingkey")
    return blocks[0][0], 'the only secret key'


# --- touch policy -------------------------------------------------------------

# A YubiKey's touch policy for a key slot is the first byte of that slot's UIF
# data object, which scdaemon reports escaped: "%01+" is on.
TOUCH_POLICIES = ('off', 'on', 'fixed', 'cached', 'cached-fixed')
# Must match touch_policy_notice in the git-gpg-preview wrapper. On already asks
# for a touch on every signature, and fixed and cached-fixed cannot be changed
# without replacing the key, so they get no notice. Two lines of at most 80
# characters, the policy and then the command, so both fit the width of the
# preview's facts pane, which does not wrap.
# Shown with the Sign button when the policy could not be read.
UNKNOWN_TOUCH_NOTICE = 'Touch policy unknown: Sign to continue'
# Cached-fixed gets no notice of its own (it cannot be changed), only this with
# the Sign button. Must match the wrapper.
CACHED_FIXED_TOUCH_NOTICE = 'Touch policy cached-fixed: one touch signs for 15 seconds; Sign is required.'
# Certificate kind mixed, where GPG could sign with a key other than the one in
# the card's signature slot, gets only this with the Sign button, whatever the
# card's policy: no change to that policy could remove the need for Sign. Must
# match the wrapper.
OTHER_KEY_NOTICE = 'GPG could sign with more than one key: Sign to continue'
# Only on and fixed make every signature wait for its own touch, so only they
# keep the touch as the gate, and only with certificate kind card, where the key
# whose policy was read is the only one GPG could sign with: GnuPG 2.3 and later
# may sign with a software key whose passphrase is cached, with no touch at all,
# and a key on another card signs under that card's own policy. Cached lets one
# touch sign whatever follows for 15 seconds, including touches made outside this
# service; off needs no touch; a policy that could not be read may be either. All
# of those need Sign.
TOUCHED_POLICIES = ('on', 'fixed')


def sign_budget(sign_timeout: float) -> tuple[float, float]:
    """(reserve, least) for a request with SIGN_TIMEOUT seconds. GPG keeps the
    reserve for pinentry and a touch: a minute, the time to type a PIN, find
    the key and touch it, or a third of a longer timeout, but never more than
    half. A request whose preview asks for Sign needs at least the reserve plus
    a short read of the preview (10 seconds, a quarter of a short timeout); one
    whose key's touch is the gate, only the reserve. Less is refused as busy."""
    reserve = min(max(60, sign_timeout // 3), sign_timeout / 2)
    return reserve, reserve + min(10, sign_timeout / 4)
TOUCH_NOTICES = {
    'off': 'Touch policy is off: this key signs with no touch.\n'
           'To require one, run: ykman openpgp keys set-touch sig on',
    'cached': 'Touch policy is cached: one touch signs for 15 seconds, so Sign is required.\n'
              'To require a touch for every signature, run: ykman openpgp keys set-touch sig on',
}


def selected_signing_key(listing: str, now: float) -> str:
    """The wrapper's selected_signing_key for a selector without a trailing !,
    from a --with-colons secret key listing: '<fingerprint> <kind> <certificate
    kind>' for the first certificate that can sign, using its newest usable
    signing subkey, or its primary key when no subkey can sign. A key's kind is
    card or software; the certificate kind is about every key GPG could pick, in
    every certificate listed: in each, its usable signing subkeys, or its primary
    key only when no subkey can sign. It is card when that is one key, on a card,
    mixed when there are several and any is on a card, software when none is.
    Empty when no key can sign, or when a usable subkey of the first that can is from the
    future. The service has no use for the wrapper's ! rule: it never hands GPG
    a !, so GPG may sign with any of those keys."""
    certificates: list[list[dict]] = []
    key = None
    for line in listing.splitlines():
        fields = line.split(':')
        if fields[0] in ('sec', 'ssb'):
            if fields[0] == 'sec' or not certificates:
                certificates.append([])
            fields += [''] * (15 - len(fields))
            key = {'valid': fields[1], 'created': fields[5], 'caps': fields[11], 'token': fields[14], 'fpr': '-'}
            certificates[-1].append(key)
            continue
        if fields[0] == 'fpr' and key is not None and len(fields) > 9:
            key['fpr'] = fields[9].upper()
        key = None

    def usable(k: dict) -> bool:
        return k['valid'] not in ('e', 'r', 'i') and 's' in k['caps'] and k['token'] != '#'

    def created(k: dict) -> int:
        return int(k['created']) if k['created'].isdigit() else 0

    def kind(k: dict) -> str:
        return 'software' if k['token'] in ('', '+') else 'card'

    pick, on_card, fingerprints = None, False, set()
    for keys in certificates:
        best, unclear = None, False
        for k in keys[1:]:
            if not usable(k):
                continue
            # GPG skips a subkey from the future unless ignore-valid-from is set.
            unclear = unclear or created(k) > now
            if best is None or created(k) > created(best):
                best = k
        if best is None and usable(keys[0]):
            best = keys[0]
        if best is None:
            continue
        candidates = [k for k in keys[1:] if usable(k)] or [best]
        fingerprints.update(k['fpr'] for k in candidates)
        on_card = on_card or any(kind(k) == 'card' for k in candidates)
        if pick is None:
            pick = '' if unclear else f"{best['fpr']} {kind(best)}"
    if not pick:
        return ''
    return f"{pick} {('card' if len(fingerprints) == 1 else 'mixed') if on_card else 'software'}"


def gpg_connect_agent(real_gpg: str) -> str:
    """gpg-connect-agent from real GPG's installation, found as the wrapper
    finds it: beside real GPG, or beside the file a symbolic link leads to."""
    path = Path(real_gpg)
    for _ in range(41):
        candidate = path.parent / 'gpg-connect-agent'
        if os.access(candidate, os.X_OK):
            return str(candidate)
        try:
            target = Path(os.readlink(path))
        except OSError:   # not a link, or one that cannot be read
            return ''
        path = target if target.is_absolute() else path.parent / target
    return ''


def card_touch_policy(agent: str, key_fpr: str, timeout: float = 10) -> str:
    """The touch policy of KEY_FPR when it is the signature key of the card in
    the reader, asked through gpg-agent because scdaemon holds the card; empty
    when that cannot be told. ykman would kill scdaemon to reach the card.
    SERIALNO selects the card's OpenPGP application, as gpg does. As in the
    wrapper's card_touch_policy, the policy comes from a raw GET DATA for DO D6
    (SCD APDU), never from GETATTR UIF-1, which scdaemon answers from a cache
    that can predate a change made with ykman. Empty too when scdaemon lists more
    than one card (GETINFO card_list, GnuPG 2.3 and later; an older one refuses
    the command, and nothing changes): the same key may be on both, and GPG may
    sign on the other one, under its policy."""
    if timeout <= 0:
        return ''
    try:
        result = subprocess.run([agent, '--hex', 'SCD SERIALNO openpgp', 'SCD GETATTR KEY-FPR', 'SCD APDU 00CA00D600',
                                 'SCD GETINFO card_list', '/bye'],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return ''
    if result.returncode:
        return ''
    card = reply = ''
    cards = 0
    for line in result.stdout.decode('ascii', 'replace').splitlines():
        fields = line.split()
        if fields[:3] == ['S', 'KEY-FPR', '1'] and len(fields) > 3:
            card = fields[3].upper()
        elif fields[:1] == ['D[0000]']:
            reply = ' '.join(fields[1:5])
        elif reply and fields[:2] == ['S', 'SERIALNO']:   # after the reply, only from card_list
            cards += 1
    # The policy byte, 0x20, and the status word 90 00.
    match = re.fullmatch(r'0([0-4]) [0-9A-F]{2} 90 00', reply)
    return TOUCH_POLICIES[int(match.group(1))] if match and card == key_fpr and cards <= 1 else ''


# The longest sign_timeout_seconds: an hour, far below threading.TIMEOUT_MAX.
MAX_SIGN_TIMEOUT = 3600


class ServeConfig:
    def __init__(self, base: Path) -> None:
        self.spam_file = base / 'spam-subjects'
        wrapper = read_kv(base / 'config')
        own = read_kv(base / 'serve')
        self.real_gpg = own.get('real_gpg') or wrapper.get('real_gpg', '')
        self.ui_helper = own.get('ui_helper') or wrapper.get('ui_helper', '')
        self.lock_root = own.get('lock_root') or wrapper.get('lock_root') or str(Path.home() / 'Library/Caches/git-gpg-preview')
        self.audit_log = own.get('audit_log') or wrapper.get('audit_log', '')
        self.dialog_runner = own.get('dialog_runner', '')
        self.allow_nodes = {n.strip().rstrip('.').lower() for n in own.get('allow_nodes', '').split(',') if n.strip()}
        # Fleet rule: delegated workers run on minidev* hosts, so those nodes
        # may ask for signatures without per-host allowlisting. Every request
        # still needs the operator's touch.
        prefixes = own.get('allow_node_prefixes', 'minidev')
        self.allow_node_prefixes = tuple(x.strip().lower() for x in prefixes.split(',') if x.strip())
        self.port = int(own.get('port') or DEFAULT_PORT)
        self.bind = own.get('bind', '')
        try:
            self.sign_timeout = float(own.get('sign_timeout_seconds') or 120)
        except ValueError:
            self.sign_timeout = math.nan
        self.signing_key = own.get('signing_key', '')
        if not self.real_gpg.startswith('/') or not os.access(self.real_gpg, os.X_OK):
            raise RemoteError('real_gpg must name an executable absolute path (run git-gpg-preview install first)')
        if not self.dialog_runner and (not self.ui_helper.startswith('/') or not Path(self.ui_helper).is_file()):
            raise RemoteError('ui_helper must name the installed dialog (run git-gpg-preview install first)')
        # Every deadline and the wait for the lock count from it: nan or inf
        # would leave them unbounded, and a wait above threading.TIMEOUT_MAX
        # raises OverflowError on every request.
        if not 0 < self.sign_timeout <= MAX_SIGN_TIMEOUT:
            raise RemoteError('sign_timeout_seconds must be a positive, finite number of seconds, '
                              f'at most {MAX_SIGN_TIMEOUT}')


def read_decision(path: Path) -> str:
    """The preview's answer, as the wrapper's read_decision reads it: only the
    exact bytes b'sign', b'cancel' or b'spam' count, with no stripping, no case
    folding and nothing dropped. Anything else is 'invalid'; an empty or
    unreadable file is no answer yet, ''."""
    try:
        data = path.read_bytes()
    except OSError:
        return ''
    if data in (b'sign', b'cancel', b'spam'):
        return data.decode()
    return 'invalid' if data else ''


class DialogLock:
    """The wrapper's `shlock -p $$ -f dialog.lock` protocol, in Python.

    The lock file holds the owner's pid; it is free when absent or when that
    pid is dead. Sharing the protocol (not just the path) with the local
    wrapper is what guarantees that a local `git commit` and a remote request
    are never both waiting on the one hardware touch at the same time.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self.held = False

    @staticmethod
    def _alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except (ProcessLookupError, OverflowError):
            return False                  # dead, or no pid at all: too large for the system
        except PermissionError:
            return True
        return True

    @staticmethod
    def _owner(path: Path) -> int:
        """The pid in a lock file. 0 for an empty or malformed file, and
        for a number of zero or below, as shlock has it: no acquirer writes
        one, so nobody owns it. A file that cannot be read says nothing
        about its owner, and that OSError is the caller's."""
        try:
            return max(int(path.read_text().strip() or '0'), 0)
        except ValueError:
            return 0

    def acquire(self, deadline: float | None = None) -> bool:
        """Waits for the lock, until DEADLINE (time.monotonic()) when given:
        False once that has passed, even if the lock is free by then. Where
        the wait was for a lock file that cannot be read, RemoteError, which
        names the file: "busy" would hide what has to be put right."""
        # The pid is written to a private file first and linked onto the lock
        # path: link() is atomic and fails if the lock exists, so the lock
        # file is never seen empty. A stale lock is removed by _remove_stale.
        pid = os.getpid()
        mine = self.path.with_name(f'{self.path.name}.{pid}.{os.urandom(4).hex()}')
        mine.write_text(str(pid))
        mine.chmod(0o600)
        unreadable = None
        try:
            while True:
                if deadline is not None and time.monotonic() >= deadline:
                    if unreadable is not None:
                        reason = ('a symbolic link to nothing' if isinstance(unreadable, FileNotFoundError)
                                  else unreadable.strerror or unreadable)
                        raise RemoteError(f'cannot read the dialog lock {self.path} ({reason}), '
                                          f'so its owner is unknown; refusing to sign')
                    return False
                try:
                    os.link(mine, self.path)
                except FileExistsError:
                    pass
                else:
                    self.held = True
                    return True
                try:
                    owner = self._owner(self.path)
                    unreadable = None
                except OSError as exc:
                    if isinstance(exc, FileNotFoundError) and not self.path.is_symlink():
                        continue              # released meanwhile: link again
                    # Unreadable is not stale, and a symbolic link to nothing
                    # is not gone, as shlock has it too: wait.
                    unreadable = exc
                    time.sleep(0.2)
                    continue
                if owner and self._alive(owner):
                    time.sleep(0.2)
                    continue
                if not self._remove_stale(pid):
                    time.sleep(0.2)
        finally:
            mine.unlink(missing_ok=True)

    def _remove_stale(self, pid: int) -> bool:
        """Removes the lock file if its owner is dead, and only then. False
        when there is something to wait for, another acquirer's recovery or a
        file that cannot be read: the caller sleeps and comes back.

        The caller's read of the owner is old by the time it acts on it:
        another acquirer may have removed that stale file and linked its own,
        live one. Moving a live lock aside to look at it leaves the path free
        for a third acquirer, and that is two holders. So one acquirer at a
        time recovers, under flock() on the lock's directory (nothing to leave
        behind, and the kernel drops it if we die), and it reads the owner
        again there: no other acquirer of this class can remove a file read
        as stale under the flock, since its owner is dead and every other
        recovery here is refused the flock. The flock is tried, never waited
        for: an acquirer stopped in its recovery must not hold another past
        its deadline. Where the system refuses the flock itself, nobody is
        admitted: RemoteError.

        The wrapper's shlock is not held off by any of this: it knows nothing
        of the flock. Apple's published shlock removes a stale lock in steps.
        It reads the owner, leaves a file with a second link alone, links a
        second name of its own to the file, checks that the path is still
        that file with exactly that one extra link, and unlinks the path. If
        we recover the stale lock and link our own between that check and
        that unlink, shlock unlinks our live lock and links its own: two
        holders. It takes a stale lock, a local wrapper and this service in
        the same instant. Two shlocks are kept apart because each sees the
        other's extra link. shlock does not see us, since our rename adds no
        link, and we do not look for its link. Making shlock's own check
        here, in place of the rename, is how this is closed from the
        service's side. It is not done here."""
        try:
            fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        except OSError as exc:
            raise self._refused(exc) from exc
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return False
            except OSError as exc:
                raise self._refused(exc) from exc
            try:
                owner = self._owner(self.path)
            except FileNotFoundError:
                return True               # released meanwhile: the caller links again
            except OSError:
                return False              # unreadable now: not ours to remove
            if owner and self._alive(owner):
                return True               # taken over meanwhile, by a live owner
            claim = self.path.with_name(f'{self.path.name}.stale.{pid}.{os.urandom(4).hex()}')
            try:
                os.rename(self.path, claim)
            except FileNotFoundError:
                return True
            try:
                still = self._owner(claim)
            except OSError:
                still = None              # unreadable now: no longer ours to judge
            if still is None or (still and self._alive(still) and still != owner):
                # Only shlock, which does not take the flock, can have put a
                # live owner here since the read above. It is given back,
                # and so is a file that can no longer be read: with a link,
                # which never overwrites. The path was free while we held
                # the file, and a lock linked there since is live and stands.
                try:
                    os.link(claim, self.path)
                except OSError:
                    pass
                claim.unlink(missing_ok=True)
                return still is not None  # an unreadable file is waited for
            claim.unlink(missing_ok=True)
            return True
        finally:
            os.close(fd)                  # and with it the flock

    def _refused(self, exc: OSError) -> RemoteError:
        return RemoteError(f'cannot lock {self.path.parent} to recover the stale dialog lock '
                           f'{self.path.name}: {exc.strerror or exc}; refusing to sign')

    def release(self) -> None:
        if not self.held:
            return
        try:
            if self.path.read_text().strip() == str(os.getpid()):
                self.path.unlink()
        except OSError:
            pass
        self.held = False

    def __enter__(self):
        if not self.held:
            self.acquire()
        return self

    def __exit__(self, *exc):
        self.release()


class Service:
    """One signing request at a time, behind the same dialog lock as the wrapper."""

    def __init__(self, config: ServeConfig, me: dict) -> None:
        self.config = config
        self.me = me
        self.lock = threading.Lock()
        self.allowed_logins = {me['login']} if me.get('login') else set()
        self._fingerprint = ''
        self.key_source = ''

    # -- authorization
    def authorize(self, peer_ip: str) -> dict:
        if tailnet_ip(peer_ip) is None and self.config.bind == '':
            raise RemoteError(f'peer {peer_ip} is not a tailnet address', 403)
        who = whois(peer_ip)
        if who['node'] in self.config.allow_nodes:
            return who
        if who['node'] and who['node'].startswith(self.config.allow_node_prefixes):
            return who
        if who['user_id'] and who['user_id'] == self.me.get('user_id'):
            return who
        raise RemoteError(f'peer {who["node"] or peer_ip} is not allowed to request signatures', 403)

    # -- identity
    def service_fingerprint(self) -> str:
        """The one key this service signs with (see resolve_signing_key),
        resolved once and cached. Requests may not choose another."""
        if not self._fingerprint:
            self._fingerprint, self.key_source = resolve_signing_key(self.config.real_gpg, self.config.signing_key)
        return self._fingerprint

    def identity(self) -> dict:
        gpg = self.config.real_gpg
        fingerprint = self.service_fingerprint()
        if not fingerprint:
            raise RemoteError('no secret key available to advertise', 503)
        export = subprocess.run([gpg, '--batch', '--armor', '--export', fingerprint],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        if export.returncode or 'BEGIN PGP PUBLIC KEY BLOCK' not in export.stdout:
            raise RemoteError('could not export the signing public key', 503)
        uid = subprocess.run([gpg, '--batch', '--with-colons', '--list-keys', fingerprint],
                             stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30).stdout
        uids = [line.split(':')[9] for line in uid.splitlines() if line.startswith('uid:')]
        return {'version': PROTOCOL_VERSION, 'node': self.me['node'], 'login': self.me['login'],
                'fingerprint': fingerprint, 'uids': uids, 'public_key': export.stdout}

    # -- audit
    def audit(self, decision: str, repo: str, kind: str, digest: str, peer: str) -> None:
        log = self.config.audit_log
        if not log:
            return
        path = Path(log)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.parent.chmod(0o700)
        with path.open('a') as f:
            path.chmod(0o600)
            stamp = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
            f.write(f'{stamp}\trepository={one_line(repo)}\ttype={kind}\tpayload_sha256={digest}'
                    f'\tpeer={one_line(peer)}\tcaller=remote\tdecision={decision}\n')

    # -- the review + sign flow
    def _spam_rejection(self, payload, info, digest, repo, peer):
        subject = spam_subject(payload)
        if subject and subject in read_spam_subjects(self.config.spam_file).split(b'\n'):
            self.audit('spam-reject', repo, info['type'], digest, peer)
            return {'status': EX_POLICY, 'decision': 'spam-reject', 'stdout': '',
                    'stderr': f'git-gpg-preview: subject marked as spam; remove its line from '
                              f'{self.config.spam_file} on the signing Mac to allow it again\n'}
        return None

    def _mark_spam(self, paths, info, digest, repo, peer):
        try:
            remember_spam_subject(self.config.spam_file, spam_subject(paths['payload'].read_bytes()))
        except (OSError, RemoteError):
            self.audit('spam-save-error', repo, info['type'], digest, peer)
            return {'status': EX_SOFTWARE, 'decision': 'spam-save-error', 'stdout': '',
                    'stderr': f'git-gpg-preview: signing cancelled, but could not save spam subject '
                              f'to {self.config.spam_file}\n'}
        self.audit('spam-mark', repo, info['type'], digest, peer)
        return {'status': EX_CANCELLED, 'decision': 'spam-mark', 'stdout': '',
                'stderr': f'git-gpg-preview: signing cancelled; subject marked as spam '
                          f'(edit {self.config.spam_file} on the signing Mac to undo)\n'}

    def sign(self, request: dict, who: dict) -> dict:
        # Everything from here counts against sign_timeout_seconds, waiting
        # behind other requests included: the client's own, longer timeout
        # relies on it, and a preview must never open after the client is gone.
        started = time.monotonic()
        args = request.get('args')
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise RemoteError('args must be a list of strings', 400)
        validate_signing_args(args)
        try:
            payload = base64.b64decode(request.get('payload', ''), validate=True)
        except (ValueError, TypeError) as exc:
            raise RemoteError('payload must be base64', 400) from exc
        if not payload or len(payload) > MAX_PAYLOAD:
            raise RemoteError('payload is empty or too large', 400)
        context = request.get('context') or {}
        if not isinstance(context, dict):
            raise RemoteError('context must be an object', 400)
        for key in ('diffstat', 'full_diff', 'repository', 'branch'):
            value = context.get(key, '')
            if not isinstance(value, str) or len(value) > MAX_CONTEXT_TEXT:
                raise RemoteError(f'context.{key} must be a bounded string', 400)

        # The requester never chooses the key. Its selector must name the
        # service's key (suffix of the fingerprint, `!` and 0x allowed), and gpg
        # is invoked with that fingerprint explicitly, so a peer cannot steer
        # signing to another secret key in this GnuPG home, such as a software
        # key with a cached passphrase that would complete without a touch.
        fingerprint = self.service_fingerprint()
        if not fingerprint:
            raise RemoteError('no signing key configured on the service', 503)
        args = pin_key_selector(args, fingerprint)
        info = parse_payload(payload)
        digest = hashlib.sha256(payload).hexdigest()
        repo = context.get('repository', '(unknown repository)')
        peer = f"{who['node'] or '?'} ({who['login'] or 'no login'})"
        spam = self._spam_rejection(payload, info, digest, repo, peer)
        if spam:
            return spam
        rejected = fixture_reason(info)
        if rejected:
            self.audit('policy-reject', repo, info['type'], digest, peer)
            return {'status': EX_POLICY, 'decision': 'policy-reject', 'stdout': '',
                    'stderr': f"git-gpg-preview: refusing to sign fixture-style commit {one_line(rejected)}\n"}

        summary = self._summary(info, args, payload, digest, context, peer)
        details = self._details(info, args, payload, digest, context, peer)
        if not self.lock.acquire(timeout=max(0.0, started + self.config.sign_timeout - time.monotonic())):
            return self._busy(info, digest, repo, peer)
        try:
            return self._review_and_sign(args, payload, info, digest, repo, peer, summary, details, started)
        finally:
            self.lock.release()

    def _busy(self, info, digest, repo, peer) -> dict:
        """Waiting (behind another request, or for a slow key) left this one
        too little of its time to show a preview and still sign."""
        self.audit('busy', repo, info['type'], digest, peer)
        return {'status': EX_SOFTWARE, 'decision': 'busy', 'stdout': '',
                'stderr': f'git-gpg-preview: the signing Mac was busy for most of {int(self.config.sign_timeout)}s, '
                          f'leaving too little to review and sign; refusing to sign\n'}

    def _summary(self, info, args, payload, digest, context, peer) -> str:
        # dialog.jxa splits the preview at the Message: line, so every line
        # above it must stay a single sanitized line.
        return (f"Request type: {info['type']}\n"
                f"Requested by: {one_line(peer)}\n"
                f"Branch: {one_line(context.get('branch', '(unknown)'))}\n"
                f"Signing key: {one_line(key_selector(args))}\n"
                f"Exact payload: {len(payload)} bytes\n"
                f"SHA-256: {digest}\n\nMessage:\n{limited(info['message'], 4000)}")

    def _details(self, info, args, payload, digest, context, peer) -> str:
        out = ['GIT OPENPGP SIGNING REVIEW — FULL DETAILS (REMOTE REQUEST)\n',
               f"Request type: {info['type']}",
               f"Requested by tailnet node: {one_line(peer)}",
               f"Repository/worktree on that host: {one_line(context.get('repository', '(unknown)'))}",
               f"Branch: {one_line(context.get('branch', '(unknown)'))}",
               f"Signing-key selector: {one_line(key_selector(args))}",
               f"Exact payload: {len(payload)} bytes",
               f"Exact payload SHA-256: {digest}"]
        if info['tree']:
            out.append(f"Tree: {info['tree']}")
            out.append('Parents: (initial commit; none)' if not info['parents']
                       else 'Parents/objects:\n' + ''.join(f'  {p}\n' for p in info['parents']).rstrip('\n'))
        elif info['object']:
            out.append(f"Target object: {info['object']}")
        out.append('\nEXACT vs. DERIVED\nGPG will receive only the exact captured payload identified above.\n'
                   'The message and payload sections below are taken from those bytes on this machine.\n'
                   'The diffstat and diff were DERIVED ON THE REQUESTING HOST from its Git objects and are a\n'
                   'review aid only; the signed tree hash, not the rendered diff, is authoritative.')
        out.append('\nCOMMIT/TAG MESSAGE OR PAYLOAD BODY\n' + limited(info['message'], 4000))
        if info['type'] == 'commit':
            out.append('\n\nDERIVED CHANGED-FILE SUMMARY / DIFFSTAT (from requesting host)\n'
                       + limited(context.get('diffstat', '(not supplied)'), 12000))
        out.append('\n\n' + '=' * 60 + '\nEXACT SIGNED PAYLOAD — VERBATIM BYTES BETWEEN MARKERS\n'
                   'Only these captured bytes are passed to GPG.\n' + '=' * 60)
        out.append(sanitize(payload.decode('utf-8', 'replace')))
        out.append('=' * 60 + '\nEND EXACT SIGNED PAYLOAD\n' + '=' * 60 + '\n')
        out.append('BYTE-PRESERVING HEX VIEW OF EXACT PAYLOAD\n\n' + hexdump(payload))
        if info['type'] == 'commit':
            out.append('\n' + '=' * 60 + '\nDERIVED FULL DIFF — REVIEW AID FROM REQUESTING HOST, NOT LITERAL GPG INPUT\n'
                       + '=' * 60 + '\n' + sanitize(context.get('full_diff', '(not supplied)')))
        return '\n'.join(out) + '\n'

    def _review_and_sign(self, args, payload, info, digest, repo, peer, summary, details, started) -> dict:
        config = self.config
        lock_root = Path(config.lock_root)
        lock_root.mkdir(parents=True, exist_ok=True)
        lock_root.chmod(0o700)
        with tempfile.TemporaryDirectory(prefix='git-gpg-preview-remote.') as tmp_name:
            tmp = Path(tmp_name)
            tmp.chmod(0o700)
            paths = {name: tmp / name for name in ('payload', 'summary.txt', 'details.txt', 'decision', 'ready')}
            paths['payload'].write_bytes(payload)
            paths['summary.txt'].write_text(summary)
            paths['details.txt'].write_text(details)
            paths['decision'].write_text('')
            for p in ('payload', 'summary.txt', 'details.txt', 'decision'):
                paths[p].chmod(0o600)

            lock = DialogLock(lock_root / 'dialog.lock')
            if not lock.acquire(started + config.sign_timeout):
                return self._busy(info, digest, repo, peer)
            with lock:
                # Includes marks made by a local wrapper while we were queued.
                spam = self._spam_rejection(payload, info, digest, repo, peer)
                if spam:
                    return spam
                # Read under the lock, as the wrapper does: the card is busy
                # while another request waits for its touch.
                policy, certificate_kind = self._touch_policy(started)
                # Whether GPG waits for Sign follows the policy read and the
                # certificate kind, never the notice files or whether a notice
                # text exists.
                require_sign = policy not in TOUCHED_POLICIES or certificate_kind != 'card'
                # GPG needs its reserve for the PIN and a touch, and a preview
                # that asks for Sign a short read as well: a request with less
                # left shows nothing and starts no GPG.
                reserve, least = sign_budget(config.sign_timeout)
                if started + config.sign_timeout - time.monotonic() < (least if require_sign else reserve):
                    return self._busy(info, digest, repo, peer)
                # Kind mixed needs Sign whatever the policy, so it says that
                # rather than how to change the policy.
                mixed = certificate_kind == 'mixed'
                notice = '' if mixed else TOUCH_NOTICES.get(policy, '')
                notes = []
                if notice:
                    notes.append(notice.replace('\n', ' '))
                    if not self._add_touch_notice(paths, notice, summary, details):
                        error('could not add the touch policy notice to the preview or its details')
                        notes.append('could not add the touch policy notice to the preview or its details')
                sign_notice = notice or (OTHER_KEY_NOTICE if mixed
                                         else CACHED_FIXED_TOUCH_NOTICE if policy == 'cached-fixed'
                                         else UNKNOWN_TOUCH_NOTICE)
                result = self._run_dialog_and_gpg(args, paths, info, digest, repo, peer, started,
                                                  require_sign=require_sign, sign_notice=sign_notice,
                                                  policy=policy or 'unknown', certificate_kind=certificate_kind)
                result['stderr'] = ''.join(f'git-gpg-preview: note from the signing Mac: {note}\n' for note in notes) + result['stderr']
                return result

    @staticmethod
    def _add_touch_notice(paths, notice, summary, details) -> bool:
        """Puts NOTICE above the preview's summary and its details: both or
        neither, so the two never disagree. Advisory: whatever cannot be
        written is put back as it was, and the caller signs without it."""
        try:
            paths['summary.txt'].write_text(f'{notice}\n\n{summary}')
            paths['details.txt'].write_text(f'{notice}\n\n{details}')
            return True
        except OSError:
            for name, text in (('summary.txt', summary), ('details.txt', details)):
                try:
                    paths[name].write_text(text)
                except OSError:
                    pass
            return False

    def _touch_policy(self, started: float) -> tuple[str, str]:
        """The touch policy of the key this service signs with, which is GPG's
        pick for --local-user FINGERPRINT, empty when it cannot be told, and
        the certificate kind of what GPG may sign with: 'card' when that is one
        key, on a card, 'mixed' when there are several and any is on a card,
        'software' when none is, or '' when it was not looked up.
        Both lookups share one deadline: 10 seconds from now, since they hold
        the dialog lock, and within the request's own."""
        deadline = min(time.monotonic() + 10, started + self.config.sign_timeout)
        if deadline <= time.monotonic():
            return '', ''
        agent = gpg_connect_agent(self.config.real_gpg)
        if not agent:
            return '', ''
        try:
            listing = subprocess.run([self.config.real_gpg, '--batch', '--with-colons', '--list-secret-keys', '--',
                                      self.service_fingerprint()],
                                     stdin=subprocess.DEVNULL, capture_output=True, timeout=deadline - time.monotonic())
        except (OSError, subprocess.TimeoutExpired):
            return '', ''
        if listing.returncode:
            return '', ''
        key = selected_signing_key(listing.stdout.decode('utf-8', 'replace'), time.time())
        fingerprint, kind, certificate = key.split() if key else ('', '', '')
        if kind != 'card':
            return '', certificate
        return card_touch_policy(agent, fingerprint, deadline - time.monotonic()), certificate

    def _await_sign_click(self, dialog, stop, paths, info, digest, repo, peer, started, policy,
                          certificate_kind) -> dict | None:
        """The wrapper's await_sign_click: waits for the preview to close, until
        the request's time less GPG's reserve for a touch or the PIN. None after
        Sign; otherwise the refusal to return, since GPG has not started and
        nothing can be signed."""
        reserve = sign_budget(self.config.sign_timeout)[0]
        while dialog.poll() is None and time.monotonic() - started <= self.config.sign_timeout - reserve:
            time.sleep(0.1)
        if dialog.poll() is None:
            # No answer in time: whatever the preview wrote or writes is ignored.
            stop(dialog)
            decision = 'timeout'
        else:
            # The preview closed while there was time, so its answer counts.
            decision = read_decision(paths['decision'])
        if decision == 'sign' and not self._deciding_marker(paths).exists():
            return None
        reason = ('GPG could sign with more than one key' if certificate_kind == 'mixed'
                  else f'touch policy is {policy}')
        refusal = f'git-gpg-preview: not signed: {reason} and Sign was not clicked\n'
        if decision == 'spam':
            result = self._mark_spam(paths, info, digest, repo, peer)
            return {**result, 'stderr': refusal + result['stderr']}
        if decision == 'cancel':
            self.audit('cancel', repo, info['type'], digest, peer)
            return {'status': EX_CANCELLED, 'decision': 'cancel', 'stdout': '',
                    'stderr': refusal + 'git-gpg-preview: signing cancelled by operator\n'}
        self.audit('sign-not-clicked', repo, info['type'], digest, peer)
        return {'status': EX_SOFTWARE, 'decision': 'sign-not-clicked', 'stdout': '', 'stderr': refusal}

    @staticmethod
    def _deciding_marker(paths):
        decision = paths['decision']
        return decision.with_name(decision.name + '.deciding')

    def _await_pending_decision(self, paths) -> None:
        """Gives an answer the preview began to write, as its marker shows, a
        moment to land. Read with the one rule for answers, read_decision."""
        if not self._deciding_marker(paths).exists():
            return
        deadline = time.monotonic() + DECISION_GRACE_SECONDS
        while time.monotonic() < deadline:
            if read_decision(paths['decision']):
                return
            time.sleep(0.05)

    def _cancel_card_operation(self) -> None:
        """The wrapper's cancel_card_operation: a GPG stopped mid-signature (a
        timeout, Cancel, Mark as Spam or a preview closed without an answer)
        leaves its request, and any PIN request, with gpg-agent and scdaemon,
        and the next touch would complete it or find the card busy. Stopping
        scdaemon ends both, before the dialog lock goes to the next request,
        but not at once (read from GnuPG 2.4's source, not measured): scdaemon
        exits only after the card has answered the command in progress, so a
        key already blinking for a touch can keep blinking until it is touched
        or its own touch timeout passes (about 15 seconds on a YubiKey). A touch
        then completes the stale signature inside scdaemon, where nobody reads
        it, and the next request may fail once or need a second touch."""
        agent = gpg_connect_agent(self.config.real_gpg)
        if not agent:
            return
        try:
            subprocess.run([agent, 'SCD KILLSCD', '/bye'], stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            pass

    def _run_dialog_and_gpg(self, args, paths, info, digest, repo, peer, started, *,
                            require_sign: bool, sign_notice: str = '', policy: str = '',
                            certificate_kind: str = '') -> dict:
        """Shows the preview and runs GPG, both within sign_timeout_seconds of
        STARTED. With REQUIRE_SIGN (touch POLICY off, cached, cached-fixed or
        unknown, or any other key GPG could sign with; only on and fixed with
        certificate kind card keep the touch as the gate) the
        preview asks for Sign, showing SIGN_NOTICE, and GPG starts only after it.
        It has no default, so no caller can open the gate by leaving it out.
        A CERTIFICATE_KIND of software (no signing key GPG could pick is on a card)
        skips the card cancel when GPG is stopped: it leaves nothing at the card.
        One of mixed is named when Sign is refused."""
        config = self.config
        if config.dialog_runner:
            ui = [config.dialog_runner]
        else:
            ui = ['/usr/bin/osascript', '-l', 'JavaScript', config.ui_helper]
        dialog_cmd = ui + [str(paths['summary.txt']), str(paths['details.txt']), str(paths['decision']), str(paths['ready'])]
        dialog_cmd.append('mark-spam' if spam_subject(paths['payload'].read_bytes()) else '')
        if require_sign:
            dialog_cmd += ['require-sign', sign_notice]
        dialog = subprocess.Popen(dialog_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def await_ready(window):
            deadline = min(time.monotonic() + 5, started + config.sign_timeout)
            while not paths['ready'].exists() and window.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)

        await_ready(dialog)

        def stop(proc):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

        if require_sign:
            refused = self._await_sign_click(dialog, stop, paths, info, digest, repo, peer, started, policy, certificate_kind)
            if refused:
                return refused
            # The preview has closed. The key may still want a touch or the PIN,
            # so a window that says so, with Cancel, stays up while GPG runs, as
            # the preview does when the touch is the gate. It closes when GPG ends.
            paths['decision'].write_text('')
            self._deciding_marker(paths).unlink(missing_ok=True)
            paths['ready'].unlink(missing_ok=True)
            dialog = subprocess.Popen([*ui, '--waiting', str(paths['decision']), str(paths['ready'])],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            await_ready(dialog)
        with paths['payload'].open('rb') as stdin:
            gpg = subprocess.Popen([config.real_gpg, *args], stdin=stdin,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        outcome = ''
        while True:
            if gpg.poll() is not None:
                outcome = 'signed'
                break
            if dialog.poll() is not None:
                outcome = 'dialog'
                break
            if time.monotonic() - started > config.sign_timeout:
                outcome = 'timeout'
                break
            time.sleep(0.1)

        def stop_gpg():
            # GPG stopped before it finished may have left its operation waiting
            # at the card: end that too, before the lock goes to the next request.
            # Not for a GPG that had already finished, nor when no signing key GPG
            # could pick is on a card: there stopping scdaemon would only drop the
            # PIN it holds and disturb its other users.
            running = gpg.poll() is None
            stop(gpg)
            if running and certificate_kind != 'software':
                self._cancel_card_operation()

        if outcome == 'dialog':
            decision = read_decision(paths['decision'])
            if decision == 'sign':
                outcome = 'signed'
            elif decision == 'spam':
                stop_gpg()
                gpg.communicate()
                return self._mark_spam(paths, info, digest, repo, peer)
            elif decision == 'cancel':
                stop_gpg()
                self.audit('cancel', repo, info['type'], digest, peer)
                return {'status': EX_CANCELLED, 'decision': 'cancel', 'stdout': '',
                        'stderr': 'git-gpg-preview: signing cancelled by operator\n'}
            else:
                stop_gpg()
                self.audit('invalid-ui-decision', repo, info['type'], digest, peer)
                return {'status': EX_SOFTWARE, 'decision': 'invalid-ui-decision', 'stdout': '',
                        'stderr': 'git-gpg-preview: preview returned no valid decision; refusing to sign\n'}
        if outcome == 'signed' and gpg.poll() is None:
            # Approved in the window but the hardware has not confirmed yet:
            # keep waiting, but only until the same deadline. An operator who
            # approves and walks away must not wedge every later request.
            while gpg.poll() is None and time.monotonic() - started <= config.sign_timeout:
                time.sleep(0.1)
            if gpg.poll() is None:
                outcome = 'timeout'
        if outcome == 'timeout':
            stop_gpg()
            stop(dialog)
            # After Sign the preview is closed, so the operator saw nothing wait.
            # The audit names match the wrapper's.
            decision, message = (('gpg-timeout', 'not signed: no touch or PIN before the deadline') if require_sign else
                                 ('timeout', f'no hardware confirmation within {int(config.sign_timeout)}s; refusing to sign'))
            self.audit(decision, repo, info['type'], digest, peer)
            return {'status': EX_SOFTWARE, 'decision': decision, 'stdout': '', 'stderr': f'git-gpg-preview: {message}\n'}

        stdout, stderr = gpg.communicate(timeout=30)
        # gpg finishing first does not override the operator: a Cancel pressed
        # in the same instant as the touch (or a key that needs no touch) must
        # still yield no signature. The decision file is the last word, so an
        # answer in flight is awaited before its writer is terminated.
        self._await_pending_decision(paths)
        stop(dialog)
        decision = read_decision(paths['decision'])
        if decision == 'spam':
            return self._mark_spam(paths, info, digest, repo, peer)
        if decision == 'cancel':
            self.audit('cancel', repo, info['type'], digest, peer)
            return {'status': EX_CANCELLED, 'decision': 'cancel', 'stdout': '',
                    'stderr': 'git-gpg-preview: signing cancelled by operator\n'}
        if self._deciding_marker(paths).exists():
            # The operator answered and the answer never arrived. A signature
            # exists, but not one anybody approved.
            self.audit('pending-decision-lost', repo, info['type'], digest, peer)
            return {'status': EX_SOFTWARE, 'decision': 'pending-decision-lost', 'stdout': '',
                    'stderr': 'git-gpg-preview: preview began a decision that never completed; refusing to sign\n'}
        status = gpg.returncode
        self.audit('sign' if status == 0 else 'gpg-error', repo, info['type'], digest, peer)
        return {'status': status, 'decision': 'sign' if status == 0 else 'gpg-error',
                'stdout': base64.b64encode(stdout).decode('ascii'),
                'stderr': stderr.decode('utf-8', 'replace')}


class Handler(BaseHTTPRequestHandler):
    service: Service
    server_version = f'{PROGRAM}/{PROTOCOL_VERSION}'
    sys_version = ''

    def log_message(self, fmt, *args):  # quiet; the audit log is the record
        return

    def _send(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _authorized(self) -> dict | None:
        try:
            return self.service.authorize(self.client_address[0])
        except RemoteError as exc:
            self._send(exc.status if exc.status >= 400 else 403, {'error': str(exc)})
            return None

    def do_GET(self):
        if self.path != '/identity':
            self._send(404, {'error': 'not found'})
            return
        if self._authorized() is None:
            return
        try:
            self._send(200, self.service.identity())
        except RemoteError as exc:
            self._send(exc.status if exc.status >= 400 else 500, {'error': str(exc)})

    def do_POST(self):
        if self.path != '/sign':
            self._send(404, {'error': 'not found'})
            return
        who = self._authorized()
        if who is None:
            return
        length = int(self.headers.get('Content-Length') or 0)
        if length <= 0 or length > MAX_PAYLOAD * 2 + MAX_CONTEXT_TEXT * 3:
            self._send(400, {'error': 'bad content length'})
            return
        try:
            request = json.loads(self.rfile.read(length))
            if request.get('version') != PROTOCOL_VERSION:
                raise RemoteError('unsupported protocol version', 400)
            self._send(200, self.service.sign(request, who))
        except RemoteError as exc:
            self._send(exc.status if exc.status >= 400 else 200,
                       {'error': str(exc), 'status': exc.status, 'decision': 'refused', 'stdout': '', 'stderr': f'{PROGRAM}: {exc}\n'}
                       if exc.status < 400 else {'error': str(exc)})
        except (ValueError, TypeError) as exc:
            self._send(400, {'error': f'bad request: {exc}'})


def cmd_resolve_key(args) -> int:
    config = ServeConfig(Path(args.config_dir) if args.config_dir else config_home())
    fingerprint, source = resolve_signing_key(config.real_gpg, args.signing_key or config.signing_key)
    error(f'signing key {fingerprint} (from {source})')
    print(fingerprint)
    return 0


def cmd_serve(args) -> int:
    config = ServeConfig(Path(args.config_dir) if args.config_dir else config_home())
    me = self_identity()
    bind = config.bind or next((ip for ip in me['ips'] if ':' not in ip), '')
    if not bind:
        raise RemoteError('this machine has no Tailscale address to bind to')
    service = Service(config, me)
    key = service.service_fingerprint()
    handler = type('BoundHandler', (Handler,), {'service': service})
    server = ThreadingHTTPServer((bind, config.port), handler)
    server.daemon_threads = True
    allowed = ', '.join(sorted(config.allow_nodes)) or '(none)'
    prefixes = ', '.join(f'{p}*' for p in config.allow_node_prefixes) or '(none)'
    sys.stderr.write(f'{PROGRAM}: serving on {bind}:{config.port} as {me["node"]} ({me["login"]}); signing key {key} (from {service.key_source}); '
                     f'allowed nodes: {allowed}; allowed prefixes: {prefixes}; '
                     f'other nodes of the same login are allowed\n')
    sys.stderr.flush()
    if args.ready_file:
        Path(args.ready_file).write_text(f'{bind}:{config.port}\n')
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stop.wait()
    server.shutdown()
    return 0


# --- client -----------------------------------------------------------------

class ClientConfig:
    def __init__(self, base: Path) -> None:
        own = read_kv(base / 'client')
        self.server = own.get('server', '')
        self.port = int(own.get('port') or DEFAULT_PORT)
        self.real_gpg = own.get('real_gpg') or shutil.which('gpg') or ''
        self.timeout = float(own.get('timeout_seconds') or 180)
        self.address = own.get('address', '')  # tests only: skip tailnet resolution


def git(*args: str) -> str | None:
    result = subprocess.run(['git', '--no-pager', *args], capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else None


def describe_locally(info: dict) -> dict:
    """What the wrapper derives from the local repository, done on the host."""
    context = {'repository': '(not in a Git worktree)', 'branch': '(not on a branch)', 'diffstat': '', 'full_diff': ''}
    top = git('rev-parse', '--show-toplevel') or git('rev-parse', '--absolute-git-dir')
    if top:
        context['repository'] = top.strip()
    branch = git('symbolic-ref', '--quiet', '--short', 'HEAD')
    if branch:
        context['branch'] = branch.strip()
    else:
        short = git('rev-parse', '--short', 'HEAD')
        if short:
            context['branch'] = f'detached at {short.strip()}'
    if info['type'] == 'commit':
        tree = info['tree']
        if not valid_oid(tree) or git('cat-file', '-e', f'{tree}^{{tree}}') is None:
            raise RemoteError('commit payload has an invalid or unavailable tree; refusing to sign', EX_POLICY)
        for parent in info['parents']:
            if not valid_oid(parent) or git('cat-file', '-e', f'{parent}^{{commit}}') is None:
                raise RemoteError('commit payload has an invalid or unavailable parent; refusing to sign', EX_POLICY)
        bases = info['parents'] or [(git('hash-object', '-t', 'tree', '--stdin') or '').strip()]
        if not bases[0]:
            raise RemoteError('could not derive the empty tree for an initial commit', EX_POLICY)
        stat_parts, diff_parts = [], []
        for index, base in enumerate(bases, 1):
            if not info['parents']:
                label = 'Initial commit (empty tree to proposed tree)'
            elif len(bases) == 1:
                label = f'Changes from parent {base}'
            else:
                label = f'Changes from parent {index}: {base}'
            stat = git('diff', '--stat', '--summary', '--no-ext-diff', '--no-textconv', '--no-color', base, tree, '--')
            full = git('diff', '--no-ext-diff', '--no-textconv', '--no-color', base, tree, '--')
            if stat is None or full is None:
                raise RemoteError('could not safely derive the commit diff; refusing to sign', EX_POLICY)
            stat_parts.append(f'{label}\n{stat}\n')
            diff_parts.append(f'{label}\n\n{full}\n')
        context['diffstat'] = ''.join(stat_parts)[:MAX_CONTEXT_TEXT]
        context['full_diff'] = ''.join(diff_parts)[:MAX_CONTEXT_TEXT]
    elif info['type'] == 'tag':
        if not valid_oid(info['object']) or git('cat-file', '-e', info['object']) is None:
            raise RemoteError('tag payload has an invalid or unavailable target object; refusing to sign', EX_POLICY)
    return context


def server_url(config: ClientConfig) -> str:
    if config.address:
        return f'http://{config.address}'
    if not config.server:
        raise RemoteError('client config has no server= (run signing-setup on this host)')
    ip, port = resolve_peer(config.server, config.port)
    return f'http://{ip}:{port}'


# The service is a tailnet peer, reached directly by design. urllib would
# otherwise honour http_proxy/https_proxy from the environment, and an agent
# runtime that routes its own traffic through an egress proxy (NO_PROXY set to
# localhost only) then sends the signing request to a proxy that cannot reach
# the operator's machine: "signing service refused (502): Upstream unreachable".
DIRECT = build_opener(ProxyHandler({}))


def open_direct(request: Request, timeout: float):
    return DIRECT.open(request, timeout=timeout)


def post_json(url: str, body: dict, timeout: float) -> dict:
    data = json.dumps(body).encode()
    request = Request(url, data=data, headers={'Content-Type': 'application/json'}, method='POST')
    try:
        with open_direct(request, timeout) as response:
            return json.loads(response.read())
    except HTTPError as exc:
        try:
            detail = json.loads(exc.read()).get('error', '')
        except Exception:
            detail = ''
        raise RemoteError(f'signing service refused the request ({exc.code}): {detail or exc.reason}',
                          EX_POLICY if exc.code in (400, 403) else EX_SOFTWARE) from exc
    except URLError as exc:
        raise RemoteError(f'signing service unreachable: {exc.reason}') from exc
    except TimeoutError as exc:
        raise RemoteError('signing service did not answer in time') from exc


def get_json(url: str, timeout: float) -> dict:
    try:
        with open_direct(Request(url), timeout) as response:
            return json.loads(response.read())
    except HTTPError as exc:
        raise RemoteError(f'signing service refused ({exc.code})', EX_POLICY if exc.code == 403 else EX_SOFTWARE) from exc
    except (URLError, TimeoutError) as exc:
        raise RemoteError(f'signing service unreachable: {exc}') from exc


def cmd_client(gpg_args: list[str], config_dir: str | None) -> int:
    config = ClientConfig(Path(config_dir) if config_dir else config_home())
    if not is_signing_request(gpg_args):
        if not config.real_gpg:
            raise RemoteError('no local gpg for non-signing operations')
        os.execv(config.real_gpg, [config.real_gpg, *gpg_args])
    validate_signing_args(gpg_args)
    payload = sys.stdin.buffer.read()
    if not payload:
        raise RemoteError('could not capture signing payload')
    info = parse_payload(payload)
    rejected = fixture_reason(info)
    if rejected:
        raise RemoteError(f'refusing to sign fixture-style commit {one_line(rejected)}', EX_POLICY)
    context = describe_locally(info)
    context['host'] = os.uname().nodename
    url = server_url(config)
    error(f'requesting signature from {config.server or url}; on that machine, touch the key when its preview appears '
          f'(touch policy on or fixed), or click Sign in the preview (off, cached, cached-fixed or unknown)')
    reply = post_json(f'{url}/sign', {'version': PROTOCOL_VERSION, 'args': gpg_args,
                                      'payload': base64.b64encode(payload).decode('ascii'),
                                      'context': context}, config.timeout)
    stdout = base64.b64decode(reply.get('stdout', '') or '')
    if stdout:
        sys.stdout.buffer.write(stdout)
        sys.stdout.buffer.flush()
    stderr = reply.get('stderr', '')
    if stderr:
        sys.stderr.write(stderr)
        sys.stderr.flush()
    return int(reply.get('status', EX_SOFTWARE))


def cmd_identity(args) -> int:
    config = ClientConfig(Path(args.config_dir) if args.config_dir else config_home())
    if args.server:
        config.server = args.server
    if args.address:
        config.address = args.address
    print(json.dumps(get_json(f'{server_url(config)}/identity', 30), indent=2))
    return 0


def cmd_resolve(args) -> int:
    ip, port = resolve_peer(args.server, args.port)
    print(f'{ip}:{port}')
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # `client` passes everything after it straight to the gpg interface.
    if argv and argv[0] == 'client':
        config_dir = None
        rest = argv[1:]
        if rest[:1] == ['--config-dir'] and len(rest) >= 2:
            config_dir, rest = rest[1], rest[2:]
        if rest[:1] == ['--']:
            rest = rest[1:]
        try:
            return cmd_client(rest, config_dir)
        except RemoteError as exc:
            error(str(exc))
            return exc.status
    parser = argparse.ArgumentParser(prog=PROGRAM, description=__doc__.split('\n\n')[0])
    sub = parser.add_subparsers(dest='command', required=True)
    serve = sub.add_parser('serve', help='run the signing service on the machine with the key')
    serve.add_argument('--config-dir')
    serve.add_argument('--ready-file', help='write bind address here once listening (tests, launchd checks)')
    serve.set_defaults(func=cmd_serve)
    identity = sub.add_parser('identity', help='print the service identity JSON (fingerprint, public key)')
    identity.add_argument('--config-dir')
    identity.add_argument('--server', help='full Tailscale DNS name of the machine running serve')
    identity.add_argument('--address', help=argparse.SUPPRESS)
    identity.set_defaults(func=cmd_identity)
    resolve = sub.add_parser('resolve', help='print the authenticated tailnet address of a server')
    resolve.add_argument('--server', required=True)
    resolve.add_argument('--port', type=int, default=DEFAULT_PORT)
    resolve.set_defaults(func=cmd_resolve)
    resolve_key = sub.add_parser('resolve-key', help='print the fingerprint serve would sign with')
    resolve_key.add_argument('--config-dir')
    resolve_key.add_argument('--signing-key', help='key id, fingerprint or user id; default: the serve config, then Git')
    resolve_key.set_defaults(func=cmd_resolve_key)
    sub.add_parser('client', help='gpg.openpgp.program entry point; pass gpg arguments after it')
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except RemoteError as exc:
        error(str(exc))
        return exc.status if exc.status < 256 else EX_SOFTWARE


if __name__ == '__main__':
    sys.exit(main())
