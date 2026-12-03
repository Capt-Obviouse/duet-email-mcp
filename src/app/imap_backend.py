"""``ImapBackend``: the ``MailBackend`` over IMAP, with ``imapclient`` as transport only.

Nothing else in the app imports the library. Rules (design sections 3 to 5, 7, 8, 12):

- **TLS, fail closed.** ``implicit`` (993) or ``starttls`` (143); certificate and host name are
  verified, TLS 1.2 is the minimum. In STARTTLS mode a server that does not offer it, refuses it
  or fails the handshake ends the connection before any credential is sent, and capabilities are
  read again after the upgrade. There is no plaintext path and no flag to skip verification.
- **Timeouts.** The whole connect phase (DNS, TCP, TLS, greeting, STARTTLS, LOGIN) at most 8 s
  and never beyond the call's remaining budget; each step's socket timeout is what is left of it.
  Each command at most 10 s, also never beyond the budget; ``NOOP`` probe 3 s. DNS runs in a
  daemon thread the worker stops waiting for at the budget (``getaddrinfo`` has no timeout).
- **Abort.** The socket is tracked from the moment it is created, so ``abort`` can shut it down
  during the TLS handshake, the greeting or any command; a blocked ``connect()`` is not woken but
  times out at the budget, which never passes the call's deadline.
- **Connection cache** per alias per container. A connection is checked out by the one worker
  thread that uses it and returned only after a clean finish within the budget. It is reused only
  when idle under ``reuse_seconds`` (300, 0 disables), for the same host, port, TLS mode, user
  name and password, and after a ``NOOP`` succeeds. After any error, timeout or ``abort`` it is
  shut down, never reused. Every operation issues its own ``EXAMINE``.
- **Circuit breaker.** A definite login rejection (a tagged ``NO`` with ``[AUTHENTICATIONFAILED]``
  or any code other than a transient one, or with no code) blocks further logins for that alias
  with the same password for 600 s (``auth_failed`` without contacting the server), so a wrong
  password cannot lock the account at the provider. A different password may try at once.
  Transient refusals (``[UNAVAILABLE]``, ``[INUSE]``, ``[LIMIT]``, ``[SERVERBUG]``, ...) are
  ``unavailable`` and trip nothing. The password is held only as an HMAC fingerprint under a
  per-process random key.
- **Read only.** All IMAP goes through ``_ReadOnlySession``, which offers ``CAPABILITY``,
  ``STARTTLS``, ``LOGIN``, ``LIST``, ``EXAMINE``, ``UID SEARCH``, ``UID FETCH`` with an allowlist of
  items (``BODY.PEEK`` only, so nothing is marked read), ``NOOP`` and ``LOGOUT``. No ``STORE``,
  ``APPEND``, ``EXPUNGE``, ``COPY``, ``MOVE`` or read-write ``SELECT`` exists on that path.
- **Folders.** The configured (or preset) name when ``LIST`` has it, else the RFC 6154
  special-use attribute (``\\Sent``, ``\\Drafts``, ``\\All``), else ``folder_missing``; never a
  ``\\Noselect`` folder. The ``LIST`` result is kept for 10 minutes per connection and read
  again once when a folder cannot be resolved from a cached listing.
- **Ids.** ``UIDVALIDITY`` is part of every id; a mismatch is ``stale_id``, a missing UID
  ``not_found``.
- **Caps.** Search hits fetch 16 KiB of ``From``/``Subject``/``Date``; a message fetches its header
  block up to 64 KiB and one text part up to 256 KiB (``BODY.PEEK[n]<0.262144>``). Attachment
  bodies are never fetched. If ``BODYSTRUCTURE`` cannot be used, the first 256 KiB of the whole
  message are parsed with stdlib ``email`` instead (EML-003a hand-off: no 1 MiB fallback).
- **BODYSTRUCTURE is attacker shaped** (any sender controls the MIME tree): it is always fetched
  on its own, after the headers, through ``fetch_bounded``, which refuses to parse a response
  over 512 KiB (search batch) or 128 KiB (one message) and turns any parse failure (including
  the library's ``RecursionError`` on deep nesting) into ``ResponseUnreadable`` with the
  connection still in step. Search then retries per message, and a hit whose structure stays
  unreadable gets ``attachments=None`` (unknown) instead of failing the mailbox; ``get_message``
  takes the whole-message fallback. A response the library cannot even read (a line over
  imaplib's 1 MB limit) is ``ResponseLost``: the connection is dropped, search keeps its hits
  with unknown counts, and ``get_message`` runs the fallback on a fresh connection.
- **Attachments** are leaves that are not the chosen body: a ``Content-Disposition: attachment``,
  a file name, or a non-text type; an inline part with a ``Content-ID`` (an embedded image) is
  not one.
- **Errors** are ``MailError`` categories. Library and socket exceptions are logged by type name
  only; their text (which can carry server responses) is never logged or returned.

Parsing of headers and bodies, sanitising and fencing happen in the service (``sanitize.py``).
"""

from __future__ import annotations

import base64
import binascii
import email
import hashlib
import hmac
import imaplib
import logging
import quopri
import re
import secrets
import socket
import ssl
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email import policy
from email.utils import decode_rfc2231
from typing import Any
from urllib.parse import unquote_to_bytes

import imapclient
from imapclient.exceptions import IMAPClientAbortError, IMAPClientError, LoginError
from imapclient.imapclient import _check_wire_args, join_message_ids, seq_to_parenstr_upper
from imapclient.response_parser import parse_fetch_response

from .accounts import SEARCH_GMAIL, TLS_IMPLICIT, TLS_STARTTLS, Account
from .backend import (
    PART_FETCH_MAX,
    AttachmentInfo,
    DraftRef,
    MessageDetail,
    MessageSummary,
    SearchCriteria,
    ensure_allowed,
)
from .credentials import Secret
from .errors import (
    AuthFailed,
    FolderMissing,
    MailError,
    MailTimeout,
    NotFound,
    StaleId,
    Unavailable,
)
from .imap_search import Literal, build_search
from .logsafe import quiet_loggers
from .sanitize import decode_bytes

logger = logging.getLogger("mail.imap")

CONNECT_TIMEOUT = 8.0  # DNS + TCP + TLS + greeting + STARTTLS + LOGIN, in total
COMMAND_TIMEOUT = 10.0
NOOP_TIMEOUT = 3.0
REUSE_SECONDS_DEFAULT = 300.0
BREAKER_SECONDS = 600.0
FOLDER_LISTING_SECONDS = 600.0

SUMMARY_HEADER_MAX = 16_384
HEADER_FETCH_MAX = 65_536
STRUCTURE_BATCH_MAX = 524_288  # raw BODYSTRUCTURE response for a search batch (~0.4 s to parse)
STRUCTURE_MESSAGE_MAX = 131_072  # raw BODYSTRUCTURE response for one message
STRUCTURE_MAX_DEPTH = 12
STRUCTURE_MAX_PARTS = 200
UINT32_MAX = 2**32 - 1

SUMMARY_FIELDS = "FROM SUBJECT DATE"
_SPECIAL_USE = {"sent": b"\\SENT", "drafts": b"\\DRAFTS", "all_mail": b"\\ALL"}
_UNSELECTABLE = (b"\\NOSELECT", b"\\NONEXISTENT")
# RFC 5530 response codes that mean "not now", not "wrong password": no breaker, no lockout.
_TRANSIENT_LOGIN_CODES = frozenset({"UNAVAILABLE", "INUSE", "LIMIT", "SERVERBUG", "TRYLATER"})
_RESPONSE_CODE = re.compile(r"\[([A-Za-z][A-Za-z0-9-]{0,40})")

# (host, port, implicit_tls, context, remaining, track) -> client. ``remaining()`` is the seconds
# left of the connect budget (``MailTimeout`` when none); ``track(sock)`` must be called with every
# socket as soon as it exists, so ``abort`` can shut it down.
ClientFactory = Callable[[str, int, bool, ssl.SSLContext, Callable[[], float], Callable[[Any], None]], Any]

quiet_loggers("imapclient", "imapclient", "imaplib", "response_parser")


def tls_context() -> ssl.SSLContext:
    """Verifying client context: certificate and host name checked, TLS 1.2 or later."""
    context = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


# ------------------------------------------------------------------ transport


class ResponseUnreadable(Exception):
    """A FETCH response was read in full but is too large to parse or cannot be parsed. The
    connection is still in step with the server."""


class ResponseLost(Exception):
    """The library could not read a FETCH response (for example a line over imaplib's limit).
    The connection is out of step and must not be used again."""


def _raw_size(raw: Any) -> int:
    total = 0
    for part in raw or ():
        if isinstance(part, (bytes, bytearray)):
            total += len(part)
        elif isinstance(part, tuple):
            total += sum(len(p) for p in part if isinstance(p, (bytes, bytearray)))
    return total


def _discard(*_args: Any, **_kwargs: Any) -> None:
    return None


class _IMAP4OnSocket(imaplib.IMAP4):
    """imaplib on a socket we already connected (and wrapped in TLS); reads the greeting."""

    def __init__(self, host: str, port: int, sock: socket.socket):
        self._premade = sock
        super().__init__(host, port)

    def _create_socket(self, timeout: float | None) -> socket.socket:
        return self._premade


class BoundedIMAPClient(imapclient.IMAPClient):
    """``IMAPClient`` over a socket opened by ``_open_socket`` (so every step of the connect phase
    is bounded and abortable), with protocol tracing switched off and ``fetch_bounded``."""

    def __init__(self, host: str, port: int, implicit_tls: bool, sock: socket.socket):
        self._premade = sock
        timeout = sock.gettimeout()
        super().__init__(host, port=port, ssl=implicit_tls, timeout=imapclient.SocketTimeout(timeout, timeout))
        self._imap._mesg = _discard  # never format a protocol trace, whatever the log level

    def _create_IMAP4(self) -> imaplib.IMAP4:
        return _IMAP4OnSocket(self.host, self.port, self._premade)

    def fetch_bounded(self, messages: Sequence[int], data: Sequence[str], max_bytes: int) -> dict:
        """``fetch`` that parses the response only if it is at most ``max_bytes`` long and never
        lets a parse failure out as anything but ``ResponseUnreadable``."""
        args = ["UID", "FETCH", join_message_ids(messages), seq_to_parenstr_upper(data)]
        _check_wire_args(args)
        tag = self._imap._command(*args)
        try:
            typ, raw = self._imap._command_complete("FETCH", tag)
        except imaplib.IMAP4.abort:
            raise
        except imaplib.IMAP4.error:
            raise ResponseLost() from None
        try:
            self._checkok("fetch", typ, raw)
        except IMAPClientError:
            raise ResponseUnreadable() from None  # tagged NO/BAD: the connection is still in step
        typ, raw = self._imap._untagged_response(typ, raw, "FETCH")
        if _raw_size(raw) > max_bytes:
            raise ResponseUnreadable()
        try:
            response = parse_fetch_response(raw, self.normalise_times, self.use_uid)
        except Exception:  # noqa: BLE001 - RecursionError, ProtocolError, ValueError, ...
            raise ResponseUnreadable() from None
        wanted = set(messages)
        return {uid: response[uid] for uid in wanted if uid in response}


def _resolve(host: str, port: int, timeout: float) -> list:
    """``getaddrinfo`` with a timeout: the lookup runs in a daemon thread we stop waiting for."""
    box: dict[str, Any] = {}
    done = threading.Event()

    def work() -> None:
        try:
            box["infos"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except Exception as exc:  # noqa: BLE001 - handed to the caller
            box["error"] = exc
        finally:
            done.set()

    threading.Thread(target=work, name="mail-dns", daemon=True).start()
    if not done.wait(max(timeout, 0.0)):
        raise TimeoutError("name resolution")
    if "error" in box:
        raise box["error"]
    return box["infos"]


def _open_socket(host: str, port: int, remaining: Callable[[], float], track: Callable[[Any], None]) -> socket.socket:
    """A TCP connection within the budget, trying at most four resolved addresses."""
    last: BaseException | None = None
    for family, kind, proto, _, address in _resolve(host, port, remaining())[:4]:
        sock = socket.socket(family, kind, proto)
        track(sock)
        try:
            sock.settimeout(remaining())
            sock.connect(address)
            return sock
        except OSError as exc:
            last = exc
            sock.close()
    raise last or OSError("no address")


def _imapclient_factory(host: str, port: int, implicit_tls: bool, context: ssl.SSLContext,
                        remaining: Callable[[], float], track: Callable[[Any], None]) -> Any:
    sock = _open_socket(host, port, remaining, track)
    if implicit_tls:
        sock = context.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
        track(sock)
        sock.settimeout(remaining())
        sock.do_handshake()
    sock.settimeout(remaining())
    return BoundedIMAPClient(host, port, implicit_tls, sock)  # reads the greeting


# ------------------------------------------------------------------ the read-only session


class ForbiddenCommand(RuntimeError):
    """A code path tried an IMAP operation outside the read-only allowlist (a bug, never input)."""


_FETCH_ITEM = re.compile(
    r"UID|FLAGS|INTERNALDATE|RFC822\.SIZE|BODYSTRUCTURE"
    r"|BODY\.PEEK\[(?:[0-9]+(?:\.[0-9]+)*|HEADER|HEADER\.FIELDS \([A-Z -]+\)|)\](?:<0\.[0-9]{1,7}>)?"
)


def _check_items(items: Sequence[str]) -> None:
    for item in items:
        if not _FETCH_ITEM.fullmatch(item):
            raise ForbiddenCommand("fetch item outside the read-only allowlist")


class _ReadOnlySession:
    """The only door to the IMAP client. Anything not here cannot be sent on the read path."""

    def __init__(self, client: Any):
        self._client = client
        client.normalise_times = False  # tz-aware INTERNALDATE, independent of the host's zone

    def set_timeout(self, seconds: float) -> None:
        self._client.socket().settimeout(max(seconds, 0.001))

    def capabilities(self) -> frozenset[bytes]:
        return frozenset(bytes(c).upper() for c in self._client.capabilities())

    def starttls(self, context: ssl.SSLContext) -> None:
        self._client.starttls(context)

    def login(self, username: str, password: str) -> None:
        self._client.login(username, password)

    def list_folders(self) -> list[tuple[tuple[bytes, ...], Any, str]]:
        return self._client.list_folders()

    def examine(self, name: str) -> dict:
        return self._client.select_folder(name, readonly=True)

    def search(self, criteria: Any, charset: str | None) -> list[int]:
        return self._client.search(criteria, charset)

    def fetch(self, uids: Sequence[int], items: Sequence[str]) -> dict:
        _check_items(items)
        return self._client.fetch(list(uids), list(items))

    def fetch_bounded(self, uids: Sequence[int], items: Sequence[str], max_bytes: int) -> dict:
        """``fetch`` for attacker-shaped items (``BODYSTRUCTURE``): ``ResponseUnreadable`` when the
        response is over ``max_bytes`` or unparsable, ``ResponseLost`` when it could not be read."""
        _check_items(items)
        return self._client.fetch_bounded(list(uids), list(items), max_bytes)

    def noop(self) -> None:
        self._client.noop()

    def logout(self) -> None:
        self._client.logout()

    def shutdown(self) -> None:
        """Close the socket now (from any thread); a blocked read in the owner thread returns."""
        try:
            self._client.socket().shutdown(socket.SHUT_RDWR)
        except Exception:  # noqa: BLE001 - already closed
            pass
        try:
            self._client.shutdown()
        except Exception:  # noqa: BLE001
            pass


# ------------------------------------------------------------------ connections


@dataclass(eq=False)
class _Conn:
    alias: str
    key: tuple
    session: _ReadOnlySession
    capabilities: frozenset[bytes]
    last_used: float
    folders: dict[str, str] = field(default_factory=dict)  # logical -> resolved name
    listing: list | None = None
    listed_at: float = 0.0
    dead: bool = False

    def shutdown(self) -> None:
        self.session.shutdown()


class _Connecting:
    """A connection being opened, registered as active from the start: ``abort`` shuts down
    whatever socket (or session) exists so far, and a socket created after the abort is closed
    as soon as it is tracked."""

    def __init__(self, alias: str):
        self.alias = alias
        self.dead = False
        self._lock = threading.Lock()
        self._sock: Any = None
        self._session: _ReadOnlySession | None = None

    def track(self, sock: Any) -> None:
        with self._lock:
            self._sock = sock
            dead = self.dead
        if dead:
            _close_socket(sock)
            raise MailTimeout()

    def attach(self, session: _ReadOnlySession) -> None:
        with self._lock:
            self._session = session
            dead = self.dead
        if dead:
            session.shutdown()
            raise MailTimeout()

    def shutdown(self) -> None:
        with self._lock:
            self.dead = True
            sock, session = self._sock, self._session
        if session is not None:
            session.shutdown()
        if sock is not None:
            _close_socket(sock)


def _close_socket(sock: Any) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except Exception:  # noqa: BLE001 - not connected yet, or already closed
        pass
    try:
        sock.close()
    except Exception:  # noqa: BLE001
        pass


@dataclass(frozen=True)
class _Part:
    section: str
    maintype: str
    subtype: str
    charset: str | None
    encoding: str
    size: int | None
    filename: str | None
    attachment: bool
    embedded: bool = False  # Content-Disposition inline with a Content-ID: an image in the HTML


class _BadStructure(Exception):
    """BODYSTRUCTURE could not be read; use the whole-message fallback."""


class _FallbackElsewhere(Exception):
    """The structure fetch broke the connection; run the fallback on a fresh one."""

    def __init__(self, size: int | None):
        super().__init__()
        self.size = size


def _is_timeout(exc: BaseException) -> bool:
    return isinstance(exc, (TimeoutError, socket.timeout))


def _login_refusal(exc: LoginError) -> str | None:
    """``"rejected"`` for a definite login rejection, ``"transient"`` for a refusal that says
    "try later", ``None`` for anything else (dropped connection, timeout, ``BAD``).

    imaplib raises its plain ``error`` carrying the server's text for a tagged ``NO``, ``abort``
    for a lost connection and ``"LOGIN command error: BAD ..."`` for ``BAD``; imapclient wraps
    each in ``LoginError``. A ``NO`` is a rejection unless its response code is a transient one
    (RFC 5530 ``UNAVAILABLE``, ``INUSE``, ``LIMIT``, ``SERVERBUG``, or ``TRYLATER``); with
    ``[AUTHENTICATIONFAILED]``, another code or none, it is. The server's text is never logged."""
    context = exc.__context__
    if isinstance(context, IMAPClientAbortError) or not isinstance(context, imaplib.IMAP4.error):
        return None
    text = str(exc)
    if "command error: BAD" in text:
        return None
    code = _RESPONSE_CODE.search(text)
    if code is not None and code.group(1).upper() in _TRANSIENT_LOGIN_CODES:
        return "transient"
    return "rejected"


class ImapBackend:
    """``MailBackend`` over IMAP. One instance per container; thread safe."""

    def __init__(
        self,
        *,
        client_factory: ClientFactory | None = None,
        ssl_context: Callable[[], ssl.SSLContext] = tls_context,
        clock: Callable[[], float] = time.monotonic,
        reuse_seconds: float = REUSE_SECONDS_DEFAULT,
        breaker_seconds: float = BREAKER_SECONDS,
    ):
        self._factory = client_factory or _imapclient_factory
        self._ssl_context = ssl_context
        self._clock = clock
        self._reuse_seconds = reuse_seconds
        self._breaker_seconds = breaker_seconds
        self._lock = threading.Lock()
        self._idle: dict[str, _Conn] = {}
        self._active: dict[str, set[_Conn | _Connecting]] = {}
        self._breaker: dict[str, tuple[float, bytes]] = {}
        self._fingerprint_key = secrets.token_bytes(32)
        quiet_loggers("imapclient", "imapclient", "imaplib", "response_parser")

    # ---------------------------------------------------------------- MailBackend

    def search(
        self,
        account: Account,
        password: Secret,
        folder: str,
        criteria: SearchCriteria,
        limit: int,
        *,
        allowed: Sequence[str],
        timeout: float,
    ) -> list[MessageSummary]:
        def op(conn: _Conn, deadline: float) -> list[MessageSummary]:
            name = self._folder(conn, account, folder, deadline)
            uidvalidity = self._examine(conn, name, deadline)
            gmail = account.search == SEARCH_GMAIL and b"X-GM-EXT-1" in conn.capabilities
            command = build_search(criteria, gmail=gmail)
            raw = command.criteria
            criteria_arg = raw if isinstance(raw, bytes) else [_wire(item) for item in raw]
            found = self._command(conn, deadline, conn.session.search, criteria_arg, command.charset)
            uids = sorted({u for u in found if _is_uid(u)}, reverse=True)[: max(limit, 0)]
            if not uids:
                return []
            items = ["FLAGS", "INTERNALDATE", f"BODY.PEEK[HEADER.FIELDS ({SUMMARY_FIELDS})]<0.{SUMMARY_HEADER_MAX}>"]
            data = self._command(conn, deadline, conn.session.fetch, uids, items)
            present = [uid for uid in uids if data.get(uid)]  # others were expunged meanwhile
            counts = self._attachment_counts(conn, deadline, present)
            return [
                MessageSummary(
                    account=account.alias, folder=folder, uidvalidity=uidvalidity, uid=uid,
                    headers=_section_bytes(data[uid], b"BODY[HEADER")[:SUMMARY_HEADER_MAX],
                    internal_date=_iso(data[uid].get(b"INTERNALDATE")),
                    unread=not _seen(data[uid].get(b"FLAGS")),
                    attachments=counts.get(uid),
                )
                for uid in present
            ]

        return self._run(account, password, allowed, self._deadline(timeout), op)

    def fetch(
        self,
        account: Account,
        password: Secret,
        folder: str,
        uidvalidity: int,
        uid: int,
        *,
        allowed: Sequence[str],
        max_bytes: int,
        timeout: float,
    ) -> MessageDetail:
        cap = max(1, min(int(max_bytes), PART_FETCH_MAX))

        def examine_and_headers(conn: _Conn, deadline: float) -> tuple[dict, dict]:
            name = self._folder(conn, account, folder, deadline)
            if self._examine(conn, name, deadline) != uidvalidity:
                raise StaleId()
            items = ["FLAGS", "INTERNALDATE", "RFC822.SIZE", f"BODY.PEEK[HEADER]<0.{HEADER_FETCH_MAX}>"]
            item = self._command(conn, deadline, conn.session.fetch, [uid], items).get(uid)
            if not item:
                raise NotFound()
            common = dict(
                account=account.alias, folder=folder, uidvalidity=uidvalidity, uid=uid,
                headers=_section_bytes(item, b"BODY[HEADER")[:HEADER_FETCH_MAX],
                internal_date=_iso(item.get(b"INTERNALDATE")), unread_before=not _seen(item.get(b"FLAGS")),
            )
            return item, common

        def op(conn: _Conn, deadline: float) -> MessageDetail:
            item, common = examine_and_headers(conn, deadline)
            size = _int(item.get(b"RFC822.SIZE"))
            try:
                fetched = self._command(conn, deadline, conn.session.fetch_bounded, [uid], ["BODYSTRUCTURE"],
                                        STRUCTURE_MESSAGE_MAX)
                parts = _parts((fetched.get(uid) or {}).get(b"BODYSTRUCTURE"))
            except (ResponseUnreadable, _BadStructure):
                return self._fallback(conn, deadline, uid, cap, size, common)
            except ResponseLost:
                conn.dead = True
                logger.warning("imap: message structure for %s could not be read; retrying without it", account.alias)
                raise _FallbackElsewhere(size) from None
            body_part = _choose_body(parts)
            attachments = tuple(
                AttachmentInfo(filename=p.filename, content_type=f"{p.maintype}/{p.subtype}", size=p.size if p.size is not None else -1)
                for p in parts if p is not body_part and _is_attachment(p)
            )
            if body_part is None:
                return MessageDetail(**common, attachments=attachments)
            fetched = self._command(conn, deadline, conn.session.fetch, [uid], [f"BODY.PEEK[{body_part.section}]<0.{cap}>"])
            raw = _section_bytes(fetched.get(uid) or {}, f"BODY[{body_part.section}]".encode())[:cap]
            truncated = len(raw) >= cap or (body_part.size is not None and body_part.size > cap)
            return MessageDetail(
                **common,
                body=_decode_transfer(raw, body_part.encoding),
                body_content_type=f"{body_part.maintype}/{body_part.subtype}",
                body_charset=body_part.charset,
                body_truncated=truncated,
                attachments=attachments,
            )

        def fallback_op(conn: _Conn, deadline: float) -> MessageDetail:
            item, common = examine_and_headers(conn, deadline)
            return self._fallback(conn, deadline, uid, cap, _int(item.get(b"RFC822.SIZE")), common)

        deadline = self._deadline(timeout)
        try:
            return self._run(account, password, allowed, deadline, op)
        except _FallbackElsewhere:
            return self._run(account, password, allowed, deadline, fallback_op)

    def append_draft(self, account: Account, password: Secret, message: bytes, message_id: str, *,
                     allowed: Sequence[str], timeout: float) -> DraftRef:
        ensure_allowed(account, allowed)
        raise Unavailable()  # drafts are EML-004; the read path has no APPEND

    def abort(self, alias: str) -> None:
        """Shut down every connection for ``alias`` that is in use or being opened, from any
        thread; the owner's blocked read returns and the connection is never reused."""
        with self._lock:
            conns = list(self._active.get(alias, ()))
            for conn in conns:
                conn.dead = True
        for conn in conns:
            conn.shutdown()
        if conns:
            logger.warning("imap: aborted %d connection(s) for %s at the deadline", len(conns), alias)

    def close(self) -> None:
        with self._lock:
            idle, self._idle = list(self._idle.values()), {}
        for conn in idle:
            try:
                conn.session.set_timeout(NOOP_TIMEOUT)
                conn.session.logout()
            except Exception:  # noqa: BLE001
                conn.session.shutdown()

    # ---------------------------------------------------------------- operation frame

    def _deadline(self, timeout: float) -> float:
        return self._clock() + max(float(timeout), 0.0)

    def _run(self, account: Account, password: Secret, allowed: Sequence[str], deadline: float,
             op: Callable[[_Conn, float], Any]) -> Any:
        ensure_allowed(account, allowed)
        conn = self._checkout(account, password, deadline)
        healthy = False
        try:
            result = op(conn, deadline)
            healthy = True
            return result
        except (StaleId, NotFound, FolderMissing):
            healthy = True  # a clean protocol answer; the connection is fine
            raise
        except (MailError, _FallbackElsewhere):
            raise
        except ForbiddenCommand:
            logger.error("imap: blocked a command outside the read-only allowlist for %s", account.alias)
            raise Unavailable() from None
        except Exception as exc:  # noqa: BLE001 - socket, TLS, protocol and library errors alike
            raise self._failure(account.alias, "command", exc) from None
        finally:
            self._checkin(conn, healthy and self._clock() < deadline)

    def _failure(self, alias: str, stage: str, exc: BaseException) -> MailError:
        """The fixed category for a library or socket failure; logs the type name only."""
        logger.warning("imap: %s failed for %s (%s)", stage, alias, type(exc).__name__)
        return MailTimeout() if _is_timeout(exc) else Unavailable()

    def _command(self, conn: _Conn, deadline: float, fn: Callable[..., Any], *args: Any) -> Any:
        remaining = deadline - self._clock()
        if remaining <= 0 or conn.dead:
            raise MailTimeout()
        conn.session.set_timeout(min(COMMAND_TIMEOUT, remaining))
        return fn(*args)

    def _examine(self, conn: _Conn, name: str, deadline: float) -> int:
        info = self._command(conn, deadline, conn.session.examine, name)
        value = info.get(b"UIDVALIDITY") if isinstance(info, dict) else None
        if not _is_uid(value):
            raise Unavailable()  # no usable UIDVALIDITY: ids could not be trusted
        return value

    def _attachment_counts(self, conn: _Conn, deadline: float, uids: list[int]) -> dict[int, int | None]:
        """Attachment count per hit; a hit missing from the result is unknown. Best effort: one
        hostile message never costs the mailbox its search or the other hits their counts, and a
        timeout or lost connection here keeps the hits (with unknown counts) instead of failing.
        A connection that failed here is not reused."""
        counts: dict[int, int | None] = {}
        if not uids:
            return counts
        try:
            try:
                data = self._command(conn, deadline, conn.session.fetch_bounded, uids, ["BODYSTRUCTURE"],
                                     STRUCTURE_BATCH_MAX)
                return {uid: _attachment_count((data.get(uid) or {}).get(b"BODYSTRUCTURE")) for uid in uids}
            except ResponseUnreadable:
                logger.info("imap: search structures for %s unreadable as a batch; reading one by one", conn.alias)
            for uid in uids:
                try:
                    data = self._command(conn, deadline, conn.session.fetch_bounded, [uid], ["BODYSTRUCTURE"],
                                         STRUCTURE_MESSAGE_MAX)
                    counts[uid] = _attachment_count((data.get(uid) or {}).get(b"BODYSTRUCTURE"))
                except ResponseUnreadable:
                    counts[uid] = None
        except (ResponseLost, MailTimeout, OSError, imaplib.IMAP4.abort) as exc:
            conn.dead = True
            logger.warning("imap: search structures for %s not read (%s)", conn.alias, type(exc).__name__)
        return counts

    # ---------------------------------------------------------------- folders

    def _folder(self, conn: _Conn, account: Account, logical: str, deadline: float) -> str:
        if logical not in account.logical_folders:
            raise FolderMissing()
        now = self._clock()
        if conn.listing is not None and now - conn.listed_at >= FOLDER_LISTING_SECONDS:
            conn.listing, conn.folders = None, {}  # folders change: list again after a while
        if logical in conn.folders:
            return conn.folders[logical]
        listed_now = conn.listing is None
        if listed_now:
            self._list(conn, deadline)
        resolved = _resolve_folder(conn.listing, account, logical)
        if resolved is None and not listed_now:  # created since the cached listing?
            self._list(conn, deadline)
            resolved = _resolve_folder(conn.listing, account, logical)
        if resolved is None:
            raise FolderMissing()
        conn.folders[logical] = resolved
        return resolved

    def _list(self, conn: _Conn, deadline: float) -> None:
        conn.listing = list(self._command(conn, deadline, conn.session.list_folders))
        conn.listed_at = self._clock()
        conn.folders = {}

    # ---------------------------------------------------------------- cache

    def _fingerprint(self, password: Secret) -> bytes:
        return hmac.new(self._fingerprint_key, password.reveal().encode("utf-8"), hashlib.sha256).digest()

    def _checkout(self, account: Account, password: Secret, deadline: float) -> _Conn:
        fingerprint = self._fingerprint(password)
        key = (account.imap.host, account.imap.port, account.imap.tls, account.username, fingerprint)
        with self._lock:
            conn = self._idle.pop(account.alias, None)
        if conn is not None:
            self._activate(conn)  # abort reaches the NOOP probe too
            if self._reusable(conn, key, deadline):
                return conn
            self._checkin(conn, False)
        return self._connect(account, password, key, fingerprint, deadline)

    def _reusable(self, conn: _Conn, key: tuple, deadline: float) -> bool:
        now = self._clock()
        if conn.dead or conn.key != key or self._reuse_seconds <= 0 or now - conn.last_used >= self._reuse_seconds:
            return False
        remaining = deadline - now
        if remaining <= 0:
            return False
        try:
            conn.session.set_timeout(min(NOOP_TIMEOUT, remaining))
            conn.session.noop()
        except Exception as exc:  # noqa: BLE001 - stale socket after a freeze, server logout, ...
            logger.info("imap: cached connection for %s failed its probe (%s)", conn.alias, type(exc).__name__)
            return False
        return not conn.dead

    def _activate(self, conn: _Conn | _Connecting) -> None:
        with self._lock:
            self._active.setdefault(conn.alias, set()).add(conn)

    def _deactivate(self, conn: _Conn | _Connecting) -> None:
        """Remove from the active set; the caller holds ``self._lock``."""
        active = self._active.get(conn.alias)
        if active is not None:
            active.discard(conn)
            if not active:
                del self._active[conn.alias]

    def _promote(self, handle: _Connecting, conn: _Conn) -> None:
        """Swap the opening handle for the finished connection in the active set, atomically, so
        an abort lands on one or the other."""
        with self._lock:
            self._deactivate(handle)
            self._active.setdefault(conn.alias, set()).add(conn)
            if handle.dead:
                conn.dead = True

    def _checkin(self, conn: _Conn, healthy: bool) -> None:
        with self._lock:
            self._deactivate(conn)
            keep = healthy and not conn.dead and self._reuse_seconds > 0
            replaced = None
            if keep:
                conn.last_used = self._clock()
                replaced = self._idle.get(conn.alias)
                self._idle[conn.alias] = conn
        if not keep:
            conn.dead = True
            conn.shutdown()
        elif replaced is not None and replaced is not conn:
            replaced.shutdown()

    # ---------------------------------------------------------------- connect and login

    def _breaker_open(self, alias: str, fingerprint: bytes) -> bool:
        with self._lock:
            entry = self._breaker.get(alias)
            if entry is None:
                return False
            until, failed = entry
            if self._clock() >= until:
                del self._breaker[alias]
                return False
            return hmac.compare_digest(failed, fingerprint)

    def _trip_breaker(self, alias: str, fingerprint: bytes) -> None:
        with self._lock:
            self._breaker[alias] = (self._clock() + self._breaker_seconds, fingerprint)

    def _connect(self, account: Account, password: Secret, key: tuple, fingerprint: bytes, deadline: float) -> _Conn:
        """A new, logged-in connection, registered as active (so ``abort`` reaches every step)."""
        alias = account.alias
        if self._breaker_open(alias, fingerprint):
            raise AuthFailed(login_attempted=False)
        started = self._clock()
        budget = min(CONNECT_TIMEOUT, deadline - started)
        if budget <= 0:
            raise MailTimeout()
        login_deadline = started + budget
        endpoint = account.imap
        if endpoint.tls not in (TLS_IMPLICIT, TLS_STARTTLS):  # the parser allows nothing else
            raise Unavailable()

        def remaining() -> float:
            left = login_deadline - self._clock()
            if left <= 0:
                raise MailTimeout()
            return left

        context = self._ssl_context()
        handle = _Connecting(alias)
        self._activate(handle)
        try:
            try:
                client = self._factory(endpoint.host, endpoint.port, endpoint.tls == TLS_IMPLICIT, context,
                                       remaining, handle.track)
            except MailError:
                raise
            except Exception as exc:  # noqa: BLE001 - DNS, refused, TLS verification, timeout, greeting
                raise self._failure(alias, "connect", exc) from None
            session = _ReadOnlySession(client)
            handle.attach(session)
            session.set_timeout(remaining())
            if endpoint.tls == TLS_STARTTLS:
                if b"STARTTLS" not in session.capabilities():
                    logger.warning("imap: %s does not offer STARTTLS; not continuing in plaintext", alias)
                    raise Unavailable()
                session.set_timeout(remaining())
                session.starttls(context)  # raises unless the upgrade and verification succeed
            session.set_timeout(remaining())
            capabilities = session.capabilities()  # after STARTTLS: the library re-reads them
            if b"LOGINDISABLED" in capabilities:
                logger.warning("imap: %s has LOGIN disabled", alias)
                raise Unavailable()
            session.set_timeout(remaining())
            try:
                session.login(account.username, password.reveal())
            except LoginError as exc:
                refusal = _login_refusal(exc)
                if refusal == "rejected":
                    self._trip_breaker(alias, fingerprint)
                    logger.warning("imap: login rejected for %s; not retrying this password for %ds",
                                   alias, int(self._breaker_seconds))
                    raise AuthFailed(login_attempted=True) from None
                if refusal == "transient":
                    logger.warning("imap: login temporarily refused for %s", alias)
                    raise Unavailable() from None
                raise
            session.set_timeout(remaining())
            capabilities = session.capabilities()  # servers may announce more after login
        except MailError:
            self._abandon(handle)
            raise
        except Exception as exc:  # noqa: BLE001 - STARTTLS refused, TLS failure, timeout, protocol
            self._abandon(handle)
            raise self._failure(alias, "connect", exc) from None
        conn = _Conn(alias=alias, key=key, session=session, capabilities=capabilities, last_used=self._clock())
        self._promote(handle, conn)
        return conn

    def _abandon(self, handle: _Connecting) -> None:
        with self._lock:
            self._deactivate(handle)
        handle.shutdown()

    def _fallback(self, conn: _Conn, deadline: float, uid: int, cap: int, size: int | None, common: dict) -> MessageDetail:
        """BODYSTRUCTURE unusable: parse the first ``cap`` bytes of the message with stdlib ``email``."""
        fetched = self._command(conn, deadline, conn.session.fetch, [uid], [f"BODY.PEEK[]<0.{cap}>"])
        raw = _section_bytes(fetched.get(uid) or {}, b"BODY[]")[:cap]
        truncated = len(raw) >= cap or (size is not None and size > cap)
        body, ctype, charset, attachments = _parse_fallback(raw)
        return MessageDetail(**common, body=body, body_content_type=ctype, body_charset=charset,
                             body_truncated=truncated, attachments=attachments)


# ------------------------------------------------------------------ helpers (pure)


def _wire(item: bytes) -> bytes:
    """A search item for the library: our ``Literal`` becomes the library's literal type."""
    return imapclient.literal(bytes(item)) if isinstance(item, Literal) else bytes(item)


def _is_uid(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= UINT32_MAX


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _seen(flags: Any) -> bool:
    try:
        return any(bytes(f).upper() == b"\\SEEN" for f in flags or ())
    except TypeError:
        return False


def _iso(value: Any) -> str | None:
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    try:
        return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, ValueError):
        return None


def _section_bytes(item: dict, prefix: bytes) -> bytes:
    """The value of the one ``BODY[...]`` key starting with ``prefix`` (servers add ``<0>``)."""
    for key, value in item.items():
        if isinstance(key, bytes) and key.upper().startswith(prefix.upper()):
            return bytes(value) if isinstance(value, (bytes, bytearray)) else b""
    return b""


def _text(value: Any) -> str | None:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("ascii", "replace")
    if isinstance(value, str):
        return value
    return None


def _params(value: Any) -> dict[str, str]:
    """A BODYSTRUCTURE parameter list ``(k v k v ...)`` as a lower-cased dict (RFC 2231 joined)."""
    out: dict[str, str] = {}
    if not isinstance(value, (tuple, list)):
        return out
    items = list(value)
    for i in range(0, len(items) - 1, 2):
        name, val = _text(items[i]), _text(items[i + 1])
        if name and val is not None:
            out.setdefault(name.lower(), val)
    return out


def _filename(params: dict[str, str]) -> str | None:
    for key in ("filename", "name"):
        if key in params:
            return params[key]
        extended = f"{key}*"
        if extended in params:  # RFC 2231: charset'language'percent-encoded
            charset, _, value = decode_rfc2231(params[extended])
            # The sanitiser's charset allowlist: no utf-7, unicode_escape or other codec tricks.
            return decode_bytes(unquote_to_bytes(value), charset)
    return None


def _parts(structure: Any) -> list[_Part]:
    """Every leaf of a BODYSTRUCTURE in order; ``_BadStructure`` if it cannot be read."""
    if structure is None:
        raise _BadStructure()
    leaves: list[_Part] = []

    def walk(node: Any, section: str, depth: int) -> None:
        if depth > STRUCTURE_MAX_DEPTH or len(leaves) >= STRUCTURE_MAX_PARTS:
            raise _BadStructure()
        if not isinstance(node, tuple) or not node:
            raise _BadStructure()
        if isinstance(node[0], list):  # multipart: [children], subtype, ...
            if not node[0]:
                raise _BadStructure()
            for index, child in enumerate(node[0], 1):
                walk(child, f"{section}.{index}" if section else str(index), depth + 1)
            return
        maintype = (_text(node[0]) or "").lower()
        content_id = _text(node[3]) if len(node) > 3 else None
        subtype = (_text(node[1]) if len(node) > 1 else "") or ""
        if not re.fullmatch(r"[a-z0-9][a-z0-9.+-]{0,63}", maintype) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+-]{0,126}", subtype):
            raise _BadStructure()
        subtype = subtype.lower()
        params = _params(node[2]) if len(node) > 2 else {}
        encoding = ((_text(node[5]) if len(node) > 5 else None) or "7bit").lower()
        size = _int(node[6]) if len(node) > 6 else None
        # Extension data follows the fixed fields: text/* has a line count, message/rfc822 has
        # envelope, body and line count, before md5 and disposition.
        disposition_index = 9 if maintype == "text" else 11 if (maintype, subtype) == ("message", "rfc822") else 8
        disposition = node[disposition_index] if len(node) > disposition_index else None
        kind, disp_params = None, {}
        if isinstance(disposition, tuple) and disposition:
            kind = (_text(disposition[0]) or "").lower()
            disp_params = _params(disposition[1]) if len(disposition) > 1 else {}
        filename = _filename(disp_params) or _filename(params)
        leaves.append(_Part(
            section=section or "1", maintype=maintype, subtype=subtype, charset=params.get("charset"),
            encoding=encoding, size=size, filename=filename, attachment=kind == "attachment",
            embedded=kind == "inline" and bool(content_id and content_id.strip()),
        ))

    try:
        walk(structure, "", 0)
    except _BadStructure:
        raise
    except Exception:  # noqa: BLE001 - any odd shape from a hostile server or message
        raise _BadStructure() from None
    return leaves


def _choose_body(parts: list[_Part]) -> _Part | None:
    """The first inline ``text/plain`` part, else the first inline ``text/html``."""
    for subtype in ("plain", "html"):
        for part in parts:
            if part.maintype == "text" and part.subtype == subtype and not part.attachment and not part.filename:
                return part
    return None


def _is_attachment(part: _Part) -> bool:
    if part.embedded:
        return False  # an image the HTML shows inline (signature logo), not a file
    return part.attachment or bool(part.filename) or part.maintype not in ("text", "multipart")


def _attachment_count(structure: Any) -> int | None:
    """Attachments in a parsed BODYSTRUCTURE; ``None`` (unknown) if it cannot be used."""
    try:
        parts = _parts(structure)
    except _BadStructure:
        return None
    body = _choose_body(parts)
    return sum(1 for p in parts if p is not body and _is_attachment(p))


def _resolve_folder(listing: list | None, account: Account, logical: str) -> str | None:
    """The real name for ``logical``: configured or preset name if listed, else RFC 6154
    special-use; never a ``\\Noselect`` folder."""
    selectable: dict[str, frozenset[bytes]] = {}
    for entry in listing or ():
        try:
            flags, _, name = entry
            upper = frozenset(bytes(f).upper() for f in flags or ())
        except (TypeError, ValueError):
            continue
        if isinstance(name, str) and not upper & set(_UNSELECTABLE):
            selectable[name] = upper
    configured = account.folders.get(logical) or ("INBOX" if logical == "inbox" else None)
    if configured is not None:
        if logical == "inbox" and configured.upper() == "INBOX":
            return "INBOX"  # RFC 3501: always present, case-insensitive
        if configured in selectable:
            return configured
    if logical in _SPECIAL_USE:
        return next((n for n, flags in selectable.items() if _SPECIAL_USE[logical] in flags), None)
    return None


_B64_JUNK = re.compile(rb"[^A-Za-z0-9+/]")


def _decode_transfer(data: bytes, encoding: str) -> bytes:
    """Remove a content transfer encoding, leniently: the data may be cut at the fetch cap."""
    encoding = (encoding or "").lower()
    if encoding == "base64":
        clean = _B64_JUNK.sub(b"", data)
        if len(clean) % 4 == 1:
            clean = clean[:-1]
        clean += b"=" * (-len(clean) % 4)
        try:
            return base64.b64decode(clean)
        except (binascii.Error, ValueError):
            return b""
    if encoding == "quoted-printable":
        try:
            return quopri.decodestring(data)
        except Exception:  # noqa: BLE001
            return data
    return data


def _parse_fallback(raw: bytes) -> tuple[bytes, str, str | None, tuple[AttachmentInfo, ...]]:
    """Body and attachment list from a (possibly cut) raw message, with stdlib ``email``."""
    try:
        message = email.message_from_bytes(raw, policy=policy.compat32)
        leaves = []
        for depth_count, part in enumerate(message.walk()):
            if depth_count >= STRUCTURE_MAX_PARTS:
                break
            if not part.is_multipart():
                leaves.append(part)
    except Exception:  # noqa: BLE001 - e.g. RecursionError on deep nesting: show the raw text
        _, sep, rest = raw.partition(b"\r\n\r\n")
        if not sep:
            _, sep, rest = raw.partition(b"\n\n")
        return (rest if sep else b""), "text/plain", None, ()
    chosen = None
    for subtype in ("plain", "html"):
        for part in leaves:
            if (part.get_content_type() == f"text/{subtype}" and part.get_content_disposition() != "attachment"
                    and not part.get_filename()):
                chosen = part
                break
        if chosen is not None:
            break
    attachments = []
    for part in leaves:
        if part is chosen:
            continue
        try:
            if part.get_content_disposition() == "inline" and (part.get("Content-ID") or "").strip():
                continue  # an embedded image, as in ``_is_attachment``
        except Exception:  # noqa: BLE001 - hostile header shapes
            pass
        if part.get_content_disposition() == "attachment" or part.get_filename() or part.get_content_maintype() != "text":
            try:
                name = part.get_filename()
            except Exception:  # noqa: BLE001
                name = None
            attachments.append(AttachmentInfo(filename=name, content_type=part.get_content_type(), size=-1))
    if chosen is None:
        return b"", "text/plain", None, tuple(attachments)
    try:
        payload = chosen.get_payload(decode=True) or b""
    except Exception:  # noqa: BLE001
        payload = b""
    return payload, chosen.get_content_type(), chosen.get_content_charset(), tuple(attachments)

