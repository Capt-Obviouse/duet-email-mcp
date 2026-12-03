"""A scripted stand-in for ``imapclient.IMAPClient`` (unit tests only; no sockets).

It records every method called, so tests can assert that nothing outside the read-only set
(``STORE``, ``APPEND``, ``EXPUNGE``, ``COPY``, ``MOVE``, read-write ``SELECT``, ...) is ever used:
any attribute not defined here is recorded as ``forbidden:<name>`` and raises.
"""

from __future__ import annotations

import imaplib
import re
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime

from imapclient.exceptions import LoginError

from app.imap_backend import ResponseLost, ResponseUnreadable

ALLOWED_METHODS = {
    "capabilities", "starttls", "login", "list_folders", "select_folder", "search", "fetch",
    "noop", "logout", "shutdown", "socket", "fetch_bounded",
}


class StructureUnreadable:
    """A ``Message.structure`` that the real client would refuse to parse (too deep, too wide)."""


class StructureRefused:
    """A ``Message.structure`` the server answers with a tagged ``NO``/``BAD`` completion; the
    real ``BoundedIMAPClient.fetch_bounded`` turns that into ``ResponseUnreadable``."""

    def __init__(self, typ: str = "NO", text: bytes = b"[SERVERBUG] Internal error"):
        self.typ, self.text = typ, text


class StructureLost:
    """A ``Message.structure`` the real client could not even read (connection out of step)."""


def text_leaf(subtype: str = "plain", *, charset: str = "utf-8", encoding: str = "7bit", size: int = 10,
              disposition=None, name: str | None = None) -> tuple:
    params = (b"charset", charset.encode()) + ((b"name", name.encode()) if name else ())
    return (b"text", subtype.encode(), params, None, None, encoding.encode(), size, 1, None, disposition, None, None)


def basic_leaf(maintype: str, subtype: str, *, size: int = 100, filename: str | None = None,
               disposition: str = "attachment") -> tuple:
    disp = (disposition.encode(), (b"filename", filename.encode()) if filename else None)
    return (maintype.encode(), subtype.encode(), None, None, None, b"base64", size, None, disp, None, None)


def multipart(subtype: str, *children: tuple) -> tuple:
    return (list(children), subtype.encode(), None, None, None, None)


FAKE_LOGIN_OK = "pw-good"  # fake value for the fake server


@dataclass
class Message:
    headers: bytes
    structure: object = None
    parts: dict[str, bytes] = field(default_factory=dict)  # section -> raw (encoded) bytes
    raw: bytes = b""  # the whole message, for BODY[]
    flags: tuple[bytes, ...] = ()
    internal_date: datetime = field(default_factory=lambda: datetime(2026, 11, 20, 9, 30, tzinfo=UTC))
    size: int = 1000


@dataclass
class Mailbox:
    """What the fake server holds, shared by every connection a factory makes."""

    folders: list[tuple[tuple[bytes, ...], bytes, str]] = field(default_factory=lambda: [
        ((b"\\HasNoChildren",), b"/", "INBOX"),
        ((b"\\HasNoChildren", b"\\Sent"), b"/", "Sent"),
        ((b"\\HasNoChildren", b"\\Drafts"), b"/", "Drafts"),
    ])
    uidvalidity: int = 7
    messages: dict[str, dict[int, Message]] = field(default_factory=dict)  # folder -> uid -> message
    capabilities: tuple[bytes, ...] = (b"IMAP4REV1", b"AUTH=PLAIN")
    starttls_capabilities: tuple[bytes, ...] = (b"IMAP4REV1", b"STARTTLS", b"LOGINDISABLED")
    password: str = FAKE_LOGIN_OK
    search_result: list[int] | None = None  # None: every uid in the folder


class FakeSocket:
    def __init__(self, client: FakeIMAP):
        self.client = client
        self.timeouts: list[float] = []
        self.closed = threading.Event()

    def settimeout(self, value: float) -> None:
        self.timeouts.append(value)

    def shutdown(self, how: int) -> None:
        self.closed.set()


class FakeIMAP:
    """One connection. ``fail`` maps a method name to an exception to raise, ``block`` names a
    method that waits until the socket is shut down (as a real blocked read would)."""

    def __init__(self, box: Mailbox, *, implicit_tls: bool, fail: dict | None = None, block: str | None = None):
        self.box = box
        self.calls: list[tuple] = []
        self.tls = implicit_tls
        self.logged_in = False
        self.selected: str | None = None
        self.fail = dict(fail or {})
        self.block = block
        self.normalise_times = True
        self._socket = FakeSocket(self)

    def __getattr__(self, name: str):
        if name.startswith("_"):
            raise AttributeError(name)
        self.__dict__.setdefault("calls", []).append((f"forbidden:{name}",))
        raise AssertionError(f"forbidden IMAP method {name}")

    def _enter(self, name: str, *args) -> None:
        self.calls.append((name, *args))
        if self._socket.closed.is_set():
            raise OSError("socket closed")
        if self.block == name:
            self._socket.closed.wait(10)
            raise OSError("socket shut down while blocked")
        if name in self.fail:
            raise self.fail[name]

    def socket(self) -> FakeSocket:
        return self._socket

    def capabilities(self):
        self._enter("capabilities")
        return self.box.capabilities if self.tls or self.logged_in else self.box.starttls_capabilities

    def starttls(self, context):
        self._enter("starttls", context)
        self.tls = True

    def login(self, username, password):
        self._enter("login", username)
        if not self.tls:
            raise AssertionError("credential sent without TLS")
        if password != self.box.password:
            try:
                raise imaplib.IMAP4.error(b"[AUTHENTICATIONFAILED] Invalid credentials (Failure)")
            except imaplib.IMAP4.error as exc:
                raise LoginError(str(exc))
        self.logged_in = True

    def list_folders(self):
        self._enter("list_folders")
        return list(self.box.folders)

    def select_folder(self, name, readonly=False):
        self._enter("select_folder", name, readonly)
        if not readonly:
            raise AssertionError("read-write SELECT")
        if name not in {f[2] for f in self.box.folders}:
            raise imaplib.IMAP4.error("select failed: no such mailbox")
        self.selected = name
        return {b"UIDVALIDITY": self.box.uidvalidity, b"EXISTS": len(self._folder())}

    def _folder(self) -> dict[int, Message]:
        return self.box.messages.get(self.selected or "", {})

    def search(self, criteria, charset=None):
        self._enter("search", criteria, charset)
        if self.box.search_result is not None:
            return list(self.box.search_result)
        return list(self._folder())

    def fetch(self, uids, items):
        self._enter("fetch", tuple(uids), tuple(items))
        out = {}
        for uid in uids:
            message = self._folder().get(uid)
            if message is None:
                continue
            data = {b"SEQ": uid}
            for item in items:
                data.update(self._item(message, item))
            out[uid] = data
        return out

    @staticmethod
    def _item(message: Message, item: str) -> dict:
        if item == "FLAGS":
            return {b"FLAGS": message.flags}
        if item == "INTERNALDATE":
            return {b"INTERNALDATE": message.internal_date}
        if item == "RFC822.SIZE":
            return {b"RFC822.SIZE": message.size}
        if item == "BODYSTRUCTURE":
            return {b"BODYSTRUCTURE": message.structure}
        m = re.fullmatch(r"BODY\.PEEK\[(.*)\](?:<0\.(\d+)>)?", item)
        assert m, item
        section, cap = m.group(1), int(m.group(2) or 10**9)
        if section.startswith("HEADER"):
            data = message.headers
        elif section == "":
            data = message.raw
        else:
            data = message.parts.get(section, b"")
        key = f"BODY[{section}]<0>" if m.group(2) else f"BODY[{section}]"
        return {key.encode(): data[:cap]}

    def fetch_bounded(self, uids, items, max_bytes):
        """Like ``BoundedIMAPClient.fetch_bounded``: the whole response is read first, then a
        structure marked unreadable or lost raises as the real client would."""
        self._enter("fetch_bounded", tuple(uids), tuple(items), max_bytes)
        out = {}
        for uid in uids:
            message = self._folder().get(uid)
            if message is None:
                continue
            data = {b"SEQ": uid}
            for item in items:
                data.update(self._item(message, item))
            out[uid] = data
        structures = [d.get(b"BODYSTRUCTURE") for d in out.values()]
        for s in structures:
            if isinstance(s, StructureRefused):
                refuse_like_the_real_client(s)
        if any(isinstance(s, StructureLost) for s in structures):
            raise ResponseLost()
        if any(isinstance(s, StructureUnreadable) for s in structures):
            raise ResponseUnreadable()
        return out

    def noop(self):
        self._enter("noop")

    def logout(self):
        self._enter("logout")

    def shutdown(self):
        self.calls.append(("shutdown",))
        self._socket.closed.set()


class Factory:
    """``client_factory`` for ``ImapBackend``: makes ``FakeIMAP`` connections on one mailbox."""

    def __init__(self, box: Mailbox | None = None):
        self.box = box or Mailbox()
        self.made: list[FakeIMAP] = []
        self.args: list[tuple] = []
        self.connect_error: Exception | None = None
        self.next_fail: dict | None = None
        self.next_block: str | None = None

    def __call__(self, host, port, implicit_tls, context, remaining, track):
        self.args.append((host, port, implicit_tls, context, remaining()))
        if self.connect_error is not None:
            raise self.connect_error
        client = FakeIMAP(self.box, implicit_tls=implicit_tls, fail=self.next_fail, block=self.next_block)
        self.next_fail, self.next_block = None, None
        self.made.append(client)
        track(client.socket())
        return client

    def all_calls(self) -> list[tuple]:
        return [c for client in self.made for c in client.calls]





class _RefusingImap:
    def __init__(self, typ: str, text: bytes):
        self.typ, self.text = typ, text

    def _command(self, *args):
        return "A1"

    def _command_complete(self, name, tag):
        return self.typ, [self.text]


def refuse_like_the_real_client(refusal: StructureRefused) -> None:
    from app.imap_backend import BoundedIMAPClient

    client = object.__new__(BoundedIMAPClient)
    client._imap = _RefusingImap(refusal.typ, refusal.text)
    client.normalise_times = False
    client.use_uid = True
    client.fetch_bounded([1], ["BODYSTRUCTURE"], 4096)
