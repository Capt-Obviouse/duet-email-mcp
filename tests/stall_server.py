"""A loopback IMAPS server that stalls on purpose (unit tests of real-socket timeouts and abort).

Listens on 127.0.0.1 only, with a throwaway self-signed certificate for ``localhost``. Modes:

- ``silent``: accepts the TCP connection and never speaks (the client's TLS handshake stalls).
- ``no_greeting``: completes the TLS handshake, then never sends the IMAP greeting.
- ``stall_on=<COMMAND>``: a minimal scripted IMAP server that answers ``CAPABILITY``, ``LOGIN``,
  ``LIST``, ``EXAMINE``, ``NOOP`` and ``LOGOUT``, and goes silent when it receives the named
  command (for example ``UID SEARCH``).

``closed`` is set when the server sees the client's side of a connection close, so a test can
prove the backend let go of its socket. Nothing here connects anywhere.
"""

from __future__ import annotations

import re
import shutil
import socket
import ssl
import subprocess
import threading
from pathlib import Path


def make_certificate(directory: Path) -> tuple[Path, Path]:
    """A self-signed certificate and key for ``localhost`` (needs the openssl CLI)."""
    if shutil.which("openssl") is None:
        raise RuntimeError("openssl is needed")
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost", "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True, timeout=60,
    )
    return cert, key


class StallServer:
    def __init__(self, cert: Path, key: Path, *, mode: str = "stall_on", stall_on: str = "UID SEARCH"):
        self.mode = mode
        self.stall_on = stall_on.upper().encode()
        self.context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        self.context.load_cert_chain(str(cert), str(key))
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.connected = threading.Event()
        self.stalled = threading.Event()  # the stall point was reached
        self.closed = threading.Event()  # the client closed its side
        self.commands: list[bytes] = []
        self._release = threading.Event()
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(target=self._accept, daemon=True)
        self._accept_thread.start()

    def stop(self) -> None:
        self._release.set()
        try:
            self.listener.close()
        except OSError:
            pass
        for thread in self._threads:
            thread.join(2)

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            thread = threading.Thread(target=self._serve, args=(conn,), daemon=True)
            self._threads.append(thread)
            thread.start()

    def _wait_for_close(self, sock: socket.socket) -> None:
        """Stall: read until the client goes away (or the test ends), answering nothing."""
        self.stalled.set()
        sock.settimeout(0.2)
        while not self._release.is_set():
            try:
                if sock.recv(4096) == b"":
                    break
            except (TimeoutError, socket.timeout):
                continue
            except (OSError, ssl.SSLError):
                break
        self.closed.set()

    def _serve(self, raw: socket.socket) -> None:
        self.connected.set()
        try:
            if self.mode == "silent":
                self._wait_for_close(raw)
                return
            raw.settimeout(5)
            try:
                sock = self.context.wrap_socket(raw, server_side=True)
            except (OSError, ssl.SSLError):
                self.closed.set()
                return
            if self.mode == "no_greeting":
                self._wait_for_close(sock)
                return
            self._script(sock)
        finally:
            try:
                raw.close()
            except OSError:
                pass

    def _script(self, sock: socket.socket) -> None:
        sock.sendall(b"* OK ready\r\n")
        reader = sock.makefile("rb")
        while not self._release.is_set():
            try:
                line = reader.readline()
            except (OSError, ssl.SSLError):
                break
            if not line:
                break
            self.commands.append(line)
            match = re.match(rb"(\S+) (.*?)\r?\n$", line, re.S)
            if not match:
                continue
            tag, rest = match.group(1), match.group(2).upper()
            if rest.startswith(self.stall_on):
                self._wait_for_close(sock)
                return
            command = rest.split(b" ")[0]
            if command == b"CAPABILITY":
                reply = b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n" + tag + b" OK done\r\n"
            elif command == b"LOGIN":
                reply = tag + b" OK logged in\r\n"
            elif command == b"LIST":
                reply = b'* LIST (\\HasNoChildren) "/" INBOX\r\n' + tag + b" OK done\r\n"
            elif command == b"EXAMINE":
                reply = b"* 1 EXISTS\r\n* OK [UIDVALIDITY 5] ok\r\n" + tag + b" OK [READ-ONLY] done\r\n"
            elif command == b"UID" and rest.startswith(b"UID SEARCH"):
                reply = b"* SEARCH\r\n" + tag + b" OK done\r\n"
            elif command == b"NOOP":
                reply = tag + b" OK\r\n"
            elif command == b"LOGOUT":
                sock.sendall(b"* BYE\r\n" + tag + b" OK\r\n")
                break
            else:
                reply = tag + b" BAD unknown\r\n"
            try:
                sock.sendall(reply)
            except (OSError, ssl.SSLError):
                break
        self.closed.set()
