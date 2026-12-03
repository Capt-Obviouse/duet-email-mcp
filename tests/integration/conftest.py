"""A throwaway Dovecot for the IMAP integration tests (opt-in: ``IMAP_IT=1``; needs Docker).

The fixture starts one container with a unique name (``duet-email-mcp-it-<random>``) from the
``dovecot/dovecot:2.3.21`` image, publishes IMAPS and IMAP+STARTTLS on random free ports bound to
127.0.0.1 only, and removes exactly that container afterwards. It never lists, stops or touches
any other container. The certificate is self-signed for ``localhost``, made per run with openssl;
the password is random per run. Nothing here connects anywhere but loopback.
"""

from __future__ import annotations

import os
import secrets
import shutil
import socket
import ssl
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

IMAGE = "dovecot/dovecot:2.3.21"
USER = "it-user"

DOVECOT_CONF = """\
protocols = imap
listen = *
mail_home = /srv/mail/%Lu
mail_location = maildir:~/Maildir
mail_uid = 1000
mail_gid = 1000
first_valid_uid = 1000
last_valid_uid = 1000

passdb {{
  driver = static
  args = password={password}
}}
userdb {{
  driver = static
  args = uid=1000 gid=1000 home=/srv/mail/%Lu
}}

ssl = required
ssl_cert = </etc/dovecot/tls/cert.pem
ssl_key = </etc/dovecot/tls/key.pem
ssl_min_protocol = TLSv1.2
disable_plaintext_auth = yes
auth_mechanisms = plain login
auth_failure_delay = 1 secs

namespace inbox {{
  inbox = yes
  separator = /
  mailbox Sent {{
    special_use = \\Sent
    auto = create
  }}
  mailbox Drafts {{
    special_use = \\Drafts
    auto = create
  }}
  mailbox Archive {{
    special_use = \\All
    auto = create
  }}
}}

log_path = /dev/stdout
"""


@dataclass(frozen=True)
class Dovecot:
    name: str
    imaps_port: int
    imap_port: int
    password: str
    cafile: str

    def context(self) -> ssl.SSLContext:
        from app.imap_backend import tls_context

        ctx = tls_context()  # the production context, plus trust in this run's certificate
        ctx.load_verify_locations(cafile=self.cafile)
        return ctx


def pytest_collection_modifyitems(config, items):
    if os.environ.get("IMAP_IT") == "1":
        return
    skip = pytest.mark.skip(reason="IMAP integration tests run only with IMAP_IT=1 (needs Docker)")
    for item in items:
        if "integration" in item.path.parts:
            item.add_marker(skip)


def _run(*args: str, timeout: float = 60) -> str:
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=timeout).stdout


def _port(name: str, inner: int) -> int:
    out = _run("docker", "port", name, f"{inner}/tcp")
    for line in out.splitlines():
        host, _, port = line.strip().rpartition(":")
        if host in ("127.0.0.1", "0.0.0.0"):
            return int(port)
    raise RuntimeError("container port not published")


def _wait_for_greeting(port: int, ctx: ssl.SSLContext, deadline: float) -> None:
    for _ in range(120):  # bounded: at most ~60 s
        if time.monotonic() > deadline:
            break
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
                with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                    tls.settimeout(2)
                    if tls.recv(64).startswith(b"* OK"):
                        return
        except OSError:
            pass
        time.sleep(0.5)
    raise RuntimeError("Dovecot did not come up")


@pytest.fixture(scope="session")
def dovecot(tmp_path_factory) -> Dovecot:
    if shutil.which("docker") is None or shutil.which("openssl") is None:
        pytest.skip("docker and openssl are needed for the IMAP integration tests")
    workdir: Path = tmp_path_factory.mktemp("dovecot")
    tls = workdir / "tls"
    tls.mkdir()
    _run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
         "-keyout", str(tls / "key.pem"), "-out", str(tls / "cert.pem"))
    (tls / "key.pem").chmod(0o644)  # read inside the container; a per-run throwaway key
    password = "it-" + secrets.token_hex(12)
    conf = workdir / "dovecot.conf"
    conf.write_text(DOVECOT_CONF.format(password=password))
    name = f"duet-email-mcp-it-{secrets.token_hex(4)}"
    _run("docker", "run", "-d", "--rm", "--name", name,
         "-p", "127.0.0.1::993", "-p", "127.0.0.1::143",
         "-v", f"{conf}:/etc/dovecot/dovecot.conf:ro",
         "-v", f"{tls}:/etc/dovecot/tls:ro",
         IMAGE, timeout=120)
    try:
        server = Dovecot(name=name, imaps_port=_port(name, 993), imap_port=_port(name, 143),
                         password=password, cafile=str(tls / "cert.pem"))
        _wait_for_greeting(server.imaps_port, server.context(), time.monotonic() + 60)
        yield server
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)  # this container only
