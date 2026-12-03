"""``ImapBackend`` over real loopback sockets with real TLS and the real ``imapclient``: stalls in
the connect phase and mid-command end in ``timeout`` within the budget, ``abort`` frees a blocked
worker, and an all-account search lists the stalled mailbox as skipped while the others return
(review W2, W3). The server is ``stall_server.py`` on 127.0.0.1; nothing else is contacted."""

from __future__ import annotations

import json
import threading
import time

import pytest

from app.accounts import AccountAccess, parse_accounts
from app.auth import API_KEY_TOKEN
from app.backend import SearchCriteria
from app.credentials import CredentialStore, Secret
from app.errors import MailTimeout, Unavailable
from app.imap_backend import ImapBackend, _imapclient_factory, tls_context
from app.service import MailService
from app.ssm_params import ParameterReader
from conftest import ACCOUNTS_PARAM, LIMITS_PARAM, PREFIX, SECRET_ID, FakeSecrets, FakeSSM
from fake_imap import Factory, Mailbox, Message, text_leaf
from stall_server import StallServer, make_certificate

SLACK = 1.5  # scheduling and TLS set-up on a busy box


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    try:
        return make_certificate(tmp_path_factory.mktemp("stall-tls"))
    except Exception:  # noqa: BLE001
        pytest.skip("openssl is needed for the real-socket tests")


@pytest.fixture
def server_for(certificate):
    servers: list[StallServer] = []

    def start(**kwargs) -> StallServer:
        server = StallServer(*certificate, **kwargs)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.stop()


def trusting_context(certificate):
    def context():
        ctx = tls_context()  # the production context, plus trust in this throwaway certificate
        ctx.load_verify_locations(cafile=str(certificate[0]))
        return ctx
    return context


def account(port: int, alias: str = "stalled"):
    return parse_accounts(json.dumps({alias: {
        "provider": "generic", "address": "me@example.info",
        "imap": {"host": "localhost", "port": port, "tls": "implicit"},
    }}))[alias]


def mail_threads() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name.startswith("mail") and t.is_alive()]


def run_search(backend, acct, timeout):
    return backend.search(acct, Secret("pw"), "inbox", SearchCriteria(), 10, allowed=(acct.alias,), timeout=timeout)


@pytest.mark.parametrize("mode", ["silent", "no_greeting"])
def test_connect_phase_stall_ends_in_timeout_within_the_budget(server_for, certificate, mode):
    server = server_for(mode=mode)
    backend = ImapBackend(ssl_context=trusting_context(certificate))
    started = time.monotonic()
    with pytest.raises(MailTimeout):
        run_search(backend, account(server.port), timeout=1.0)
    assert time.monotonic() - started < 1.0 + SLACK
    assert server.closed.wait(2)  # the socket was let go, not left open
    assert backend._active == {}


def test_mid_command_stall_ends_in_timeout_and_the_socket_is_closed(server_for, certificate):
    server = server_for(stall_on="UID SEARCH")
    backend = ImapBackend(ssl_context=trusting_context(certificate))
    started = time.monotonic()
    with pytest.raises(MailTimeout):
        run_search(backend, account(server.port), timeout=1.5)
    assert server.stalled.is_set()
    assert time.monotonic() - started < 1.5 + SLACK
    assert server.closed.wait(2)
    assert backend._idle == {} and backend._active == {}  # never cached after a timeout


@pytest.mark.parametrize("mode, stall_on", [("stall_on", "UID SEARCH"), ("no_greeting", ""), ("silent", "")])
def test_abort_frees_a_worker_blocked_on_a_real_socket(server_for, certificate, mode, stall_on):
    server = server_for(mode=mode, stall_on=stall_on or "UID SEARCH")
    backend = ImapBackend(ssl_context=trusting_context(certificate))
    acct = account(server.port)
    outcome: list[BaseException | None] = []

    def worker():
        try:
            run_search(backend, acct, timeout=30.0)  # far longer than the test: only abort ends it
            outcome.append(None)
        except BaseException as exc:  # noqa: BLE001
            outcome.append(exc)

    thread = threading.Thread(target=worker, name="mail-test-worker")
    thread.start()
    point = server.stalled if mode == "stall_on" else server.connected
    assert point.wait(5)
    time.sleep(0.2)  # let the client block in its read
    aborted_at = time.monotonic()
    backend.abort(acct.alias)
    thread.join(3)
    assert not thread.is_alive(), "abort did not unblock the worker"
    assert time.monotonic() - aborted_at < 2.0
    assert isinstance(outcome[0], (MailTimeout, Unavailable))
    assert server.closed.wait(2)
    assert backend._active == {} and backend._idle == {}


def test_late_connect_never_logs_in(server_for, certificate):
    """A greeting that arrives after the budget: the worker gives up before LOGIN is sent."""
    server = server_for(stall_on="LOGIN")
    clock_offset = [0.0]
    backend = ImapBackend(ssl_context=trusting_context(certificate),
                          clock=lambda: time.monotonic() + clock_offset[0])
    real = _imapclient_factory

    def slow_factory(*args):
        client = real(*args)
        clock_offset[0] += 60  # the connect phase "took" past every budget
        return client

    backend._factory = slow_factory
    with pytest.raises(MailTimeout):
        run_search(backend, account(server.port), timeout=5.0)
    assert not any(b"LOGIN" in c.upper() for c in server.commands)


def test_all_account_search_skips_the_stalled_mailbox_and_returns_the_others(server_for, certificate):
    server = server_for(stall_on="UID SEARCH")
    accounts = {
        "stalled": {"provider": "generic", "address": "me@example.info",
                    "imap": {"host": "localhost", "port": server.port, "tls": "implicit"}},
        "healthy": {"provider": "generic", "address": "me@example.info",
                    "imap": {"host": "imap.example.info", "port": 993, "tls": "implicit"}},
    }
    box = Mailbox()
    box.messages["INBOX"] = {1: Message(b"From: a@example.org\r\nSubject: hi\r\n\r\n", text_leaf(), {"1": b"x"})}
    fake = Factory(box)

    def factory(host, *args):
        return _imapclient_factory(host, *args) if host == "localhost" else fake(host, *args)

    backend = ImapBackend(client_factory=factory, ssl_context=trusting_context(certificate))
    ssm = FakeSSM({ACCOUNTS_PARAM: json.dumps(accounts), LIMITS_PARAM: "{}"})
    creds = CredentialStore(SECRET_ID, fetch=FakeSecrets(json.dumps({"stalled": "pw", "healthy": "pw-good"})))
    service = MailService(AccountAccess(PREFIX, ParameterReader(fetch=ssm)), creds, lambda: backend,
                          search_deadline=2.0)
    before = set(mail_threads())
    started = time.monotonic()
    out = service.search_messages(API_KEY_TOKEN)
    assert time.monotonic() - started < 2.0 + SLACK
    assert out["skipped"] == [{"account": "stalled", "reason": "timeout"}]
    assert [r["account"] for r in out["results"]] == ["healthy"]
    assert server.closed.wait(2)  # the stalled worker's socket was shut down by abort
    for _ in range(40):  # and no worker thread outlives the request by more than a moment
        if not (set(mail_threads()) - before):
            break
        time.sleep(0.05)
    assert not (set(mail_threads()) - before)
