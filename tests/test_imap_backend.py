"""``ImapBackend`` against a scripted IMAP client (design sections 3 to 5, 8, 12). No sockets."""

from __future__ import annotations

import base64
import imaplib
import json
import logging
import socket
import ssl
import threading
import time
from datetime import UTC, date, datetime

import imapclient
import pytest
from imapclient.exceptions import LoginError

from app.accounts import parse_accounts
from app.backend import SearchCriteria
from app.credentials import Secret
from app.errors import AuthFailed, FolderMissing, Forbidden, MailTimeout, NotFound, StaleId, Unavailable
from app.imap_backend import (
    COMMAND_TIMEOUT,
    CONNECT_TIMEOUT,
    PART_FETCH_MAX,
    ForbiddenCommand,
    ImapBackend,
    _ReadOnlySession,
    tls_context,
)
from fake_imap import ALLOWED_METHODS, Factory, Mailbox, Message, basic_leaf, multipart, text_leaf

ACCOUNTS = parse_accounts(json.dumps({
    "plain": {"provider": "generic", "address": "me@example.info",
              "imap": {"host": "imap.example.info", "port": 993, "tls": "implicit"},
              "folders": {"sent": "Sent Items"}},
    "upgrade": {"provider": "generic", "address": "me@example.info",
                "imap": {"host": "imap.example.info", "port": 143, "tls": "starttls"}},
    "google": {"provider": "gmail", "address": "me@example.com"},
    "archive": {"provider": "generic", "address": "me@example.info",
                "imap": {"host": "imap.example.info", "port": 993, "tls": "implicit"},
                "folders": {"all_mail": "Archive"}},
}))
PLAIN, UPGRADE, GOOGLE, ARCHIVE = (ACCOUNTS[a] for a in ("plain", "upgrade", "google", "archive"))
GOOD = Secret("pw-good")
NEW = Secret("pw-new")
BAD = Secret("pw-wrong")
ALL = tuple(ACCOUNTS)

HEADERS = b"From: Sender <s@example.org>\r\nSubject: Hello\r\nDate: Fri, 20 Nov 2026 09:00:00 +0000\r\n\r\n"


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def factory() -> Factory:
    box = Mailbox()
    box.messages["INBOX"] = {
        1: Message(HEADERS, text_leaf(), {"1": b"first"}, flags=(b"\\Seen",),
                   internal_date=datetime(2026, 11, 1, 8, 0, tzinfo=UTC)),
        2: Message(HEADERS, multipart("mixed", text_leaf(), basic_leaf("application", "pdf", filename="a.pdf")),
                   {"1": b"second"}, internal_date=datetime(2026, 11, 2, 8, 0, tzinfo=UTC)),
        3: Message(HEADERS, text_leaf(), {"1": b"third"}, internal_date=datetime(2026, 11, 3, 8, 0, tzinfo=UTC)),
    }
    return Factory(box)


@pytest.fixture
def backend(factory, clock) -> ImapBackend:
    return ImapBackend(client_factory=factory, clock=clock)


def search(backend, account=PLAIN, password=GOOD, folder="inbox", criteria=SearchCriteria(), limit=10, timeout=20.0):
    return backend.search(account, password, folder, criteria, limit, allowed=ALL, timeout=timeout)


def fetch(backend, uid=1, account=PLAIN, password=GOOD, folder="inbox", uidvalidity=7, max_bytes=PART_FETCH_MAX):
    return backend.fetch(account, password, folder, uidvalidity, uid, allowed=ALL, max_bytes=max_bytes, timeout=15.0)


@pytest.fixture(autouse=True)
def only_read_only_commands(factory):
    """After every test: nothing outside the read-only set was called, SELECT was always EXAMINE,
    and every fetched body section was a PEEK."""
    yield
    for call in factory.all_calls():
        assert call[0] in ALLOWED_METHODS, call
        if call[0] == "select_folder":
            assert call[2] is True
        if call[0] == "fetch":
            for item in call[2]:
                assert not item.startswith("BODY[") and "RFC822" != item and "RFC822.TEXT" != item, item


# ---------------------------------------------------------------- TLS


def test_tls_context_verifies_certificate_and_host_with_tls12_minimum():
    ctx = tls_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_implicit_tls_connects_with_tls_and_a_bounded_timeout(backend, factory):
    search(backend)
    host, port, implicit, context, timeout = factory.args[0]
    assert (host, port, implicit) == ("imap.example.info", 993, True)
    assert isinstance(context, ssl.SSLContext) and context.check_hostname
    assert 0 < timeout <= CONNECT_TIMEOUT


def test_starttls_upgrades_before_login_and_rereads_capabilities(backend, factory):
    search(backend, account=UPGRADE)
    assert factory.args[0][2] is False
    names = [c[0] for c in factory.made[0].calls]
    assert names.index("starttls") < names.index("login")
    assert "capabilities" in names[names.index("starttls"):names.index("login")]


def test_starttls_not_offered_fails_closed_without_sending_credentials(backend, factory):
    factory.box.starttls_capabilities = (b"IMAP4REV1", b"AUTH=PLAIN")
    with pytest.raises(Unavailable):
        search(backend, account=UPGRADE)
    names = [c[0] for c in factory.made[0].calls]
    assert "login" not in names and "starttls" not in names and "shutdown" in names


@pytest.mark.parametrize("error", [ssl.SSLError("handshake"), imaplib.IMAP4.error("STARTTLS refused")])
def test_starttls_failure_fails_closed(backend, factory, error):
    factory.next_fail = {"starttls": error}
    with pytest.raises(Unavailable):
        search(backend, account=UPGRADE)
    assert "login" not in [c[0] for c in factory.made[0].calls]


def test_logindisabled_after_upgrade_is_unavailable(backend, factory):
    factory.box.capabilities = (b"IMAP4REV1", b"LOGINDISABLED")
    with pytest.raises(Unavailable):
        search(backend, account=UPGRADE)
    assert "login" not in [c[0] for c in factory.made[0].calls]


@pytest.mark.parametrize("error,expected", [
    (ssl.SSLCertVerificationError("bad cert"), Unavailable),
    (ConnectionRefusedError(), Unavailable),
    (socket.gaierror(), Unavailable),
    (TimeoutError(), MailTimeout),
    (socket.timeout(), MailTimeout),
])
def test_connect_failures_are_fixed_categories(backend, factory, error, expected):
    factory.connect_error = error
    with pytest.raises(expected):
        search(backend)


# ---------------------------------------------------------------- search


def test_search_examines_and_returns_newest_first_with_peeked_headers(backend, factory):
    hits = search(backend, limit=2)
    assert [h.uid for h in hits] == [3, 2]
    assert all(h.uidvalidity == 7 and h.folder == "inbox" and h.account == "plain" for h in hits)
    assert hits[0].internal_date == "2026-11-03T08:00:00Z"
    assert hits[0].headers.startswith(b"From: Sender")
    assert hits[1].attachments == 1 and hits[0].attachments == 0
    assert hits[0].unread is True
    calls = factory.made[0].calls
    assert ("select_folder", "INBOX", True) in calls
    fetch_call = next(c for c in calls if c[0] == "fetch")
    assert fetch_call[1] == (3, 2)
    assert "BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)]<0.16384>" in fetch_call[2]
    search_call = next(c for c in calls if c[0] == "search")
    assert search_call[1:] == (b"ALL", None)


def test_search_flags_seen_and_skips_uids_expunged_meanwhile(backend, factory):
    factory.box.search_result = [1, 99, 0, -4]
    hits = search(backend)
    assert [h.uid for h in hits] == [1]
    assert hits[0].unread is False


def test_search_empty_skips_fetch(backend, factory):
    factory.box.search_result = []
    assert search(backend) == []
    assert "fetch" not in [c[0] for c in factory.made[0].calls]


def test_generic_criteria_are_one_prebuilt_line(backend, factory):
    search(backend, criteria=SearchCriteria(subject="{5}", since=date(2026, 11, 1)))
    call = next(c for c in factory.made[0].calls if c[0] == "search")
    assert call[1:] == (b'SUBJECT "{5}" SINCE 01-Nov-2026', None)


def test_non_ascii_criteria_go_as_imapclient_literals(backend, factory):
    search(backend, criteria=SearchCriteria(subject="Grüße"))
    call = next(c for c in factory.made[0].calls if c[0] == "search")
    criteria, charset = call[1], call[2]
    assert charset == "UTF-8"
    assert criteria[0] == b"SUBJECT" and isinstance(criteria[1], imapclient.literal)
    assert criteria[1] == "Grüße".encode()


def test_gmail_raw_only_when_google_advertises_it(backend, factory):
    crit = SearchCriteria(query="has:attachment", unread_only=True)
    factory.box.folders.append(((b"\\All",), b"/", "[Gmail]/All Mail"))
    search(backend, account=GOOGLE, criteria=crit)
    call = next(c for c in factory.made[0].calls if c[0] == "search")
    assert call[1] == b'UNSEEN' or call[1].startswith(b"TEXT")  # no X-GM-EXT-1 yet: plain SEARCH
    factory.box.capabilities += (b"X-GM-EXT-1",)
    backend.close()
    search(backend, account=GOOGLE, criteria=crit)
    call = next(c for c in factory.made[-1].calls if c[0] == "search")
    assert call[1] == b'X-GM-RAW "has:attachment is:unread"'


def test_non_google_never_uses_gmail_raw_even_if_advertised(backend, factory):
    factory.box.capabilities += (b"X-GM-EXT-1",)
    search(backend, criteria=SearchCriteria(query="x"))
    call = next(c for c in factory.made[0].calls if c[0] == "search")
    assert call[1] == b'TEXT "x"'


# ---------------------------------------------------------------- folders


def test_configured_folder_used_when_listed(backend, factory):
    factory.box.folders.append(((), b"/", "Sent Items"))
    search(backend, folder="sent")
    assert ("select_folder", "Sent Items", True) in factory.made[0].calls


def test_special_use_when_configured_name_is_missing(backend, factory):
    search(backend, folder="sent")  # "Sent Items" configured, server has "Sent" flagged \Sent
    assert ("select_folder", "Sent", True) in factory.made[0].calls


def test_noselect_never_chosen_and_no_match_is_folder_missing(backend, factory):
    factory.box.folders = [((), b"/", "INBOX"), ((b"\\Noselect", b"\\Sent"), b"/", "Sent")]
    with pytest.raises(FolderMissing):
        search(backend, folder="sent")
    assert not any(c[0] == "select_folder" for c in factory.made[0].calls)


def test_all_mail_needs_configuration_or_special_use(backend, factory):
    with pytest.raises(FolderMissing):
        search(backend, folder="all_mail")  # PLAIN has no all_mail mapping
    factory.box.folders.append(((b"\\All",), b"/", "Everything"))
    search(backend, account=ARCHIVE, folder="all_mail")  # configured "Archive" absent: \All used
    assert ("select_folder", "Everything", True) in factory.made[-1].calls


def test_folder_listing_resolved_once_per_connection(backend, factory):
    search(backend)
    search(backend)
    assert [c[0] for c in factory.made[0].calls].count("list_folders") == 1


# ---------------------------------------------------------------- fetch


def test_fetch_prefers_plain_part_lists_attachments_and_never_fetches_them(backend, factory):
    structure = multipart(
        "mixed",
        multipart("alternative", text_leaf("plain", encoding="base64", size=12), text_leaf("html")),
        basic_leaf("application", "pdf", filename="invoice.pdf", size=5000),
        text_leaf("plain", disposition=(b"attachment", (b"filename", b"notes.txt"))),
    )
    factory.box.messages["INBOX"][5] = Message(HEADERS, structure, {"1.1": base64.b64encode(b"hello plain")})
    detail = fetch(backend, uid=5)
    assert detail.body == b"hello plain"
    assert detail.body_content_type == "text/plain" and detail.body_charset == "utf-8"
    assert [(a.filename, a.content_type, a.size) for a in detail.attachments] == [
        ("invoice.pdf", "application/pdf", 5000), ("notes.txt", "text/plain", 10)]
    items = [i for c in factory.made[0].calls if c[0] == "fetch" for i in c[2]]
    assert "BODY.PEEK[1.1]<0.262144>" in items
    assert not any(i.startswith("BODY.PEEK[2") or i.startswith("BODY.PEEK[3") for i in items)
    assert detail.unread_before is True and detail.internal_date == "2026-11-20T09:30:00Z"


def test_fetch_html_only_with_quoted_printable(backend, factory):
    factory.box.messages["INBOX"][6] = Message(
        HEADERS, text_leaf("html", encoding="quoted-printable", charset="iso-8859-1"), {"1": b"<p>caf=E9</p>"})
    detail = fetch(backend, uid=6)
    assert detail.body == b"<p>caf\xe9</p>" and detail.body_content_type == "text/html"
    assert detail.body_charset == "iso-8859-1"


def test_fetch_rfc2231_filename_and_message_rfc822_not_descended(backend, factory):
    inner = (b"message", b"rfc822", None, None, None, b"7bit", 300, None, None, 10, None,
             (b"attachment", (b"filename*", b"utf-8''r%C3%A9sum%C3%A9.eml")))
    factory.box.messages["INBOX"][7] = Message(HEADERS, multipart("mixed", text_leaf(), inner), {"1": b"x"})
    detail = fetch(backend, uid=7)
    assert [(a.filename, a.content_type) for a in detail.attachments] == [("résumé.eml", "message/rfc822")]


def test_fetch_caps_the_part_and_marks_truncation(backend, factory):
    factory.box.messages["INBOX"][8] = Message(HEADERS, text_leaf(size=PART_FETCH_MAX * 4), {"1": b"a" * (PART_FETCH_MAX * 4)})
    detail = fetch(backend, uid=8)
    assert len(detail.body) == PART_FETCH_MAX and detail.body_truncated
    small = fetch(backend, uid=8, max_bytes=100)
    assert len(small.body) == 100 and small.body_truncated
    assert fetch(backend, uid=1).body_truncated is False


def test_fetch_header_block_capped(backend, factory):
    factory.box.messages["INBOX"][9] = Message(b"X-Big: " + b"a" * 200_000 + b"\r\n\r\n", text_leaf(), {"1": b"x"})
    detail = fetch(backend, uid=9)
    assert len(detail.headers) == 65_536
    items = [i for c in factory.made[0].calls if c[0] == "fetch" for i in c[2]]
    assert "BODY.PEEK[HEADER]<0.65536>" in items


def test_uidvalidity_mismatch_is_stale_and_connection_stays_usable(backend, factory):
    with pytest.raises(StaleId):
        fetch(backend, uidvalidity=6)
    fetch(backend)
    assert len(factory.made) == 1


def test_missing_uid_is_not_found(backend, factory):
    with pytest.raises(NotFound):
        fetch(backend, uid=404)


@pytest.mark.parametrize("structure", [
    None,
    "garbage",
    ([],),
    ("text",),
    (b"te xt", b"plain"),
])
def test_unusable_bodystructure_falls_back_to_capped_whole_message(backend, factory, structure):
    raw = (b"From: a@example.org\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
           b"--b\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
           + base64.b64encode(b"fallback body") +
           b"\r\n--b\r\nContent-Type: image/png\r\nContent-Disposition: attachment; filename=p.png\r\n\r\nxx\r\n--b--\r\n")
    factory.box.messages["INBOX"][10] = Message(HEADERS, structure, raw=raw, size=len(raw))
    detail = fetch(backend, uid=10)
    assert detail.body == b"fallback body"
    assert [(a.filename, a.content_type) for a in detail.attachments] == [("p.png", "image/png")]
    items = [i for c in factory.made[0].calls if c[0] == "fetch" for i in c[2]]
    assert "BODY.PEEK[]<0.262144>" in items


def test_too_deep_structure_falls_back(backend, factory):
    node = text_leaf()
    for _ in range(40):
        node = multipart("mixed", node)
    factory.box.messages["INBOX"][11] = Message(HEADERS, node, raw=b"Content-Type: text/plain\r\n\r\nflat")
    assert fetch(backend, uid=11).body == b"flat"


def test_no_text_part_returns_attachments_only(backend, factory):
    factory.box.messages["INBOX"][12] = Message(HEADERS, basic_leaf("image", "png", filename="p.png",
                                                                     disposition="inline"))
    detail = fetch(backend, uid=12)
    assert detail.body == b"" and [a.filename for a in detail.attachments] == ["p.png"]
    assert sum(1 for c in factory.made[0].calls if c[0] == "fetch") == 1


# ---------------------------------------------------------------- connection cache


def test_warm_connection_reused_after_noop(backend, factory):
    search(backend)
    search(backend)
    assert len(factory.made) == 1
    assert [c[0] for c in factory.made[0].calls].count("noop") == 1
    assert [c[0] for c in factory.made[0].calls].count("login") == 1


def test_idle_too_long_reconnects(backend, factory, clock):
    search(backend)
    clock.now += 300
    search(backend)
    assert len(factory.made) == 2
    assert ("shutdown",) in factory.made[0].calls


def test_reuse_disabled(factory, clock):
    backend = ImapBackend(client_factory=factory, clock=clock, reuse_seconds=0)
    search(backend)
    search(backend)
    assert len(factory.made) == 2


def test_failed_noop_reconnects(backend, factory):
    search(backend)
    factory.made[0].fail["noop"] = imaplib.IMAP4.abort("bye")
    search(backend)
    assert len(factory.made) == 2


def test_changed_password_or_endpoint_reconnects(backend, factory):
    factory.box.password = GOOD.reveal()
    search(backend)
    factory.box.password = NEW.reveal()
    search(backend, password=NEW)
    assert len(factory.made) == 2


def test_never_reused_after_an_error(backend, factory):
    search(backend)
    factory.made[0].fail["search"] = imaplib.IMAP4.error("search failed")
    with pytest.raises(Unavailable):
        search(backend)
    search(backend)
    assert len(factory.made) == 2
    assert ("shutdown",) in factory.made[0].calls


def test_never_reused_after_a_command_timeout(backend, factory):
    factory.next_fail = {"fetch": TimeoutError()}
    with pytest.raises(MailTimeout):
        search(backend)
    search(backend)
    assert len(factory.made) == 2


def test_never_reused_when_finished_past_the_deadline(factory, clock):
    backend = ImapBackend(client_factory=factory, clock=clock)
    original = factory.box.messages["INBOX"]

    class Slow(dict):
        def get(self, key, default=None):
            clock.now += 30
            return original.get(key, default)

    factory.box.messages["INBOX"] = Slow(original)
    assert search(backend)  # the last command returned, but after the deadline
    factory.box.messages["INBOX"] = original
    search(backend)
    assert len(factory.made) == 2 and ("shutdown",) in factory.made[0].calls


# ---------------------------------------------------------------- timeouts


def test_every_command_timeout_within_command_cap_and_remaining_budget(backend, factory):
    search(backend, timeout=4.0)
    timeouts = factory.made[0].socket().timeouts
    assert timeouts and all(0 < t <= 4.0 for t in timeouts)
    search(backend, timeout=60.0)
    assert all(t <= COMMAND_TIMEOUT for t in factory.made[0].socket().timeouts)


def test_no_budget_left_is_timeout_without_connecting(backend, factory):
    with pytest.raises(MailTimeout):
        search(backend, timeout=0)
    assert factory.made == []


# ---------------------------------------------------------------- circuit breaker


def test_rejected_login_trips_breaker_for_that_password_only(backend, factory, clock):
    with pytest.raises(AuthFailed) as first:
        search(backend, password=BAD)
    assert first.value.login_attempted is True
    with pytest.raises(AuthFailed) as second:
        search(backend, password=BAD)
    assert second.value.login_attempted is False
    assert len(factory.made) == 1  # no second connection, no second login
    search(backend, password=GOOD)  # a corrected password may try at once
    assert len(factory.made) == 2


def test_breaker_expires(backend, factory, clock):
    with pytest.raises(AuthFailed):
        search(backend, password=BAD)
    clock.now += 599
    with pytest.raises(AuthFailed):
        search(backend, password=BAD)
    clock.now += 2
    with pytest.raises(AuthFailed) as again:
        search(backend, password=BAD)
    assert again.value.login_attempted is True and len(factory.made) == 2


def test_breaker_is_per_alias(backend, factory):
    with pytest.raises(AuthFailed):
        search(backend, password=BAD)
    with pytest.raises(AuthFailed) as other:
        search(backend, account=UPGRADE, password=BAD)
    assert other.value.login_attempted is True


@pytest.mark.parametrize("context", [
    imaplib.IMAP4.abort("socket error: EOF"),
    imaplib.IMAP4.error("LOGIN command error: BAD [b'parse error']"),
    OSError("reset"),
])
def test_dropped_connection_or_bad_during_login_does_not_trip_breaker(backend, factory, context):
    error = LoginError(str(context))
    error.__context__ = context  # as imapclient raises it, inside its except block
    factory.next_fail = {"login": error}
    with pytest.raises(Unavailable):
        search(backend)
    search(backend)  # the same password may try again at once
    assert len(factory.made) == 2


def test_logs_never_carry_password_or_server_text(backend, factory, caplog):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(AuthFailed):
        search(backend, password=BAD)
    factory.connect_error = ssl.SSLCertVerificationError("certificate verify failed: imap.example.info")
    with pytest.raises(Unavailable):
        search(backend, account=UPGRADE)
    text = caplog.text
    assert "pw-wrong" not in text and "Invalid credentials" not in text and "verify failed" not in text
    assert "SSLCertVerificationError" in text


# ---------------------------------------------------------------- abort, guard, allow-list


def test_abort_shuts_a_blocked_worker_down_and_the_connection_is_not_reused(factory):
    backend = ImapBackend(client_factory=factory)  # real clock: a thread really blocks
    factory.next_block = "fetch"
    errors: list[BaseException] = []

    def worker():
        try:
            search(backend)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    thread = threading.Thread(target=worker)
    thread.start()
    for _ in range(200):
        if any(c[0] == "fetch" for c in (factory.made[0].calls if factory.made else [])):
            break
        time.sleep(0.01)
    backend.abort("plain")
    thread.join(5)
    assert not thread.is_alive()
    assert errors and isinstance(errors[0], (Unavailable, MailTimeout))
    assert factory.made[0].socket().closed.is_set()
    search(backend)
    assert len(factory.made) == 2


def test_abort_with_nothing_running_is_harmless(backend):
    backend.abort("plain")


def test_alias_outside_allowed_is_refused_before_any_connection(backend, factory):
    with pytest.raises(Forbidden):
        backend.search(PLAIN, GOOD, "inbox", SearchCriteria(), 10, allowed=("google",), timeout=20)
    with pytest.raises(Forbidden):
        backend.fetch(PLAIN, GOOD, "inbox", 7, 1, allowed=(), max_bytes=10, timeout=20)
    assert factory.made == []


def test_append_draft_is_not_on_the_read_path(backend, factory):
    with pytest.raises(Unavailable):
        backend.append_draft(PLAIN, GOOD, b"x", "<id@example.info>", allowed=ALL, timeout=5)
    assert factory.made == []


@pytest.mark.parametrize("item", [
    "BODY[]", "BODY[1]", "RFC822", "RFC822.TEXT", "BODY.PEEK[1] FLAGS", "+FLAGS (\\Seen)", "BODY.PEEK[TEXT]",
    "BODY.PEEK[1]<0.99999999>", "X-GM-LABELS",
])
def test_session_refuses_fetch_items_outside_the_allowlist(item):
    class Client:
        normalise_times = True

        def fetch(self, *_):
            raise AssertionError("must not be sent")

    with pytest.raises(ForbiddenCommand):
        _ReadOnlySession(Client()).fetch([1], [item])


def test_session_has_no_write_commands():
    names = {n for n in dir(_ReadOnlySession) if not n.startswith("_")}
    assert names <= {"set_timeout", "capabilities", "starttls", "login", "list_folders", "examine", "search",
                     "fetch", "noop", "logout", "shutdown"}


def test_close_logs_out_idle_connections(backend, factory):
    search(backend)
    backend.close()
    assert ("logout",) in factory.made[0].calls
    search(backend)
    assert len(factory.made) == 2
