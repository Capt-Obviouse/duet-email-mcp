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
from fake_imap import (
    ALLOWED_METHODS,
    Factory,
    Mailbox,
    Message,
    StructureLost,
    StructureRefused,
    StructureUnreadable,
    basic_leaf,
    multipart,
    refuse_like_the_real_client,
    text_leaf,
)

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
        if call[0] in ("fetch", "fetch_bounded"):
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
                     "fetch", "fetch_bounded", "noop", "logout", "shutdown"}


def test_close_logs_out_idle_connections(backend, factory):
    search(backend)
    backend.close()
    assert ("logout",) in factory.made[0].calls
    search(backend)
    assert len(factory.made) == 2


# ---------------------------------------------------------------- hostile structures (review M1 / W1)


def deep_raw(depth: int) -> bytes:
    """A FETCH response whose BODYSTRUCTURE is ``depth`` multiparts deep (as any sender can make)."""
    leaf = b'("TEXT" "PLAIN" ("CHARSET" "us-ascii") NIL NIL "7BIT" 1 1 NIL NIL NIL NIL)'
    return b"1 (UID 5 BODYSTRUCTURE " + b"(" * depth + leaf + b' "MIXED")' * depth + b")"


def wide_raw(leaves: int) -> bytes:
    leaf = b'("TEXT" "PLAIN" ("CHARSET" "us-ascii") NIL NIL "7BIT" 1 1 NIL NIL NIL NIL)'
    return b"1 (UID 5 BODYSTRUCTURE (" + leaf * leaves + b' "MIXED"))'


class StubImap:
    """Just enough of imaplib for ``BoundedIMAPClient.fetch_bounded``: returns ``raw`` as the
    untagged FETCH data, or raises ``error`` from the read."""

    def __init__(self, raw=None, error=None):
        self.raw, self.error, self.sent = raw, error, []

    def _command(self, *args):
        self.sent.append(args)
        return "A1"

    def _command_complete(self, name, tag):
        if self.error is not None:
            raise self.error
        return "OK", [b"done"]

    def _untagged_response(self, typ, data, name):
        return typ, [self.raw]


def bounded_client(raw=None, error=None):
    from app.imap_backend import BoundedIMAPClient

    client = object.__new__(BoundedIMAPClient)  # no socket: only fetch_bounded is exercised
    client._imap = StubImap(raw, error)
    client.normalise_times = False
    client.use_uid = True
    return client


def test_fetch_bounded_parses_a_normal_structure():
    data = bounded_client(deep_raw(3)).fetch_bounded([5], ["BODYSTRUCTURE"], 4096)
    assert data[5][b"BODYSTRUCTURE"].is_multipart


@pytest.mark.parametrize("raw", [deep_raw(1500), b"1 (UID 5 BODYSTRUCTURE ((((", b"1 (UID 5 BODYSTRUCTURE)"])
def test_fetch_bounded_turns_library_parse_failures_into_unreadable(raw):
    from app.imap_backend import ResponseUnreadable

    with pytest.raises(ResponseUnreadable):  # 1500 deep: RecursionError inside imapclient's parser
        bounded_client(raw).fetch_bounded([5], ["BODYSTRUCTURE"], 10**7)


def test_fetch_bounded_refuses_to_parse_a_wide_structure():
    from app.imap_backend import STRUCTURE_BATCH_MAX, ResponseUnreadable

    raw = wide_raw(10_000)  # ~0.8 MB: about a second of parsing
    assert len(raw) > STRUCTURE_BATCH_MAX
    started = time.monotonic()
    with pytest.raises(ResponseUnreadable):
        bounded_client(raw).fetch_bounded([5], ["BODYSTRUCTURE"], STRUCTURE_BATCH_MAX)
    assert time.monotonic() - started < 0.1  # refused before parsing


def test_fetch_bounded_read_failure_is_lost_but_a_dropped_connection_stays_abort():
    from app.imap_backend import ResponseLost

    with pytest.raises(ResponseLost):  # e.g. imaplib's "got more than 1000000 bytes"
        bounded_client(error=imaplib.IMAP4.error("got more than 1000000 bytes")).fetch_bounded([5], ["BODYSTRUCTURE"], 10)
    with pytest.raises(imaplib.IMAP4.abort):
        bounded_client(error=imaplib.IMAP4.abort("socket error")).fetch_bounded([5], ["BODYSTRUCTURE"], 10)


def test_search_never_parses_bodystructure_with_the_headers(backend, factory):
    search(backend)
    header_fetch = next(c for c in factory.made[0].calls if c[0] == "fetch")
    assert "BODYSTRUCTURE" not in header_fetch[2]
    structure_fetch = next(c for c in factory.made[0].calls if c[0] == "fetch_bounded")
    assert structure_fetch[2] == ("BODYSTRUCTURE",)


REFUSALS = [StructureRefused("NO", b"[SERVERBUG] Internal error"), StructureRefused("BAD", b"Parse error")]


@pytest.mark.parametrize("refusal", REFUSALS)
def test_fetch_bounded_maps_a_tagged_no_or_bad_to_unreadable(refusal):
    from app.imap_backend import ResponseUnreadable

    with pytest.raises(ResponseUnreadable):
        refuse_like_the_real_client(refusal)


@pytest.mark.parametrize("refusal", REFUSALS)
def test_a_refused_structure_keeps_every_search_hit(backend, factory, refusal):
    factory.box.messages["INBOX"][4] = Message(HEADERS, refusal, internal_date=datetime(2026, 11, 4, tzinfo=UTC))
    hits = search(backend)
    assert {h.uid: h.attachments for h in hits} == {4: None, 3: 0, 2: 1, 1: 0}
    assert len(factory.made) == 1


@pytest.mark.parametrize("refusal", REFUSALS)
def test_a_refused_structure_gives_get_message_its_fallback(backend, factory, refusal):
    raw = b"From: a@example.org\r\nContent-Type: text/plain\r\n\r\nfallback text"
    factory.box.messages["INBOX"][22] = Message(HEADERS, refusal, raw=raw, size=len(raw))
    detail = fetch(backend, uid=22)
    assert detail.body == b"fallback text" and len(factory.made) == 1


@pytest.mark.parametrize("hostile", [StructureUnreadable(), StructureLost()])
def test_one_hostile_structure_never_breaks_search(backend, factory, hostile):
    factory.box.messages["INBOX"][4] = Message(HEADERS, hostile, internal_date=datetime(2026, 11, 4, tzinfo=UTC))
    hits = search(backend)
    assert [h.uid for h in hits] == [4, 3, 2, 1]  # every hit, headers intact
    counts = {h.uid: h.attachments for h in hits}
    if isinstance(hostile, StructureUnreadable):  # retried one by one: only that hit is unknown
        assert counts == {4: None, 3: 0, 2: 1, 1: 0}
        assert len(factory.made) == 1
        search(backend)  # the connection is still in step and is reused
        assert len(factory.made) == 1
    else:  # the connection is out of step: every count unknown, the connection dropped
        assert counts == {4: None, 3: None, 2: None, 1: None}
        search(backend)
        assert len(factory.made) == 2


def test_search_structure_phase_out_of_budget_keeps_the_hits(factory, clock):
    def make(*args):
        client = Factory.__call__(factory, *args)
        header_fetch = client.fetch

        def fetch(uids, items):
            out = header_fetch(uids, items)
            clock.now += 30  # the header fetch used up the budget
            return out

        client.fetch = fetch
        return client

    backend = ImapBackend(client_factory=make, clock=clock)
    hits = search(backend)
    assert [h.attachments for h in hits] == [None, None, None]
    assert not any(c[0] == "fetch_bounded" for c in factory.made[0].calls)


@pytest.mark.parametrize("hostile", [StructureUnreadable(), StructureLost(), None])
def test_get_message_with_hostile_structure_takes_the_whole_message_fallback(backend, factory, hostile):
    raw = b"From: a@example.org\r\nContent-Type: text/plain\r\n\r\nfallback text"
    factory.box.messages["INBOX"][20] = Message(HEADERS, hostile, raw=raw, size=len(raw))
    detail = fetch(backend, uid=20)
    assert detail.body == b"fallback text" and detail.headers == HEADERS
    if isinstance(hostile, StructureLost):  # fallback ran on a fresh connection
        assert len(factory.made) == 2 and factory.made[0].socket().closed.is_set()
        assert any(c[0] == "fetch" and c[2] == ("BODY.PEEK[]<0.262144>",) for c in factory.made[1].calls)
    else:
        assert len(factory.made) == 1


def test_get_message_fallback_elsewhere_still_checks_uidvalidity(backend, factory):
    factory.box.messages["INBOX"][21] = Message(HEADERS, StructureLost(), raw=b"x")
    real = Factory.__call__

    def bump_validity(*args):
        client = real(factory, *args)
        if len(factory.made) == 2:
            factory.box.uidvalidity = 8
        return client

    backend._factory = bump_validity
    with pytest.raises(StaleId):
        fetch(backend, uid=21)


# ---------------------------------------------------------------- attachments and names


def test_inline_images_with_content_id_are_not_attachments(backend, factory):
    logo = (b"image", b"png", None, b"<logo@x>", None, b"base64", 900, None, (b"inline", None), None, None)
    no_cid = (b"image", b"png", None, None, None, b"base64", 900, None, (b"inline", (b"filename", b"photo.png")), None, None)
    structure = multipart("related", text_leaf("html"), logo, no_cid)
    factory.box.messages["INBOX"] = {30: Message(HEADERS, structure, {"1": b"<p>hi</p>"})}
    assert search(backend)[0].attachments == 1
    assert [a.filename for a in fetch(backend, uid=30).attachments] == ["photo.png"]


def test_fallback_skips_inline_images_with_content_id(backend, factory):
    raw = (b"Content-Type: multipart/related; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n"
           b"--b\r\nContent-Type: image/png\r\nContent-Disposition: inline\r\nContent-ID: <logo@x>\r\n\r\nxx\r\n"
           b"--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\n\r\nxx\r\n--b--\r\n")
    factory.box.messages["INBOX"][31] = Message(HEADERS, None, raw=raw)
    assert [a.filename for a in fetch(backend, uid=31).attachments] == ["a.pdf"]


@pytest.mark.parametrize("value, expected", [
    (b"utf-7''+AGkAbgB2AG8AaQBjAGU-.pdf", "+AGkAbgB2AG8AaQBjAGU-.pdf"),  # not decoded as UTF-7
    (b"unicode_escape''\\u0041.pdf", "\\u0041.pdf"),
    (b"iso-8859-1''caf%E9.pdf", "café.pdf"),
    (b"utf-8''r%C3%A9sum%C3%A9.pdf", "résumé.pdf"),
])
def test_rfc2231_filename_charset_allowlisted(backend, factory, value, expected):
    leaf = (b"application", b"pdf", None, None, None, b"base64", 10, None, (b"attachment", (b"filename*", value)), None, None)
    factory.box.messages["INBOX"][32] = Message(HEADERS, multipart("mixed", text_leaf(), leaf), {"1": b"x"})
    assert [a.filename for a in fetch(backend, uid=32).attachments] == [expected]


# ---------------------------------------------------------------- folder listings (QA N5)


def test_folder_listing_is_read_again_after_ten_minutes(backend, factory, clock):
    search(backend)
    clock.now += 200
    search(backend)
    clock.now += 200
    search(backend)
    clock.now += 250  # 650 s after the first LIST, idle under the reuse window each time
    search(backend)
    assert len(factory.made) == 1
    assert [c[0] for c in factory.made[0].calls].count("list_folders") == 2


def test_folder_created_after_the_cached_listing_is_found(backend, factory):
    factory.box.folders = [f for f in factory.box.folders if f[2] != "Sent"]
    search(backend)
    factory.box.folders.append(((b"\\HasNoChildren", b"\\Sent"), b"/", "Sent"))
    factory.box.messages["Sent"] = {}
    search(backend, folder="sent")
    assert [c[0] for c in factory.made[0].calls].count("list_folders") == 2


# ---------------------------------------------------------------- login refusals (QA W4 / Security L3)


def login_no(text: bytes) -> LoginError:
    context = imaplib.IMAP4.error(text)
    error = LoginError(str(context))
    error.__context__ = context
    return error


@pytest.mark.parametrize("text", [
    b"[UNAVAILABLE] Temporary authentication failure.",
    b"[INUSE] Mailbox in use",
    b"[LIMIT] Too many connections",
    b"[SERVERBUG] Internal error",
    b"[TRYLATER] busy",
])
def test_transient_login_refusal_is_unavailable_and_trips_nothing(backend, factory, text):
    factory.next_fail = {"login": login_no(text)}
    with pytest.raises(Unavailable) as refused:
        search(backend)
    assert not isinstance(refused.value, AuthFailed)
    search(backend)  # the same password may try again at once
    assert len(factory.made) == 2


@pytest.mark.parametrize("text", [
    b"[AUTHENTICATIONFAILED] Invalid credentials (Failure)",
    b"[ALERT] Application-specific password required",
    b"Login failed.",
    b"[AUTHORIZATIONFAILED] not allowed",
])
def test_definite_login_rejection_trips_the_breaker(backend, factory, text):
    factory.next_fail = {"login": login_no(text)}
    with pytest.raises(AuthFailed) as first:
        search(backend)
    assert first.value.login_attempted is True
    with pytest.raises(AuthFailed) as second:
        search(backend)
    assert second.value.login_attempted is False and len(factory.made) == 1


# ---------------------------------------------------------------- abort while connecting (QA W3)


def test_abort_reaches_a_connection_that_is_still_being_opened(factory):
    backend = ImapBackend(client_factory=None)
    opened = threading.Event()
    sockets = []

    def stalling_factory(host, port, implicit_tls, context, remaining, track):
        sock = FakeSocketForConnect()
        sockets.append(sock)
        track(sock)
        opened.set()
        sock.closed.wait(5)  # a stalled TLS handshake or greeting
        raise OSError("closed while connecting")

    backend._factory = stalling_factory
    errors = []
    thread = threading.Thread(target=lambda: errors.append(_catch(lambda: search(backend))))
    thread.start()
    assert opened.wait(2)
    backend.abort("plain")
    thread.join(2)
    assert not thread.is_alive() and sockets[0].closed.is_set()
    assert isinstance(errors[0], (Unavailable, MailTimeout))
    assert backend._active == {}


def test_socket_tracked_after_abort_is_closed_at_once():
    from app.imap_backend import _Connecting

    handle = _Connecting("plain")
    handle.shutdown()
    sock = FakeSocketForConnect()
    with pytest.raises(MailTimeout):
        handle.track(sock)
    assert sock.closed.is_set()


class FakeSocketForConnect:
    def __init__(self):
        self.closed = threading.Event()

    def shutdown(self, how):
        self.closed.set()

    def close(self):
        self.closed.set()


def _catch(fn):
    try:
        fn()
    except BaseException as exc:  # noqa: BLE001
        return exc
    return None


# ---------------------------------------------------------------- library logging (Security L2)


def test_imapclient_loggers_stay_at_warning_and_redacted_even_with_a_debug_root(monkeypatch, caplog):
    monkeypatch.setenv("AWS_LAMBDA_LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("LOG_LEVEL", "DEBUG")
    root = logging.getLogger()
    monkeypatch.setattr(root, "level", logging.DEBUG)
    ImapBackend()
    trace = logging.getLogger("imapclient.imaplib")
    assert trace.getEffectiveLevel() == logging.WARNING
    assert not trace.isEnabledFor(logging.DEBUG)
    caplog.set_level(logging.DEBUG)  # even if a handler asks for everything
    trace.debug("> b'A1 LOGIN user %s'", "pw-canary")
    logging.getLogger("imapclient").warning("odd response %s", "Subject: canary")
    assert "pw-canary" not in caplog.text and "Subject: canary" not in caplog.text


def test_bounded_client_never_formats_a_protocol_trace():
    from app.imap_backend import _discard

    assert _discard("> b'A1 LOGIN u p'") is None


def test_fallback_on_a_message_the_parser_cannot_nest_shows_the_raw_text(backend, factory):
    depth = 1500
    raw = b"Subject: deep\r\nContent-Type: multipart/mixed; boundary=b0\r\n\r\n"
    raw += b"".join(b"--b%d\r\nContent-Type: multipart/mixed; boundary=b%d\r\n\r\n" % (i, i + 1) for i in range(depth))
    raw += b"--b%d\r\nContent-Type: text/plain\r\n\r\nDEEP_BODY\r\n" % depth
    factory.box.messages["INBOX"][40] = Message(HEADERS, StructureUnreadable(), raw=raw)
    detail = fetch(backend, uid=40)  # stdlib email raises RecursionError on this nesting
    assert b"DEEP_BODY" in detail.body and detail.body_content_type == "text/plain"
