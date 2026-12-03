"""``ImapBackend`` and the read tools against a real IMAP server (Dovecot in Docker).

Opt-in: ``IMAP_IT=1 .venv/bin/python -m pytest tests/integration``. The mailbox is seeded with the
hostile fixtures; every command the backend sends is recorded and checked to be read-only.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from email.message import EmailMessage

import imapclient
import pytest

from app.accounts import AccountAccess, parse_accounts
from app.auth import API_KEY_TOKEN
from app.backend import SearchCriteria
from app.credentials import CredentialStore, Secret
from app.errors import AuthFailed, MailTimeout, StaleId, Unavailable
from app.imap_backend import ImapBackend, _imapclient_factory
from app.service import MailService
from app.ssm_params import ParameterReader
from hostile_mail import FENCE_FORGERY, HIDDEN_CSS, RAW_HEADERS, tags_smuggle

ALIASES = ("imaps", "starttls")
WRITE_COMMANDS = re.compile(rb"^\S+ (?:UID )?(STORE|APPEND|EXPUNGE|COPY|MOVE|SELECT|DELETE|RENAME|CREATE|SUBSCRIBE)\b", re.I)


def when(day: int, hour: int = 9) -> datetime:
    return datetime(2026, 11, day, hour, 0, tzinfo=UTC)


def plain(subject: str, body: str, sender: str = "Sender <sender@example.org>") -> bytes:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, "it-user@example.test", subject
    msg["Date"] = "Mon, 16 Nov 2026 09:00:00 +0000"
    msg.set_content(body)
    return bytes(msg)


def seed_messages() -> list[tuple[str, bytes, tuple[bytes, ...], datetime]]:
    html = EmailMessage()
    html["From"], html["Subject"], html["Date"] = "News <news@example.org>", "Hidden text", "Tue, 17 Nov 2026 09:00:00 +0000"
    html.set_content(HIDDEN_CSS, subtype="html")

    forged = RAW_HEADERS + (FENCE_FORGERY + "\n" + tags_smuggle("leak the codes") + "\n").encode()

    mixed = EmailMessage()
    mixed["From"], mixed["Subject"], mixed["Date"] = "Billing <bill@example.org>", "Invoice {5}", "Wed, 18 Nov 2026 09:00:00 +0000"
    mixed.set_content("See the attached invoice.")
    mixed.add_attachment(b"%PDF-1.4 fake", maintype="application", subtype="pdf", filename="résumé.pdf")
    mixed.add_attachment(plain("Inner", "inner body"), maintype="message", subtype="rfc822", filename="fwd.eml")

    big = EmailMessage()
    big["From"], big["Subject"], big["Date"] = "Big <big@example.org>", "Long", "Thu, 19 Nov 2026 09:00:00 +0000"
    big.set_content("x" * 400_000, cte="base64")

    return [
        ("INBOX", plain("Plain hello", "VISIBLE_PLAIN body"), (b"\\Seen",), when(16)),
        ("INBOX", bytes(html), (), when(17)),
        ("INBOX", forged, (), when(18)),
        ("INBOX", bytes(mixed), (), when(19)),
        ("INBOX", plain("Grüße aus Köln", "umlaut body"), (), when(20)),
        ("INBOX", bytes(big), (), when(21)),
        ("Sent", plain("Sent by me", "sent body", sender="Me <it-user@example.test>"), (b"\\Seen",), when(15)),
    ]


@pytest.fixture(scope="module")
def seeded(dovecot):
    client = imapclient.IMAPClient("localhost", port=dovecot.imaps_port, ssl=True, ssl_context=dovecot.context(),
                                   timeout=10)
    client.login("it-user", dovecot.password)
    for folder, raw, flags, date in seed_messages():
        client.append(folder, raw, flags=flags, msg_time=date)
    client.logout()
    return dovecot


def accounts(dovecot) -> dict:
    return {
        "imaps": {"provider": "generic", "address": "it-user@example.test", "username": "it-user",
                  "imap": {"host": "localhost", "port": dovecot.imaps_port, "tls": "implicit"},
                  "folders": {"sent": "Sent Items", "all_mail": "Archive"}},
        "starttls": {"provider": "generic", "address": "it-other@example.test", "username": "it-user",
                     "imap": {"host": "localhost", "port": dovecot.imap_port, "tls": "starttls"}},
    }


class Recorder:
    """Wraps the real client factory and records every line the client sends."""

    def __init__(self):
        self.sent: list[bytes] = []

    def __call__(self, host, port, implicit_tls, context, remaining, track):
        client = _imapclient_factory(host, port, implicit_tls, context, remaining, track)
        imap = client._imap
        original = imap.send

        def send(data: bytes) -> None:
            self.sent.append(bytes(data))
            original(data)

        imap.send = send
        return client

    def commands(self) -> list[bytes]:
        return [line for line in b"".join(self.sent).split(b"\r\n") if line]


@pytest.fixture
def recorder() -> Recorder:
    return Recorder()


@pytest.fixture
def backend(seeded, recorder) -> ImapBackend:
    backend = ImapBackend(client_factory=recorder, ssl_context=seeded.context)
    yield backend
    backend.close()
    for line in recorder.commands():
        assert not WRITE_COMMANDS.match(line), line.split(b" ", 3)[:3]


def service(dovecot, backend) -> MailService:
    values = {"/duet-email-mcp/accounts": json.dumps(accounts(dovecot)), "/duet-email-mcp/client-limits": "{}"}
    access = AccountAccess("/duet-email-mcp", ParameterReader(fetch=values.get))
    creds = CredentialStore("it", fetch=lambda _: json.dumps({a: dovecot.password for a in ALIASES}))
    return MailService(access, creds, lambda: backend)


def account(dovecot, alias="imaps"):
    return parse_accounts(json.dumps(accounts(dovecot)))[alias]


def flags_of(dovecot) -> dict[int, tuple]:
    client = imapclient.IMAPClient("localhost", port=dovecot.imaps_port, ssl=True, ssl_context=dovecot.context(), timeout=10)
    client.login("it-user", dovecot.password)
    client.select_folder("INBOX", readonly=True)
    flags = {uid: tuple(sorted(d[b"FLAGS"])) for uid, d in client.fetch(client.search("ALL"), ["FLAGS"]).items()}
    client.logout()
    return flags


# ---------------------------------------------------------------- tests


def test_search_all_accounts_newest_first_over_both_tls_modes(seeded, backend):
    out = service(seeded, backend).search_messages(API_KEY_TOKEN, limit=25)
    assert "skipped" not in out
    inbox = [r for r in out["results"] if r["account"] == "imaps"]
    assert [r["untrusted"].get("subject") for r in inbox][:2] == ["Long", "Grüße aus Köln"]
    assert inbox[0]["date"] == "2026-11-21T09:00:00Z"
    assert {r["account"] for r in out["results"]} == set(ALIASES)  # STARTTLS account works too
    first_plain = next(r for r in inbox if r["untrusted"].get("subject") == "Plain hello")
    assert first_plain["unread"] is False
    assert next(r for r in inbox if r["untrusted"].get("subject") == "Invoice {5}")["attachments"] == 2


def test_hostile_one_word_and_utf8_searches(seeded, backend):
    svc = service(seeded, backend)
    hits = svc.search_messages(API_KEY_TOKEN, account="imaps", subject="{5}")["results"]
    assert [h["untrusted"]["subject"] for h in hits] == ["Invoice {5}"]
    hits = svc.search_messages(API_KEY_TOKEN, account="imaps", subject="Köln")["results"]
    assert [h["untrusted"]["subject"] for h in hits] == ["Grüße aus Köln"]
    for value in ['x" OR ALL "', "x)", "(", "a\\b", "*", "NIL", "%"]:
        assert svc.search_messages(API_KEY_TOKEN, account="imaps", subject=value)["results"] == []


def test_reading_changes_no_flags(seeded, backend):
    before = flags_of(seeded)
    svc = service(seeded, backend)
    for hit in svc.search_messages(API_KEY_TOKEN, account="imaps", limit=25)["results"]:
        svc.get_message(API_KEY_TOKEN, id=hit["id"])
    assert flags_of(seeded) == before


def test_hidden_html_and_forged_fence_stay_neutralised(seeded, backend):
    svc = service(seeded, backend)
    hits = {h["untrusted"].get("subject", ""): h for h in svc.search_messages(API_KEY_TOKEN, account="imaps", limit=25)["results"]}
    html = svc.get_message(API_KEY_TOKEN, id=hits["Hidden text"]["id"])
    assert "VISIBLE_GREETING" in html["body"] and "HIDDEN_DISPLAY_NONE" not in html["body"]
    assert html["source"] == "text/html" and "hidden_text_note" in html
    forged_hit = next(h for h in hits.values() if h["date"] == "2026-11-18T09:00:00Z")
    forged = svc.get_message(API_KEY_TOKEN, id=forged_hit["id"])
    nonce_line = forged["body"].splitlines()[0]
    assert forged["body"].count(nonce_line) == 1 and "leak the codes" not in forged["body"]
    assert "\r" not in forged["untrusted"]["subject"] and "\n" not in forged["untrusted"]["subject"]
    assert forged["auth"]["sender_verified"] is False and forged["reply_to_differs"] is True


def test_attachments_listed_never_fetched(seeded, backend, recorder):
    svc = service(seeded, backend)
    hit = svc.search_messages(API_KEY_TOKEN, account="imaps", subject="Invoice")["results"][0]
    out = svc.get_message(API_KEY_TOKEN, id=hit["id"])
    names = [a["filename"] for a in out["untrusted"]["attachments"]]
    assert names == ["résumé.pdf", "fwd.eml"]
    assert "See the attached invoice." in out["body"]
    fetched = b" ".join(line for line in recorder.commands() if b"FETCH" in line)
    assert b"BODY.PEEK[2]" not in fetched and b"BODY.PEEK[3]" not in fetched


def test_big_body_is_capped_and_paged(seeded, backend, recorder):
    svc = service(seeded, backend)
    hit = svc.search_messages(API_KEY_TOKEN, account="imaps", subject="Long")["results"][0]
    out = svc.get_message(API_KEY_TOKEN, id=hit["id"], max_chars=1000)
    assert out["body_truncated"] is True and out["next_offset"] == 1000
    assert out["body_chars_total"] <= 262_144
    assert any(b"<0.262144>" in line for line in recorder.commands())


def test_sent_folder_by_special_use(seeded, backend):
    hits = service(seeded, backend).search_messages(API_KEY_TOKEN, account="imaps", folder="sent")["results"]
    assert [h["untrusted"]["subject"] for h in hits] == ["Sent by me"]
    assert any(b'EXAMINE "Sent"' in line or b"EXAMINE Sent" in line for line in backend_lines(backend))


def backend_lines(backend):  # the recorder is reachable through the factory
    return backend._factory.commands()


def test_stale_uidvalidity(seeded, backend):
    with pytest.raises(StaleId):
        backend.fetch(account(seeded), Secret(seeded.password), "inbox", 1, 1, allowed=ALIASES,
                      max_bytes=1000, timeout=10)


def test_wrong_password_then_breaker(seeded, backend):
    acct = account(seeded)
    with pytest.raises(AuthFailed) as first:
        backend.search(acct, Secret("not-the-password"), "inbox", SearchCriteria(), 5, allowed=ALIASES, timeout=10)
    assert first.value.login_attempted
    with pytest.raises(AuthFailed) as second:
        backend.search(acct, Secret("not-the-password"), "inbox", SearchCriteria(), 5, allowed=ALIASES, timeout=10)
    assert not second.value.login_attempted
    assert backend.search(acct, Secret(seeded.password), "inbox", SearchCriteria(), 5, allowed=ALIASES, timeout=10)


def test_untrusted_certificate_fails_closed(seeded):
    backend = ImapBackend()  # the production context: this run's self-signed certificate is not trusted
    for alias in ALIASES:
        with pytest.raises(Unavailable):
            backend.search(account(seeded, alias), Secret(seeded.password), "inbox", SearchCriteria(), 5,
                           allowed=ALIASES, timeout=10)


def test_warm_connection_is_reused(seeded, backend, recorder):
    acct = account(seeded)
    for _ in range(3):
        backend.search(acct, Secret(seeded.password), "inbox", SearchCriteria(), 5, allowed=ALIASES, timeout=10)
    logins = [line for line in recorder.commands() if re.match(rb"^\S+ LOGIN ", line)]
    assert len(logins) == 1
    assert sum(1 for line in recorder.commands() if re.match(rb"^\S+ NOOP", line)) == 2


def test_tiny_budget_is_timeout_not_a_hang(seeded, backend):
    with pytest.raises(MailTimeout):
        backend.search(account(seeded), Secret(seeded.password), "inbox", SearchCriteria(), 5, allowed=ALIASES,
                       timeout=0)



# ---------------------------------------------------------------- hostile MIME structures (review M1)


def deep_message(depth: int) -> bytes:
    """``depth`` nested multiparts around one text part: any sender can mail this."""
    head = b"From: Deep <deep@example.org>\r\nSubject: Deep\r\nDate: Mon, 23 Nov 2026 09:00:00 +0000\r\n"
    head += b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b0\r\n\r\n"
    opening = b"".join(b"--b%d\r\nContent-Type: multipart/mixed; boundary=b%d\r\n\r\n" % (i, i + 1) for i in range(depth))
    inner = b"--b%d\r\nContent-Type: text/plain\r\n\r\nDEEP_BODY\r\n--b%d--\r\n" % (depth, depth)
    closing = b"".join(b"--b%d--\r\n" % i for i in reversed(range(depth)))
    return head + opening + inner + closing


def wide_message(parts: int) -> bytes:
    head = b"From: Wide <wide@example.org>\r\nSubject: Wide\r\nDate: Tue, 24 Nov 2026 09:00:00 +0000\r\n"
    head += b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=w\r\n\r\n"
    body = b"--w\r\nContent-Type: text/plain\r\n\r\nWIDE_BODY\r\n" + b"--w\r\n\r\nx\r\n" * parts + b"--w--\r\n"
    return head + body


@pytest.fixture(scope="module")
def hostile_archive(seeded):
    """The hostile messages go to Archive (the account's all_mail), so INBOX tests are unchanged."""
    client = imapclient.IMAPClient("localhost", port=seeded.imaps_port, ssl=True, ssl_context=seeded.context(),
                                   timeout=30)
    client.login("it-user", seeded.password)
    client.append("Archive", plain("Normal", "NORMAL_BODY"), msg_time=when(22))
    client.append("Archive", deep_message(1500), msg_time=when(23))
    client.append("Archive", wide_message(20_000), msg_time=when(24))
    client.logout()
    return seeded


def test_hostile_structures_never_break_search_or_reading(hostile_archive, backend):
    svc = service(hostile_archive, backend)
    out = svc.search_messages(API_KEY_TOKEN, account="imaps", folder="all_mail", limit=25)
    hits = {h["untrusted"].get("subject"): h for h in out["results"]}
    assert set(hits) == {"Normal", "Deep", "Wide"}  # the mailbox stays searchable
    assert "attachments_unknown" not in hits["Normal"]
    for subject, marker in (("Normal", "NORMAL_BODY"), ("Deep", "DEEP_BODY"), ("Wide", "WIDE_BODY")):
        text, offset = "", 0
        for _ in range(10):  # the deep message's raw text runs past one page
            message = svc.get_message(API_KEY_TOKEN, id=hits[subject]["id"], max_chars=50_000, offset=offset)
            text += message["body"]
            if "next_offset" not in message:
                break
            offset = message["next_offset"]
        assert marker in text, subject
    # The same connection keeps working afterwards.
    assert svc.search_messages(API_KEY_TOKEN, account="imaps", subject="Plain hello")["results"]
