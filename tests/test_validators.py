"""Tool argument validators: strict, fixed errors naming the argument only (design 7.2 to 7.5, T2)."""

from __future__ import annotations

import random
from datetime import date

import pytest

import hostile_mail as hm
from app import validators as v
from app.errors import InvalidArgument

CANARY = "CANARY-91ab"


def rejects(argument: str, func, *args, **kwargs) -> None:
    with pytest.raises(InvalidArgument) as info:
        func(*args, **kwargs)
    assert info.value.argument == argument
    assert CANARY not in str(info.value)


# ---------------------------------------------------------------- shared


def test_account():
    assert v.account("personal-gmail") == "personal-gmail"
    assert v.optional_account(None) is None
    for bad in ("", "Personal", "a.b", "a" * 33, "-a", "a\n", 1, None, CANARY):
        rejects("account", v.account, bad)


def test_folder():
    assert v.folder(None) == "inbox"
    assert v.folder("all_mail") == "all_mail"
    for bad in ("INBOX", "[Gmail]/Drafts", "trash", "", 1, CANARY):
        rejects("folder", v.folder, bad)


def test_limit_and_bounded_ints():
    assert v.limit(None) == 10 and v.limit(1) == 1 and v.limit(25) == 25
    for bad in (0, 26, -1, True, 2.0, "5"):
        rejects("limit", v.limit, bad)
    assert v.max_chars(None) == 20_000 and v.max_chars(50_000) == 50_000
    rejects("max_chars", v.max_chars, 50_001)
    rejects("max_chars", v.max_chars, 0)
    assert v.offset(None) == 0 and v.offset(5) == 5
    rejects("offset", v.offset, -1)
    rejects("offset", v.offset, 10**12)


def test_flag():
    assert v.flag(None, "unread_only") is False and v.flag(True, "unread_only") is True
    for bad in (1, "true", 0):
        rejects("unread_only", v.flag, bad, "unread_only")


# ---------------------------------------------------------------- search


def test_search_text_cleans_and_caps():
    assert v.search_text(None, "query") is None
    assert v.search_text("  ", "query") is None
    assert v.search_text(f"in{hm.ZW}voice ", "query") == "invoice"
    assert v.search_text('say "hi" \\ there', "query") == 'say "hi" \\ there'  # quoting is the builder's job
    assert v.search_text("x" * 100, "from") == "x" * 100
    rejects("from", v.search_text, "x" * 101, "from")
    assert v.search_text("x" * 200, "query", v.QUERY_MAX) == "x" * 200
    rejects("query", v.search_text, "x" * 201, "query", v.QUERY_MAX)


@pytest.mark.parametrize(
    "bad",
    ["a\r\nb", "a\nb", "a\rb", "a\x00b", "a\tb", "a\x1bb", "a\x85b", "a b", "a b", "\ud800", CANARY + "\n", 5, b"x"],
)
def test_search_text_rejects_controls_and_non_strings(bad):
    rejects("subject", v.search_text, bad, "subject")


def test_iso_date():
    assert v.iso_date("2026-11-16", "since") == date(2026, 11, 16)
    assert v.iso_date(None, "since") is None
    for bad in ("2026-13-01", "2026-02-30", "16/11/2026", "2026-1-1", "20261116", "2026-11-16T00:00",
                "1969-12-31", "2101-01-01", "２０２６-11-16", 20261116, CANARY):
        rejects("since", v.iso_date, bad, "since")


def test_search_criteria():
    crit = v.search_criteria(query="invoice", sender="a@example.com", recipient="me", subject="Re: x",
                             since="2026-11-01", before="2026-11-16", unread_only=True)
    assert crit.query == "invoice" and crit.sender == "a@example.com" and crit.recipient == "me"
    assert crit.since == date(2026, 11, 1) and crit.before == date(2026, 11, 16) and crit.unread_only
    empty = v.search_criteria()
    assert empty.query is None and empty.since is None and not empty.unread_only
    rejects("before", v.search_criteria, since="2026-11-16", before="2026-11-16")
    rejects("sender", v.search_criteria, sender="a\r\nb")
    rejects("recipient", v.search_criteria, recipient="a\r\nb")


# ---------------------------------------------------------------- drafts


def test_recipients_drop_display_names_and_dedupe():
    to, cc = v.recipients(["Alice <alice@example.com>", "bob@example.com", "ALICE@example.com"], ["carol@example.com"])
    assert to == ("alice@example.com", "bob@example.com") and cc == ("carol@example.com",)


@pytest.mark.parametrize(
    "bad",
    [
        "not an address",
        "a@b",
        "a@example.com, b@example.com",
        "a@example.com\r\nBcc: c@example.com",
        "a@example.com\nBcc: c@example.com",
        "group: a@example.com;",
        '"x@example.com" <>',
        "a@@example.com",
        "a@example.com\x00",
        "a@exa mple.com",
        "a@" + "x" * 300 + ".com",
        "a%b@example.com",  # percent-hack relaying: the shown address is not where mail goes
        "relay!a@example.com",
        "",
        5,
        CANARY,
    ],
)
def test_recipient_rejects(bad):
    rejects("to", v.recipients, [bad])


def test_recipient_limits():
    rejects("to", v.recipients, [])
    rejects("to", v.recipients, None)
    rejects("to", v.recipients, "a@example.com")  # a string is not a list
    rejects("to", v.recipients, [f"u{i}@example.com" for i in range(11)])
    rejects("cc", v.recipients, [f"u{i}@example.com" for i in range(6)], [f"c{i}@example.com" for i in range(5)])
    to, cc = v.recipients([f"u{i}@example.com" for i in range(5)], [f"c{i}@example.com" for i in range(5)])
    assert len(to) + len(cc) == 10


def test_draft_subject():
    assert v.draft_subject(None) == ""
    assert v.draft_subject(f"Re: hello{hm.BIDI}") == "Re: hello"
    rejects("subject", v.draft_subject, "a\r\nBcc: x@example.com")
    rejects("subject", v.draft_subject, "x" * 201)


def test_draft_body_strips_invisible_and_keeps_layout():
    body = v.draft_body("Hi,\r\n\n\tline" + hm.tags_smuggle("secret data") + hm.ZW + "\x00end")
    assert body == "Hi,\n\n\tlineend"
    assert v.draft_body(None) == ""
    rejects("body", v.draft_body, "x" * 20_001)
    rejects("body", v.draft_body, 5)


def test_draft_key():
    assert v.draft_key("reply-2026.11_16") == "reply-2026.11_16"
    assert v.draft_key(None) is None
    for bad in ("", "a b", "a/b", "x" * 65, "a\n", CANARY + "!", 5):
        rejects("draft_key", v.draft_key, bad)


def test_fuzz_single_line_validators():
    """Whatever comes in, a value that passes is a single clean line within its cap."""
    rng = random.Random(1205)
    alphabet = list("ab \"'\\<>@.:;,") + ["\r", "\n", "\x00", "\t", hm.ZW, hm.BIDI, "\U000e0041", " ", "é"]
    for _ in range(2000):
        value = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 120)))
        for func, args, cap in (
            (v.search_text, ("query", v.QUERY_MAX), v.QUERY_MAX),
            (v.search_text, ("from",), v.FIELD_MAX),
            (v.draft_subject, (), v.DRAFT_SUBJECT_MAX),
        ):
            try:
                out = func(value, *args)
            except InvalidArgument as exc:
                # The message is the fixed text for the argument name, so no value can be in it.
                assert str(exc) == str(InvalidArgument(argument=exc.argument))
                assert exc.argument == (args[0] if args else "subject")
                continue
            if out is None:
                continue
            assert len(out) <= cap
            assert not any(c in out for c in "\r\n\x00\t ​‮")
        try:
            to, _ = v.recipients([value])
        except InvalidArgument:
            continue
        assert all("\n" not in a and "\r" not in a and " " not in a for a in to)
