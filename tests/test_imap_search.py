"""Search mapping (design 7.2, threat T2): quoting, literals, Gmail X-GM-RAW, no injection."""

from __future__ import annotations

import random
import re
from datetime import date

import pytest

from app import validators as v
from app.backend import SearchCriteria
from app.errors import InvalidArgument
from app.imap_search import Literal, build_search, check_buildable, gmail_raw, imap_date, imap_quote

# One quoted string: a quote, then escaped pairs or anything but quote and backslash, then a quote.
QUOTED = re.compile(rb'"(?:\\[\\"]|[^"\\])*"')


def tokens(line: bytes) -> list[bytes]:
    """Split a rendered criteria line into atoms and quoted strings; fails on anything else."""
    out, pos = [], 0
    while pos < len(line):
        if line[pos:pos + 1] == b" ":
            pos += 1
            continue
        m = QUOTED.match(line, pos) or re.compile(rb"[A-Z0-9:-]+").match(line, pos)
        assert m, line[pos:]
        out.append(m.group(0))
        pos = m.end()
    return out


def test_imap_quote_escapes_and_wraps():
    assert imap_quote("") == b'""'
    assert imap_quote("abc") == b'"abc"'
    assert imap_quote('x" OR ALL "') == b'"x\\" OR ALL \\""'
    assert imap_quote("a\\b") == b'"a\\\\b"'
    for bad in ("caf\u00e9", "a\r\nb", "a\x00b", "a\x7fb"):
        with pytest.raises(ValueError):
            imap_quote(bad)


def test_imap_date_is_locale_independent():
    assert imap_date(date(2026, 11, 6)) == b"06-Nov-2026"
    assert imap_date(date(2026, 1, 31)) == b"31-Jan-2026"


def test_no_filter_is_all():
    cmd = build_search(SearchCriteria(), gmail=False)
    assert cmd.criteria == b"ALL" and cmd.charset is None
    assert build_search(SearchCriteria(), gmail=True).criteria == b"ALL"


def test_generic_mapping_every_field():
    crit = SearchCriteria(query="invoice 42", sender="a@example.com", recipient="me", subject="Re: x",
                          since=date(2026, 11, 1), before=date(2026, 11, 16), unread_only=True)
    cmd = build_search(crit, gmail=False)
    assert cmd.charset is None and not cmd.gmail
    assert cmd.criteria == (b'TEXT "invoice 42" FROM "a@example.com" TO "me" SUBJECT "Re: x" '
                            b"SINCE 01-Nov-2026 BEFORE 16-Nov-2026 UNSEEN")


@pytest.mark.parametrize("value", ['x" OR ALL "', "{5}", "x)", "(", "\\", '"', "*", "%", "{0+}", "NIL", "]"])
def test_one_word_hostile_values_stay_one_quoted_string(value):
    cmd = build_search(SearchCriteria(subject=value), gmail=False)
    parts = tokens(cmd.criteria)
    assert parts[0] == b"SUBJECT" and len(parts) == 2
    assert parts[1].startswith(b'"') and parts[1].endswith(b'"')
    unescaped = re.sub(rb"\\(.)", rb"\1", parts[1][1:-1])
    assert unescaped == value.encode()


def test_non_ascii_switches_to_utf8_literals():
    crit = SearchCriteria(query="Caf\u00e9", sender="plain", since=date(2026, 1, 2))
    cmd = build_search(crit, gmail=False)
    assert cmd.charset == "UTF-8"
    assert cmd.criteria[0] == b"TEXT" and isinstance(cmd.criteria[1], Literal)
    assert cmd.criteria[1] == "Caf\u00e9".encode()
    assert cmd.criteria[2] == b"FROM" and isinstance(cmd.criteria[3], Literal)  # every value, ASCII too
    assert cmd.criteria[4:] == (b"SINCE", b"02-Jan-2026")
    assert not isinstance(cmd.criteria[4], Literal)


def test_gmail_raw_mapping():
    crit = SearchCriteria(query="has:attachment invoice", sender="Bob (x)", recipient="me@example.com",
                          subject='say "hi"', since=date(2026, 11, 1), before=date(2026, 11, 16), unread_only=True)
    raw = gmail_raw(crit)
    assert raw == ('has:attachment invoice from:"Bob (x)" to:"me@example.com" subject:"say hi" '
                   "after:2026/11/01 before:2026/11/16 is:unread")
    cmd = build_search(crit, gmail=True)
    assert cmd.gmail and cmd.charset is None
    parts = tokens(cmd.criteria)
    assert parts[0] == b"X-GM-RAW" and len(parts) == 2


def test_gmail_raw_quotes_and_backslashes_cannot_break_out():
    crit = SearchCriteria(query='a" OR "b\\', sender='x") OR from:(evil')
    cmd = build_search(crit, gmail=True)
    parts = tokens(cmd.criteria)
    assert parts[0] == b"X-GM-RAW" and len(parts) == 2  # one IMAP argument whatever the content
    assert 'from:"x ) OR from:(evil"' in gmail_raw(crit)  # the field phrase keeps its own quotes


def test_gmail_non_ascii_is_a_literal():
    cmd = build_search(SearchCriteria(subject="Gr\u00fc\u00dfe"), gmail=True)
    assert cmd.charset == "UTF-8"
    assert cmd.criteria[0] == b"X-GM-RAW" and isinstance(cmd.criteria[1], Literal)
    assert cmd.criteria[1] == 'subject:"Gr\u00fc\u00dfe"'.encode()


def test_gmail_field_of_only_quotes_is_invalid_and_checked_before_any_network():
    crit = SearchCriteria(sender='"\\"')
    with pytest.raises(InvalidArgument) as info:
        check_buildable(crit)
    assert info.value.argument == "sender"
    build_search(crit, gmail=False)  # fine for generic servers


def test_fuzz_validated_text_always_renders_safely():
    rng = random.Random(3501)
    alphabet = list('abcXYZ019 "\\(){}[]*%<>:;,.-_+=!?/@#$&') + ["\u00e9", "\u4e2d", "\u0434"]
    for _ in range(500):
        raw = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 40)))
        try:
            crit = v.search_criteria(query=raw, subject=raw[::-1])
        except InvalidArgument:
            continue
        for gmail in (False, True):
            try:
                cmd = build_search(crit, gmail=gmail)
            except InvalidArgument:
                continue
            if cmd.charset is None:
                assert isinstance(cmd.criteria, bytes)
                assert b"\r" not in cmd.criteria and b"\n" not in cmd.criteria and b"\x00" not in cmd.criteria
                parts = tokens(cmd.criteria)
                quoted = [p for p in parts if p.startswith(b'"')]
                assert len(quoted) == (1 if gmail else sum(1 for x in (crit.query, crit.subject) if x))
            else:
                values = [p for p in cmd.criteria if isinstance(p, Literal)]
                atoms = [p for p in cmd.criteria if not isinstance(p, Literal)]
                assert values and all(re.fullmatch(rb"[A-Z0-9-]+", a) for a in atoms)
