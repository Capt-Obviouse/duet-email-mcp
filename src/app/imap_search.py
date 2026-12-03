"""IMAP search arguments from validated ``SearchCriteria`` (design section 7.2, threat T2).

Pure functions, no IMAP library: ``imap_backend.py`` turns a ``SearchCommand`` into the
library's call. The caller never supplies a raw IMAP command; every value it sent reaches the wire
in exactly one of two safe forms, chosen here rather than by the library:

- **All-ASCII criteria**: one pre-rendered line in which every value is a quoted string built by
  ``imap_quote`` (backslash and double quote escaped; validators already refused control
  characters). The library sends a single bytes criteria unchanged. Its own quoting is *not*
  used, because it quotes a value only when it holds a space, quote or backslash: a one-word value
  such as ``{5}`` or ``x)`` would go out as an atom, that is a literal announcement or a syntax
  break.
- **Any non-ASCII value**: ``CHARSET UTF-8`` and every value as an IMAP literal (``Literal``),
  which carries any bytes without interpretation.

Generic servers get the RFC 3501 keys (``TEXT``, ``FROM``, ``TO``, ``SUBJECT``, ``SINCE``,
``BEFORE``, ``UNSEEN``). Google accounts that advertise ``X-GM-EXT-1`` get one ``X-GM-RAW`` value
in Gmail syntax: the free ``query`` keeps Gmail operators (the security boundary is the account,
not the folder: design section 12, T4), each field filter becomes ``from:"..."`` with ``"`` and
``\\`` removed so it stays one phrase, dates become ``after:``/``before:``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date

from .backend import SearchCriteria
from .errors import InvalidArgument

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_GMAIL_PHRASE_DROP = re.compile(r'["\\]+')
_SPACES = re.compile(r"\s+")


class Literal(bytes):
    """A value the backend must send as an IMAP literal."""


@dataclass(frozen=True)
class SearchCommand:
    """What to pass to the library's search: ``criteria`` is one pre-rendered ASCII line
    (``bytes``), or a tuple of atoms (``bytes``) and ``Literal`` values; ``charset`` is ``None``
    for the ASCII line and ``"UTF-8"`` otherwise."""

    criteria: bytes | tuple[bytes, ...]
    charset: str | None
    gmail: bool


def imap_quote(text: str) -> bytes:
    """An IMAP quoted string for printable ASCII text; ``ValueError`` for anything else."""
    data = text.encode("ascii")  # UnicodeEncodeError is a ValueError
    if any(b < 0x20 or b == 0x7F for b in data):
        raise ValueError("control character in a quoted string")
    return b'"' + data.replace(b"\\", b"\\\\").replace(b'"', b'\\"') + b'"'


def imap_date(day: date) -> bytes:
    """RFC 3501 ``date``: ``16-Nov-2026`` (English month names, never the locale's)."""
    return f"{day.day:02d}-{_MONTHS[day.month - 1]}-{day.year:04d}".encode("ascii")


def _gmail_phrase(value: str, argument: str) -> str:
    phrase = _SPACES.sub(" ", _GMAIL_PHRASE_DROP.sub(" ", value)).strip()
    if not phrase:  # only quotes and backslashes: no filter we can express
        raise InvalidArgument(argument=argument)
    return f'"{phrase}"'


def gmail_raw(criteria: SearchCriteria) -> str:
    """The ``X-GM-RAW`` query for ``criteria`` (empty when there is no filter)."""
    parts: list[str] = []
    if criteria.query:
        parts.append(criteria.query)
    for operator, value, argument in (
        ("from", criteria.sender, "sender"),
        ("to", criteria.recipient, "recipient"),
        ("subject", criteria.subject, "subject"),
    ):
        if value:
            parts.append(f"{operator}:{_gmail_phrase(value, argument)}")
    if criteria.since:
        parts.append(f"after:{criteria.since:%Y/%m/%d}")
    if criteria.before:
        parts.append(f"before:{criteria.before:%Y/%m/%d}")
    if criteria.unread_only:
        parts.append("is:unread")
    return " ".join(parts)


# A term: (keyword, value). The value is a caller string (quoted or literal), a pre-rendered
# atom we built (``bytes``: a date), or None for a keyword on its own.
_Term = tuple[bytes, "str | bytes | None"]


def _terms(criteria: SearchCriteria, gmail: bool) -> list[_Term]:
    if gmail:
        raw = gmail_raw(criteria)
        return [(b"X-GM-RAW", raw)] if raw else []
    terms: list[_Term] = []
    for keyword, value in (
        (b"TEXT", criteria.query),
        (b"FROM", criteria.sender),
        (b"TO", criteria.recipient),
        (b"SUBJECT", criteria.subject),
    ):
        if value:
            terms.append((keyword, value))
    if criteria.since:
        terms.append((b"SINCE", imap_date(criteria.since)))
    if criteria.before:
        terms.append((b"BEFORE", imap_date(criteria.before)))
    if criteria.unread_only:
        terms.append((b"UNSEEN", None))
    return terms


def build_search(criteria: SearchCriteria, *, gmail: bool) -> SearchCommand:
    """The search for ``criteria``; ``ALL`` when there is no filter. May raise
    ``InvalidArgument`` (a Gmail field filter made only of quotes and backslashes)."""
    terms = _terms(criteria, gmail) or [(b"ALL", None)]
    strings = [v for _, v in terms if isinstance(v, str)]
    if all(s.isascii() for s in strings):
        line: list[bytes] = []
        for keyword, value in terms:
            line.append(keyword)
            if isinstance(value, str):
                line.append(imap_quote(value))
            elif value is not None:
                line.append(value)
        return SearchCommand(criteria=b" ".join(line), charset=None, gmail=gmail)
    items: list[bytes] = []
    for keyword, value in terms:
        items.append(keyword)
        if isinstance(value, str):
            items.append(Literal(value.encode("utf-8")))
        elif value is not None:
            items.append(value)
    return SearchCommand(criteria=tuple(items), charset="UTF-8", gmail=gmail)


def check_buildable(criteria: SearchCriteria) -> None:
    """Raise ``InvalidArgument`` now, before any network, if either form cannot be built."""
    build_search(criteria, gmail=True)
    build_search(criteria, gmail=False)
