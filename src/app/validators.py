"""Argument validators for the read and draft tools (design sections 7.2 to 7.4, threat T2).

Every value a caller sends passes through one of these before it reaches a backend, an IMAP
command or a draft header. Each raises ``InvalidArgument`` naming the argument and never the
value (section 7.5). Rules:

- Free text (search terms, draft subject) may not contain control characters, line or paragraph
  separators (no CR, LF or NUL can reach an IMAP command or a header); invisible format
  characters are stripped, the text is NFC-normalised and length-capped.
- Accounts are aliases, folders the closed set of logical names, numbers bounded integers (a
  bool is not an integer), dates strict ``YYYY-MM-DD``.
- Draft recipients are plain addresses only (bare or ``Name <addr>``): display names are dropped,
  at most 10 across ``to`` and ``cc``, and no ``%`` or ``!`` in the local part (legacy relay
  routing: the address shown would not be the one mail goes to); the draft body keeps newlines
  and tabs but loses every invisible character, so a draft cannot carry hidden text (the
  Tags-block channel) to its recipient.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from datetime import date

from .accounts import LOGICAL_FOLDERS, is_address, is_alias
from .backend import SearchCriteria
from .errors import InvalidArgument
from .sanitize import BODY_MAX_CHARS_DEFAULT, BODY_MAX_CHARS_MAX, INPUT_MAX_CHARS, strip_invisible

QUERY_MAX = 200
FIELD_MAX = 100  # from, to, subject filters
LIMIT_DEFAULT = 10
LIMIT_MAX = 25
DEFAULT_FOLDER = "inbox"
DRAFT_RECIPIENTS_MAX = 10
DRAFT_SUBJECT_MAX = 200
DRAFT_BODY_MAX = 20_000
DRAFT_KEY = re.compile(r"[A-Za-z0-9._-]{1,64}")
_ISO_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
DATE_MIN = date(1970, 1, 1)
DATE_MAX = date(2100, 12, 31)

# Characters that may never appear in single-line text: C0/C1 controls (CR, LF, NUL, tab
# included), DEL, and the Unicode line and paragraph separators.
_FORBIDDEN_LINE_CATEGORIES = frozenset({"Cc", "Zl", "Zp", "Cs"})


def _has_line_control(text: str) -> bool:
    return any(unicodedata.category(ch) in _FORBIDDEN_LINE_CATEGORIES for ch in text if not " " <= ch <= "~")


def _single_line_text(value: object, argument: str, max_len: int) -> str:
    """A cleaned single-line string (may be empty). Rejects non-strings, controls and over-long input."""
    if not isinstance(value, str) or len(value) > max_len * 4 or _has_line_control(value):
        raise InvalidArgument(argument=argument)
    text = strip_invisible(value).strip()
    if len(text) > max_len:
        raise InvalidArgument(argument=argument)
    return text


# ------------------------------------------------------------------ shared


def account(value: object, argument: str = "account") -> str:
    """An account alias (whether the caller may use it is the service's check, not this one)."""
    if not is_alias(value):
        raise InvalidArgument(argument=argument)
    return value  # type: ignore[return-value]


def optional_account(value: object, argument: str = "account") -> str | None:
    return None if value is None else account(value, argument)


def folder(value: object, argument: str = "folder") -> str:
    """A logical folder name; omitted means ``inbox``."""
    if value is None:
        return DEFAULT_FOLDER
    if not isinstance(value, str) or value not in LOGICAL_FOLDERS:
        raise InvalidArgument(argument=argument)
    return value


def bounded_int(value: object, argument: str, *, default: int, minimum: int, maximum: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise InvalidArgument(argument=argument)
    return value


def flag(value: object, argument: str, default: bool = False) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise InvalidArgument(argument=argument)
    return value


# ------------------------------------------------------------------ search_messages (7.2)


def search_text(value: object, argument: str, max_len: int = FIELD_MAX) -> str | None:
    """An optional search term; ``None`` when omitted or empty after cleaning."""
    if value is None:
        return None
    return _single_line_text(value, argument, max_len) or None


def iso_date(value: object, argument: str) -> date | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _ISO_DATE.fullmatch(value):
        raise InvalidArgument(argument=argument)
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        raise InvalidArgument(argument=argument) from None
    if not DATE_MIN <= parsed <= DATE_MAX:
        raise InvalidArgument(argument=argument)
    return parsed


def limit(value: object, argument: str = "limit") -> int:
    return bounded_int(value, argument, default=LIMIT_DEFAULT, minimum=1, maximum=LIMIT_MAX)


def search_criteria(
    *,
    query: object = None,
    sender: object = None,
    recipient: object = None,
    subject: object = None,
    since: object = None,
    before: object = None,
    unread_only: object = None,
) -> SearchCriteria:
    """Validated filters for ``search_messages``. Argument names are the tool's (``from``, ``to``)."""
    since_date = iso_date(since, "since")
    before_date = iso_date(before, "before")
    if since_date and before_date and since_date >= before_date:  # since inclusive, before exclusive
        raise InvalidArgument(argument="before")
    return SearchCriteria(
        query=search_text(query, "query", QUERY_MAX),
        sender=search_text(sender, "from"),
        recipient=search_text(recipient, "to"),
        subject=search_text(subject, "subject"),
        since=since_date,
        before=before_date,
        unread_only=flag(unread_only, "unread_only"),
    )


# ------------------------------------------------------------------ get_message (7.3)


def max_chars(value: object, argument: str = "max_chars") -> int:
    return bounded_int(value, argument, default=BODY_MAX_CHARS_DEFAULT, minimum=1, maximum=BODY_MAX_CHARS_MAX)


def offset(value: object, argument: str = "offset") -> int:
    return bounded_int(value, argument, default=0, minimum=0, maximum=INPUT_MAX_CHARS)


# ------------------------------------------------------------------ create_draft (7.4)


_NAMED_ADDRESS = re.compile(r"([^<>]*)<([^<>]*)>")
_RELAY_LOCAL = re.compile(r"[%!]")  # "a%b@relay" and bang paths route somewhere else


def _recipient(value: object, argument: str) -> str:
    """One address, bare or as ``Name <addr>``; the name is dropped. Nothing else is accepted
    (no groups, lists, comments or source routes), so what the operator sees is what is used."""
    if not isinstance(value, str) or len(value) > 512 or _has_line_control(value):
        raise InvalidArgument(argument=argument)
    text = strip_invisible(value).strip()
    named = _NAMED_ADDRESS.fullmatch(text)
    address = named.group(2).strip() if named else text
    if not is_address(address) or _RELAY_LOCAL.search(address.partition("@")[0]):
        raise InvalidArgument(argument=argument)
    return address


def _recipient_list(value: object, argument: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str) or not isinstance(value, Sequence) or len(value) > DRAFT_RECIPIENTS_MAX:
        raise InvalidArgument(argument=argument)
    return [_recipient(item, argument) for item in value]


def recipients(to: object, cc: object = None) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """``(to, cc)`` as plain addresses: ``to`` at least one, 10 in all, duplicates removed."""
    to_list = _recipient_list(to, "to")
    cc_list = _recipient_list(cc, "cc")
    if not to_list:
        raise InvalidArgument(argument="to")
    seen: set[str] = set()

    def unique(items: list[str]) -> tuple[str, ...]:
        kept = []
        for item in items:
            if item.lower() not in seen:
                seen.add(item.lower())
                kept.append(item)
        return tuple(kept)

    to_out, cc_out = unique(to_list), unique(cc_list)
    if len(to_out) + len(cc_out) > DRAFT_RECIPIENTS_MAX:
        raise InvalidArgument(argument="cc" if cc_out else "to")
    return to_out, cc_out


def draft_subject(value: object, argument: str = "subject") -> str:
    if value is None:
        return ""
    return _single_line_text(value, argument, DRAFT_SUBJECT_MAX)


def draft_body(value: object, argument: str = "body") -> str:
    """Plain text; newlines and tabs kept, every other control or invisible character removed."""
    if value is None:
        return ""
    if not isinstance(value, str) or len(value) > DRAFT_BODY_MAX * 2:
        raise InvalidArgument(argument=argument)
    text = strip_invisible(value)
    if len(text) > DRAFT_BODY_MAX:
        raise InvalidArgument(argument=argument)
    return text


def draft_key(value: object, argument: str = "draft_key") -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not DRAFT_KEY.fullmatch(value):
        raise InvalidArgument(argument=argument)
    return value
