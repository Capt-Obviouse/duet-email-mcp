"""Message ids: ``<alias>.<folder>.<uidvalidity>.<uid>`` (design section 8).

For example ``personal-gmail.inbox.1700000001.98765``. The alias matches the accounts regex (no
dots), the folder is a logical name from a closed set (``inbox``, ``sent``, ``drafts``,
``all_mail``; no dots, so no encoding is needed), and both numbers are IMAP ``nz-number`` values,
1 to 2^32-1, in plain ASCII decimal without leading zeros (so every id has one spelling).

Ids are not secrets and not signed: using one still passes the effective-account check, so a
forged id reaches no more than a search would. Parsing is strict; anything else is
``invalid_argument`` naming the argument and never repeating the value.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .accounts import LOGICAL_FOLDERS, is_alias
from .errors import InvalidArgument

UINT32_MAX = 2**32 - 1
# Longest valid id: 32 + 1 + 8 + 1 + 10 + 1 + 10.
MESSAGE_ID_MAX = 63

_NUMBER = r"[1-9][0-9]{0,9}"  # ASCII digits only ([0-9], never \d, which matches other scripts)
_FOLDERS = "|".join(re.escape(f) for f in LOGICAL_FOLDERS)
_MESSAGE_ID = re.compile(rf"([a-z0-9][a-z0-9-]{{0,31}})\.({_FOLDERS})\.({_NUMBER})\.({_NUMBER})")


@dataclass(frozen=True)
class MessageId:
    alias: str
    folder: str  # logical name
    uidvalidity: int
    uid: int

    def __post_init__(self) -> None:
        if not is_alias(self.alias) or self.folder not in LOGICAL_FOLDERS:
            raise ValueError("message id needs a valid alias and logical folder")
        for number in (self.uidvalidity, self.uid):
            if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= UINT32_MAX:
                raise ValueError("message id numbers must be integers from 1 to 2**32-1")

    def __str__(self) -> str:
        return f"{self.alias}.{self.folder}.{self.uidvalidity}.{self.uid}"


def format_message_id(alias: str, folder: str, uidvalidity: int, uid: int) -> str:
    """The id for a message the server found. Bad parts are a server bug: ``ValueError``."""
    return str(MessageId(alias, folder, uidvalidity, uid))


def parse_message_id(value: object, argument: str = "id") -> MessageId:
    """Parse an id a caller sent. Anything outside the scheme is ``InvalidArgument(argument)``."""
    if not isinstance(value, str) or len(value) > MESSAGE_ID_MAX:
        raise InvalidArgument(argument=argument)
    match = _MESSAGE_ID.fullmatch(value)
    if match is None:
        raise InvalidArgument(argument=argument)
    alias, folder, uidvalidity, uid = match.groups()
    try:
        return MessageId(alias, folder, int(uidvalidity), int(uid))
    except ValueError:  # a number above 2**32-1
        raise InvalidArgument(argument=argument) from None
