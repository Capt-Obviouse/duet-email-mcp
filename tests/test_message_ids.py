"""Message ids ``alias.folder.uidvalidity.uid``: strict parse, round trip, errors never echo (design 8)."""

from __future__ import annotations

import random

import pytest

from app.accounts import is_alias
from app.errors import INVALID_ARGUMENT, InvalidArgument
from app.message_ids import UINT32_MAX, MessageId, format_message_id, parse_message_id

CANARY = "CANARY-7f3e"


def test_parse_design_example():
    mid = parse_message_id("personal-gmail.inbox.1700000001.98765")
    assert mid == MessageId("personal-gmail", "inbox", 1700000001, 98765)
    assert str(mid) == "personal-gmail.inbox.1700000001.98765"


@pytest.mark.parametrize("folder", ["inbox", "sent", "drafts", "all_mail"])
def test_every_logical_folder(folder):
    assert parse_message_id(f"a.{folder}.1.2").folder == folder


def test_bounds():
    top = f"a.inbox.{UINT32_MAX}.{UINT32_MAX}"
    assert parse_message_id(top).uid == UINT32_MAX
    longest = "a" * 32 + f".all_mail.{UINT32_MAX}.{UINT32_MAX}"
    assert parse_message_id(longest).alias == "a" * 32


@pytest.mark.parametrize(
    "value",
    [
        "",
        "a.inbox.1",
        "a.inbox.1.2.3",
        "a.INBOX.1.2",
        "a.trash.1.2",
        "a.Inbox.1.2",
        "A.inbox.1.2",
        "-a.inbox.1.2",
        "a_b.inbox.1.2",
        "a.b.inbox.1.2",
        "a.inbox.0.2",
        "a.inbox.1.0",
        "a.inbox.01.2",
        "a.inbox.1.02",
        f"a.inbox.{UINT32_MAX + 1}.2",
        f"a.inbox.1.{UINT32_MAX + 1}",
        "a.inbox.99999999999.1",
        "a.inbox.-1.2",
        "a.inbox.+1.2",
        "a.inbox.1.2\n",
        "a.inbox.1.2 ",
        " a.inbox.1.2",
        "a.inbox.١.2",  # Arabic-Indic digit one
        "a.inbox.１.2",  # fullwidth digit one
        "a.inbox.1.2\x00",
        "a" * 33 + ".inbox.1.2",
        "a.inbox.1.2" + "0" * 100,
        CANARY,
    ],
)
def test_rejects_bad_ids_without_echoing(value):
    with pytest.raises(InvalidArgument) as info:
        parse_message_id(value)
    err = info.value
    assert err.category == INVALID_ARGUMENT and err.argument == "id"
    assert str(err) == "invalid_argument: id: check the argument against the tool's schema"
    assert CANARY not in str(err)


@pytest.mark.parametrize("value", [None, 12, b"a.inbox.1.2", ["a.inbox.1.2"], {"id": 1}])
def test_rejects_non_strings(value):
    with pytest.raises(InvalidArgument):
        parse_message_id(value)


def test_argument_name_is_configurable():
    with pytest.raises(InvalidArgument) as info:
        parse_message_id("nope", argument="in_reply_to")
    assert info.value.argument == "in_reply_to"


@pytest.mark.parametrize(
    "parts",
    [
        ("Bad", "inbox", 1, 2),
        ("a", "trash", 1, 2),
        ("a", "inbox", 0, 2),
        ("a", "inbox", 1, UINT32_MAX + 1),
        ("a", "inbox", True, 2),
        ("a", "inbox", "1", 2),
    ],
)
def test_format_rejects_bad_parts(parts):
    with pytest.raises(ValueError):
        format_message_id(*parts)


def test_fuzz_round_trip_and_rejection():
    rng = random.Random(1204)
    alphabet = "abcz09-"
    folders = ["inbox", "sent", "drafts", "all_mail"]
    for _ in range(2000):
        alias = rng.choice("abc0") + "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 31)))
        mid = MessageId(alias, rng.choice(folders), rng.randint(1, UINT32_MAX), rng.randint(1, UINT32_MAX))
        text = format_message_id(mid.alias, mid.folder, mid.uidvalidity, mid.uid)
        assert parse_message_id(text) == mid
        # Any single-character mutation is either another valid id that round-trips, or rejected.
        pos = rng.randrange(len(text))
        mutated = text[:pos] + rng.choice("a.-_0\n9Z٠ ") + text[pos + 1 :]
        try:
            parsed = parse_message_id(mutated)
        except InvalidArgument as exc:
            assert mutated not in str(exc)
        else:
            assert str(parsed) == mutated


@pytest.mark.parametrize("alias", ["a", "a-b", "9x", "a" * 32, "a" * 33, "-a", "A", "a_b", "a.b", ""])
def test_id_alias_rule_is_the_accounts_rule(alias):
    """One alias pattern (accounts.ALIAS_BODY) for config and ids: they cannot drift apart."""
    try:
        parse_message_id(f"{alias}.inbox.1.1")
        parsed = True
    except InvalidArgument:
        parsed = False
    assert parsed is is_alias(alias)
