"""MailService guards, error categories, and the backend seam."""

from __future__ import annotations

import json

import pytest

from app.accounts import AccountAccess, parse_accounts
from app.auth import API_KEY_TOKEN, VerifiedToken
from app.backend import ensure_allowed
from app.credentials import CredentialStore
from app.errors import CATEGORIES, Forbidden, InvalidArgument, MailError, Unavailable
from app.service import TOOL_SCOPES, MailService
from app.ssm_params import ParameterReader
from conftest import ACCOUNTS, PREFIX, SECRET_ID, FakeBackend, FakeSecrets, FakeSSM


def service(backend=None, secrets=None):
    access = AccountAccess(PREFIX, ParameterReader(fetch=FakeSSM()))
    creds = CredentialStore(SECRET_ID, fetch=secrets or FakeSecrets())
    return MailService(access, creds, lambda: backend)


def test_no_caller_or_no_scope_is_forbidden():
    with pytest.raises(Forbidden):
        service().list_accounts(None)
    with pytest.raises(Forbidden):
        service().list_accounts(VerifiedToken(client_id="c", scopes=("calendar.read",), method="oauth"))


def test_every_tool_declares_its_scopes():
    from app.mcp_server import build_server  # imports the SDK

    server = build_server(service())
    assert set(server.tool_parameters) == set(TOOL_SCOPES)


def test_no_backend_from_the_factory_is_unavailable():
    with pytest.raises(Unavailable):
        service().backend()
    fake = FakeBackend()
    assert service(fake).backend() is fake


def test_password_only_for_granted_aliases():
    secrets = FakeSecrets()
    svc = service(secrets=secrets)
    grant = svc.grant(API_KEY_TOKEN)
    accounts = parse_accounts(json.dumps(ACCOUNTS))
    assert svc.password_for(accounts["personal"], grant).reveal() == "pw-personal-canary"
    with pytest.raises(Unavailable):  # granted, but no password in the secret
        svc.password_for(accounts["icloud"], grant)
    narrowed = type(grant)(client_id=grant.client_id, accounts=(accounts["icloud"],), scopes=grant.scopes)
    secrets.calls.clear()
    with pytest.raises(Forbidden):
        svc.password_for(accounts["personal"], narrowed)
    assert secrets.calls == []  # refused before any secret read


def test_fake_backend_refuses_aliases_outside_allowed():
    accounts = parse_accounts(json.dumps(ACCOUNTS))
    fake = FakeBackend()
    with pytest.raises(Forbidden):
        fake.fetch(accounts["personal"], None, "inbox", 1, 1, allowed=("icloud",), max_bytes=1, timeout=1)
    ensure_allowed(accounts["personal"], ("personal",))


def test_error_messages_are_fixed_and_never_carry_values():
    for category in CATEGORIES:
        text = MailError(category).public_message()
        assert text.startswith(f"{category}: ")
    assert InvalidArgument(argument="limit").public_message().startswith("invalid_argument: limit: ")
    for bad in ("value-canary with spaces", "x" * 41, "naïve", "a;b", "", None):
        assert "canary" not in str(InvalidArgument(argument=bad))
        assert InvalidArgument(argument=bad).argument is None
    with pytest.raises(ValueError):
        MailError("made_up_category")


def test_deps_builds_the_imap_backend_lazily_with_the_reuse_setting():
    from app.config import Settings
    from app.imap_backend import ImapBackend
    from app.main import Deps
    from app.ssm_params import ApiKeyStore

    settings = Settings(credentials_secret_id=SECRET_ID, imap_reuse_seconds=0)
    reader = ParameterReader(fetch=FakeSSM())
    deps = Deps(settings, reader, ApiKeyStore(settings.ssm_prefix, fetch=FakeSSM()),
                CredentialStore(SECRET_ID, fetch=FakeSecrets()), None, None)
    assert deps._backend is None  # nothing built (or imported) at cold start
    backend = deps.service.backend()
    assert isinstance(backend, ImapBackend) and backend is deps.backend()
    assert backend._reuse_seconds == 0


@pytest.mark.parametrize("value,expected", [("300", 300.0), (" 0 ", 0.0), ("3600", 3600.0)])
def test_imap_reuse_seconds_setting(monkeypatch, value, expected):
    from app.config import get_settings

    monkeypatch.setenv("IMAP_REUSE_SECONDS", value)
    get_settings.cache_clear()
    try:
        assert get_settings().imap_reuse_seconds == expected
    finally:
        get_settings.cache_clear()


@pytest.mark.parametrize("value", ["-1", "3601", "nan", "five", ""])
def test_imap_reuse_seconds_rejects_bad_values(monkeypatch, value):
    from app.config import get_settings

    monkeypatch.setenv("IMAP_REUSE_SECONDS", value)
    get_settings.cache_clear()
    try:
        with pytest.raises(ValueError):
            get_settings()
    finally:
        get_settings.cache_clear()
