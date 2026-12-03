"""Mail operations behind the MCP tools. Every rule lives here once.

Each operation takes the verified caller, resolves its ``Grant`` (effective accounts and
scopes, ``accounts.py``) once, checks the tool's scope before anything else, and passes the
effective aliases as the required ``allowed=`` keyword to every backend method, which checks
again. Credentials are read only for aliases that passed both checks. The MCP adapter
(``mcp_server.py``) stays thin: no rule belongs there.

Operations raise ``MailError`` subclasses (fixed categories, ``errors.py``) and nothing else on
purpose. They block (SSM reads, IMAP), so async callers run them in a worker thread.

Read tools (design sections 4, 7.2, 7.3, 9):

- **Fan-out.** One worker thread per mailbox (at most 8), an overall deadline (20 s for a search,
  15 s for one message). A mailbox that has not finished by then is ``abort``-ed (its socket shut
  down) and listed in ``skipped`` with ``timeout``. An all-account search never fails because of
  one mailbox: it returns what finished, lists each failed mailbox under ``skipped`` with a reason,
  and says so in the ``note``. A call addressed to one account reports that account's failure as
  the error.
- **Two different "incomplete" signals.** ``skipped`` (non-empty) means a mailbox could not be
  searched; ``truncated`` means more messages may match than were returned (the merged list was
  cut to ``limit``, or a mailbox returned ``limit`` hits). There is no paging; narrowing with
  ``since``/``before`` is the way past ``limit``.
- **Credentials after a rejection.** Any ``auth_failed`` (a rejected login, or the breaker refusing
  the same password) marks the cached password suspect; the secret is read again on the next call,
  at most once a minute, so a corrected secret is picked up within about a minute.
- **Content.** Every email-derived string goes through ``sanitize.py``: header strings under the
  ``untrusted`` key, the body fenced with a fresh nonce, ``HIDDEN_TEXT_NOTE`` outside the fence
  when hidden text was removed. ``date`` is the server's arrival time (the sender's ``Date`` is
  ``untrusted.sent_date``), and results sort on it, so a sender cannot pin mail to the top.
- **Audit.** ``audit.note_call`` records the validated alias (or ``*``), the fan-out counts,
  ``partial`` when any mailbox was skipped and ``failed`` (status ``error``) when all were.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Sequence
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Any

from . import audit, validators
from .accounts import Account, AccountAccess, Grant
from .auth import SCOPE_DRAFT, SCOPE_READ, VerifiedToken
from .backend import PART_FETCH_MAX, MailBackend, MessageDetail, MessageSummary
from .credentials import CredentialStore, Secret
from .errors import (
    AUTH_FAILED,
    FOLDER_MISSING,
    FORBIDDEN,
    TIMEOUT,
    UNAVAILABLE,
    AccountNotFound,
    AuthFailed,
    FolderMissing,
    Forbidden,
    MailError,
    MailTimeout,
    Unavailable,
)
from .imap_search import check_buildable
from .message_ids import format_message_id, parse_message_id
from .sanitize import HIDDEN_TEXT_NOTE, UNTRUSTED_KEY, parse_headers, render_body, untrusted_metadata

logger = logging.getLogger("mail.service")

# The scopes that let a caller use each tool (any one of them is enough).
TOOL_SCOPES: dict[str, tuple[str, ...]] = {
    "list_accounts": (SCOPE_READ, SCOPE_DRAFT),
    "search_messages": (SCOPE_READ,),
    "get_message": (SCOPE_READ,),
}

SEARCH_DEADLINE_SECONDS = 20.0
MESSAGE_DEADLINE_SECONDS = 15.0
FANOUT_MAX_WORKERS = 8

# Skip reasons in a search result (design section 4 step 3).
SKIP_REASONS = {
    TIMEOUT: "timeout",
    AUTH_FAILED: "auth_failed",
    FOLDER_MISSING: "folder_missing",
    FORBIDDEN: "denied",
}
NOTE_SKIPPED = "Some accounts could not be searched (see skipped); the results are incomplete."
NOTE_MORE = "More messages may match than were returned; narrow the filters or raise limit (at most 25)."
SEARCH_UNTRUSTED_KEYS = ("subject", "from", "from_more", "sent_date")


@dataclass(frozen=True)
class AccountItem:
    account: str
    address: str
    folders: tuple[str, ...]
    search: str
    access: str
    description: str | None = None


class MailService:
    """The server's operations. ``backend`` is resolved lazily, so list-only calls never build it."""

    def __init__(
        self,
        access: AccountAccess,
        credentials: CredentialStore,
        backend: Callable[[], MailBackend | None],
        *,
        clock: Callable[[], float] = time.monotonic,
        search_deadline: float = SEARCH_DEADLINE_SECONDS,
        message_deadline: float = MESSAGE_DEADLINE_SECONDS,
    ):
        self._access = access
        self._credentials = credentials
        self._backend = backend
        self._clock = clock
        self._search_deadline = search_deadline
        self._message_deadline = message_deadline

    # ---------------------------------------------------------------- grants

    def grant(self, caller: VerifiedToken | None) -> Grant:
        """The caller's effective accounts and scopes (empty for no caller)."""
        if caller is None:
            return Grant(client_id=None, accounts=(), scopes=())
        return self._access.grant(caller.client_id, caller.scopes)

    def _authorise(self, caller: VerifiedToken | None, tool: str) -> Grant:
        """The grant, or ``Forbidden`` if it carries none of the tool's scopes or no account."""
        grant = self.grant(caller)
        if not any(scope in grant.scopes for scope in TOOL_SCOPES[tool]):
            raise Forbidden()
        if not grant.accounts:
            raise Forbidden()
        return grant

    @staticmethod
    def _granted(grant: Grant, alias: str) -> Account:
        """The granted account for ``alias``. Unknown and not-granted look the same."""
        for account in grant.accounts:
            if account.alias == alias:
                return account
        raise AccountNotFound()

    def backend(self) -> MailBackend:
        backend = self._backend()
        if backend is None:
            raise Unavailable()
        return backend

    def password_for(self, account: Account, grant: Grant) -> Secret:
        """The app password for an account the grant allows; never for any other alias."""
        if account.alias not in grant.aliases:
            raise Forbidden()
        secret = self._credentials.password(account.alias)
        if secret is None:
            raise Unavailable()
        return secret

    # ---------------------------------------------------------------- fan-out

    def _fan_out(
        self,
        grant: Grant,
        accounts: Sequence[Account],
        deadline: float,
        task: Callable[[MailBackend, Account, Secret, float], Any],
    ) -> dict[str, Any]:
        """``task`` per account in worker threads until ``deadline``; alias -> result or ``MailError``."""
        backend = self.backend()
        outcomes: dict[str, Any] = {}
        jobs: list[tuple[Account, Secret]] = []
        for account in accounts:
            try:
                jobs.append((account, self.password_for(account, grant)))
            except MailError as exc:
                outcomes[account.alias] = exc
        if jobs:
            clock = self._clock

            def run(account: Account, password: Secret) -> Any:
                return task(backend, account, password, deadline - clock())  # budget from the start time

            pool = ThreadPoolExecutor(max_workers=min(len(jobs), FANOUT_MAX_WORKERS), thread_name_prefix="mail")
            try:
                futures: dict[Future, str] = {pool.submit(run, a, p): a.alias for a, p in jobs}
                done, pending = wait(futures, timeout=max(deadline - clock(), 0.0))
                for future in pending:
                    alias = futures[future]
                    future.cancel()
                    backend.abort(alias)  # unblocks the worker; its connection is never reused
                    outcomes[alias] = MailTimeout()
                for future in done:
                    alias = futures[future]
                    try:
                        outcomes[alias] = future.result()
                    except MailError as exc:
                        outcomes[alias] = exc
                    except Exception as exc:  # noqa: BLE001 - never a library error or its text
                        logger.error("mail: %s failed for %s (%s)", "worker", alias, type(exc).__name__)
                        outcomes[alias] = Unavailable()
            finally:
                pool.shutdown(wait=False, cancel_futures=True)
        for alias, outcome in outcomes.items():
            if isinstance(outcome, AuthFailed):  # rejected, or blocked by the breaker
                self._credentials.forget(alias)  # re-read on a later call, at most once a minute
        return outcomes

    def _own_addresses(self) -> tuple[str, ...]:
        return tuple(a.address for a in self._access.accounts().values())

    # ---------------------------------------------------------------- tools

    def list_accounts(self, caller: VerifiedToken | None) -> list[AccountItem]:
        """The caller's effective accounts. Configuration only: no network, no credentials."""
        grant = self._authorise(caller, "list_accounts")
        return [
            AccountItem(
                account=a.alias,
                address=a.address,
                folders=a.logical_folders,
                search=a.search,
                access=grant.access,
                description=a.description,
            )
            for a in grant.accounts
        ]

    def search_messages(
        self,
        caller: VerifiedToken | None,
        *,
        account: object = None,
        folder: object = None,
        query: object = None,
        sender: object = None,
        recipient: object = None,
        subject: object = None,
        since: object = None,
        before: object = None,
        unread_only: object = None,
        limit: object = None,
    ) -> dict[str, Any]:
        started = self._clock()
        grant = self._authorise(caller, "search_messages")
        alias = validators.optional_account(account)
        logical = validators.folder(folder)
        criteria = validators.search_criteria(
            query=query, sender=sender, recipient=recipient, subject=subject,
            since=since, before=before, unread_only=unread_only,
        )
        count = validators.limit(limit)
        check_buildable(criteria)  # a filter Gmail cannot express fails before any network
        if alias is not None:
            targets: tuple[Account, ...] = (self._granted(grant, alias),)
            audit.note_call(account=alias)
        else:
            targets = grant.accounts
            audit.note_call(account=audit.ALL_ACCOUNTS)

        searchable = [a for a in targets if logical in a.logical_folders]
        outcomes: dict[str, Any] = {a.alias: FolderMissing() for a in targets if logical not in a.logical_folders}

        def task(backend: MailBackend, acct: Account, password: Secret, budget: float) -> list[MessageSummary]:
            return backend.search(acct, password, logical, criteria, count, allowed=grant.aliases, timeout=budget)

        if searchable:
            outcomes.update(self._fan_out(grant, searchable, started + self._search_deadline, task))

        hits: list[tuple[str, int, MessageSummary]] = []
        skipped: list[dict[str, str]] = []
        maybe_more = False
        for order, acct in enumerate(targets):
            outcome = outcomes[acct.alias]
            if isinstance(outcome, MailError):
                if alias is not None:
                    raise outcome  # one account asked for: its failure is the answer
                skipped.append({"account": acct.alias, "reason": SKIP_REASONS.get(outcome.category, "unavailable")})
                continue
            maybe_more = maybe_more or len(outcome) >= count
            hits.extend((s.internal_date or "", -order, s) for s in outcome)
        hits.sort(key=lambda h: (h[0], h[1], h[2].uid), reverse=True)
        cut = len(hits) > count
        results = [self._summary_item(s) for _, _, s in hits[:count]]

        failed = None
        if skipped and len(skipped) == len(targets):  # every mailbox failed: an outage, not a partial
            categories = {outcomes[a.alias].category for a in targets}
            failed = categories.pop() if len(categories) == 1 else UNAVAILABLE
        audit.note_call(
            accounts_ok=len(targets) - len(skipped), accounts_skipped=len(skipped), partial=bool(skipped),
            failed=failed,
        )
        out: dict[str, Any] = {"results": results, "truncated": cut or maybe_more}
        if skipped:
            out["skipped"] = skipped
        notes = ([NOTE_SKIPPED] if skipped else []) + ([NOTE_MORE] if cut or maybe_more else [])
        if notes:
            out["note"] = " ".join(notes)
        if results:
            out["untrusted_content"] = True
        return out

    def _summary_item(self, s: MessageSummary) -> dict[str, Any]:
        fields = parse_headers(s.headers)
        untrusted = {k: v for k, v in untrusted_metadata(fields).items() if k in SEARCH_UNTRUSTED_KEYS}
        item: dict[str, Any] = {
            "id": format_message_id(s.account, s.folder, s.uidvalidity, s.uid),
            "account": s.account,
            "folder": s.folder,
        }
        if s.internal_date:
            item["date"] = s.internal_date
        item["unread"] = s.unread
        if s.attachments is None:
            item["attachments_unknown"] = True  # the structure could not be read (hostile or too large)
        elif s.attachments:
            item["attachments"] = s.attachments
        item[UNTRUSTED_KEY] = untrusted
        return item

    def get_message(
        self,
        caller: VerifiedToken | None,
        *,
        id: object,  # noqa: A002 - the tool's argument name
        max_chars: object = None,
        offset: object = None,
    ) -> dict[str, Any]:
        started = self._clock()
        grant = self._authorise(caller, "get_message")
        message_id = parse_message_id(id)
        page = validators.max_chars(max_chars)
        start = validators.offset(offset)
        acct = self._granted(grant, message_id.alias)
        audit.note_call(account=acct.alias)
        if message_id.folder not in acct.logical_folders:
            raise FolderMissing()

        def task(backend: MailBackend, account: Account, password: Secret, budget: float) -> MessageDetail:
            return backend.fetch(
                account, password, message_id.folder, message_id.uidvalidity, message_id.uid,
                allowed=grant.aliases, max_bytes=PART_FETCH_MAX, timeout=budget,
            )

        outcome = self._fan_out(grant, [acct], started + self._message_deadline, task)[acct.alias]
        if isinstance(outcome, MailError):
            raise outcome
        return self._message_item(acct, outcome, str(message_id), page, start)

    def _message_item(self, acct: Account, detail: MessageDetail, message_id: str, page: int, start: int) -> dict[str, Any]:
        fields = parse_headers(detail.headers, provider=acct.provider, own_addresses=self._own_addresses())
        body = render_body(
            detail.body, content_type=detail.body_content_type, charset=detail.body_charset,
            max_chars=page, offset=start, fetch_truncated=detail.body_truncated,
        )
        out: dict[str, Any] = {"id": message_id, "account": acct.alias, "folder": detail.folder}
        if detail.internal_date:
            out["date"] = detail.internal_date
        out["unread_before"] = detail.unread_before
        out[UNTRUSTED_KEY] = untrusted_metadata(fields, detail.attachments)
        if fields.auth is not None:
            out["auth"] = fields.auth
        if fields.reply_to_differs:
            out["reply_to_differs"] = True
        if fields.from_is_self:
            out["from_is_self"] = True
        out["body"] = body.body
        out["body_chars_total"] = body.chars_total
        out["body_truncated"] = body.truncated
        if start + page < body.chars_total:
            out["next_offset"] = start + page
        out["source"] = body.source
        if body.hidden_text_removed:
            out["hidden_text_note"] = HIDDEN_TEXT_NOTE
        out["untrusted_content"] = True
        return out

