# Story: EML-003b ImapBackend and the read tools `search_messages`, `get_message`

**Epic:** none
**Layer:** backend
**Estimate:** L
**Priority:** P1
**Status:** In Review
**Visual:** none
**Assign to:** Developer (then Security: email content handling, credentials, IMAP injection)

## Description
As the operator, I want the assistant to search and read mail across my configured mailboxes over
IMAP, without ever changing a mailbox, so that it can find and summarise messages from several
accounts at once while every byte of email stays fenced, capped untrusted data.

## Locked decisions
- Founding decisions 3 to 7, 9 to 12 in `CLAUDE.md`; design sections 3 (IMAP on Lambda, 3.3 reuse,
  3.4 timeouts, 3.5 TLS), 4 (fan-out), 5.2 (folders), 7.2, 7.3, 7.5 (tools, errors), 8 (ids), 9
  (untrusted content), 12 (T1, T2, T6, T8, T10) and 13 (audit) of
  `docs/architecture/EML-001-architecture.md`.
- `imapclient` is the transport only; everything is parsed with stdlib `email` and rendered through
  the EML-003a sanitiser (`sanitize.py`). Nothing outside `imap_backend.py` imports the library.
- EML-003a hand-offs: 256 KiB per-part fetch cap and **no 1 MiB fallback**; `HIDDEN_TEXT_NOTE`
  outside the fence; `auth` shown as returned (`sender_verified` first); header strings under the
  `untrusted` key.
- Read only: `EXAMINE` and `BODY.PEEK`; no `STORE`, `APPEND`, `EXPUNGE`, `COPY`, `MOVE` or
  read-write `SELECT` can be issued by the read path.

## Acceptance Criteria
- [x] `imapclient` pinned with hashes for aarch64 manylinux; `pip-audit` clean; release notes of
      the 4.x line read and recorded below.
- [x] `ImapBackend`: implicit TLS or STARTTLS, both fail closed (certificate and host name checked,
      TLS 1.2 minimum, STARTTLS missing or refused ends the connection before any credential is
      sent, capabilities re-read after the upgrade); no plaintext path.
- [x] Timeouts: connect + TLS + login 8 s, each command at most 10 s and never beyond the call's
      remaining budget, `NOOP` probe 3 s.
- [x] Per-container connection cache per alias: reuse only when idle under `IMAP_REUSE_SECONDS`
      (300; 0 disables), same endpoint, user name and password, and a `NOOP` probe succeeds; never
      returned to the cache after an error, a timeout or an abort.
- [x] Failed-login circuit breaker per alias (600 s): the same password is not tried again in the
      window; a changed password may be.
- [x] Folder resolution: configured or preset name if `LIST` has it, else RFC 6154 special-use
      (`\Sent`, `\Drafts`, `\All`), else `folder_missing`; `\Noselect` never chosen.
- [x] Ids carry UIDVALIDITY; a mismatch is `stale_id`, a missing UID `not_found`.
- [x] Fetch caps: header block 64 KiB (16 KiB of selected fields for search hits), one text part
      256 KiB (`BODY.PEEK[n]<0.262144>`), never an attachment body; the fallback when
      `BODYSTRUCTURE` is unusable is `BODY.PEEK[]<0.262144>`.
- [x] Search: `X-GM-RAW` on Google accounts that advertise `X-GM-EXT-1` (IMAP `SEARCH` otherwise);
      every caller value sent as a quoted string we build ourselves (ASCII) or a literal
      (`CHARSET UTF-8`), so no value can become an atom, a parenthesis or a literal announcement.
- [x] Fan-out: one thread per mailbox (cap 8), overall 20 s deadline, partial results with
      `truncated`, `skipped` (`timeout`, `auth_failed`, `unavailable`, `folder_missing`,
      `denied`) and a `note`; sockets of unfinished workers shut down.
- [x] Tools `search_messages` and `get_message` (`mail.read`), arguments through `validators.py`,
      fixed-category errors, audit `note_call` with `account`, `accounts_ok`, `accounts_skipped`,
      `partial`.
- [x] `MailService.backend()` builds `ImapBackend` lazily; tests never reach a real network.
- [x] Unit tests with a fake IMAP client for every rule above; opt-in Dovecot integration tests
      (`IMAP_IT=1`) seeded with the hostile fixtures.
- [x] CHANGELOG.md `[Unreleased]` updated

## Test Plan
- Unit: `.venv/bin/python -m pytest tests/test_imap_backend.py tests/test_imap_search.py tests/test_read_tools.py`
- Full suite: `.venv/bin/python -m pytest`
- Integration (needs Docker; starts and removes its own uniquely named Dovecot container on a
  random free port): `IMAP_IT=1 .venv/bin/python -m pytest tests/integration -q`
- Template: `sam validate --lint`, `sam build` (arm64 only).

## Dependencies
- Depends on: EML-002, EML-003a
- Blocks: EML-003c (live gate), EML-004

## Notes

### imapclient 4.x release notes (read 2026-12-02, GitHub releases)
- 4.0.0 (2026-09-11): "breaking" only in packaging (project converted to uv); runtime fixes for
  Python 3.14, state reset after `unselect_folder()`, unsolicited responses in `fetch` dropped.
- 4.0.1: release workflow only. 4.1.0 (2026-09-18): `starttls()` fix for Python 3.14, **timeout
  now applied to TLS connections** (earlier versions could block on the TLS connect).
- 4.2.0 (2026-11-14): **security**: rejects NUL, CR and LF in raw command arguments.
- 4.3.0 (2026-11-17): **security**: rejects NUL and non-literal CR/LF for every command; fixes
  charset and literal boundaries in nested searches; STORE keying; unpickling fix.
- No API change affects this code. **Pinned 4.3.0, not 4.1.0** (design section 3.1 said 4.1.0
  unless the notes showed a problem): the two later releases are the CR/LF/NUL injection hardening
  this server's threat T2 relies on as defence in depth. 4.3.0 is 15 days old; R4's fallback
  (pin back, or stdlib `imaplib`) stands.

### Decisions and deviations, recorded for review
- **Argument names `sender` and `recipient`**, not `from` and `to` (design 7.2): the SDK builds
  tool arguments from the Python signature and passes an alias back as the keyword, and `from` is
  a Python keyword. Validator error names follow.
- **Quoting is ours, not imapclient's**: `imapclient` quotes a value only when it holds a space,
  quote or backslash, so a one-word value such as `{5}` or `x)` would reach the wire as an atom (a
  literal announcement or a syntax break). All-ASCII criteria are rendered by `imap_quote` into
  one pre-built string; any non-ASCII value turns the whole search into `CHARSET UTF-8` with every
  value as a literal. Gmail field filters drop `"` and `\` and are wrapped as `from:"..."`; the free
  `query` keeps Gmail operators (the security boundary is the account, design section 12 T4).
- **Shown date is the server's `INTERNALDATE`** (arrival, set by the provider), and results sort
  on it; the sender's `Date` header appears as `sent_date` under `untrusted`. Design 4.5 sorted on
  the `Date` header, but a sender-chosen date (say 2099) would pin a message to the top of every
  search.
- **Message-ID header not shown** in either tool: no tool consumes it yet (EML-004 threads from our
  id server-side); revisit if a cross-folder lookup tool is added.
- **First From only, plus `from_more`** (count of further From mailboxes) under `untrusted`
  (EML-003a Security Low 2). `HeaderFields` gained `from_more`.
- **Fallback fetch 256 KiB**, not 1 MiB (EML-003a hand-off N2).
- **Single-account search errors are errors** (`auth_failed`, `folder_missing`, ...); an
  all-account search never fails for one mailbox, it lists it under `skipped`.
- **Unknown or not-granted alias is `account_not_found`** for both tools (no hint whether a
  mailbox exists for another client); `all_mail` on an account without it is `folder_missing`.
- **Breaker keyed by a password fingerprint** (HMAC with a per-process random key, never the
  password): the design blocked the alias for 600 s; this also lets a corrected password through
  at once. Only a real login failure makes the service drop the cached password.
- **A connection is checked out of the cache by the worker that uses it** (one thread per
  connection), instead of "the coordinator touches the cache before and after"; a second
  concurrent call for the same alias opens its own connection.
- **Read-only guard**: the backend talks to IMAP through `_ReadOnlySession`, which exposes only
  `CAPABILITY`, `LOGIN`, `STARTTLS`, `LIST`, `EXAMINE`, `UID SEARCH`, `UID FETCH` with an
  allowlist of items (`UID`, `FLAGS`, `INTERNALDATE`, `RFC822.SIZE`, `BODYSTRUCTURE`,
  `BODY.PEEK[...]`), `NOOP` and `LOGOUT`.
- **Login rejection is a tagged `NO` only**: imaplib raises its plain `error` with the server's
  text for `NO`, `abort` for a lost connection and `LOGIN command error: BAD` for `BAD`, and
  imapclient wraps each in `LoginError`. Only the first trips the breaker and makes the service
  forget the cached password; the others are `unavailable` and may retry at once. Review fix
  (W4): a `NO` carrying an RFC 5530 transient code (`UNAVAILABLE`, `INUSE`, `LIMIT`, `SERVERBUG`,
  `TRYLATER`) is also `unavailable` and trips nothing.
- **A missing credential for one mailbox is `unavailable`** in `skipped` (all-account search) or the
  error (one account); the other mailboxes still run.
- **`IMAP_REUSE_SECONDS` is bounded to 0..3600**; anything else fails the cold start, like
  `ENABLE_API_KEY`.
- Template: optional parameter `ImapReuseSeconds` (default 300, 0..3600) feeds
  `IMAP_REUSE_SECONDS` (review note; it was trivial). Outbound IMAP needs no IAM.

### Review fixes (QA and Security round 1, 2026-12-03)
- **Hostile BODYSTRUCTURE (Security M1, QA W1).** Search no longer fetches `BODYSTRUCTURE` with the
  headers. A separate `fetch_bounded` parses it only when the raw response is at most 512 KiB for
  the batch (128 KiB per message); any parse failure, `RecursionError` included, retries one
  message at a time, and an unreadable structure gives `attachments: null` in the backend and
  `attachments_unknown: true` in the tool. A timeout or lost connection in that phase keeps the
  hits. `get_message` takes the 256 KiB whole-message fallback on an unreadable, too large, too
  deep or too wide structure; if imaplib could not even read the line (over its 1 MB limit) the
  connection is dropped and the fallback runs on a fresh connection under the same deadline. If
  stdlib `email` cannot parse the fallback (`RecursionError` at about 1500 levels), the raw text
  after the header block is shown, fenced. Tested with 1500-deep and 10 000/20 000-part
  structures in unit tests and seeded into Dovecot.
- **Connect phase bounded and abortable (QA W3).** The backend opens the socket itself: DNS in a
  daemon thread the worker stops waiting for at the budget, at most four addresses, then TCP, TLS
  handshake, greeting, STARTTLS and login, all sharing one 8 s budget (never past the deadline).
  The socket is tracked from creation, so `abort` reaches the handshake and greeting. Known
  limit: a blocked `connect()` is not woken by a shutdown, but its timeout never passes the
  deadline; a leaked DNS thread ends at the resolver timeout.
- **Real-socket tests (QA W2):** `tests/test_imap_sockets.py` against a loopback TLS server that
  stalls in the handshake, before the greeting or on a named command (needs openssl).
- **Credentials (QA W5, Security L3):** after any `auth_failed` the alias is marked suspect and the
  secret is read again on a later call, at most once every 60 s; other failures never re-read.
- **Logging (Security L2):** `imapclient`, `imaplib` and `response_parser` loggers are pinned to
  WARNING with the redaction filter (`logsafe.py`), and imaplib's protocol trace is discarded, so
  DEBUG from the environment (`AWS_LAMBDA_LOG_LEVEL`) cannot turn it on.
- **Audit:** a search in which every account failed is audited `error` with the shared category
  (`unavailable` if they differ), not `partial`.
- **`truncated` and `skipped` are separate:** `truncated` means only "more may match" (no paging;
  narrow with `since`/`before`); failed accounts appear only in `skipped`.
- **Inline images** (inline disposition with a `Content-ID`) are neither counted nor listed as
  attachments, in the structure path and the fallback.
- **RFC 2231 file names** decode only through the sanitiser's charset allowlist (Security L6).
- **Folder listings** expire after 10 minutes per connection, and a folder missing from a cached
  listing triggers one fresh `LIST`.
- **`PART_FETCH_MAX`** lives in `backend.py` only.

### Accepted risks
- **L4:** a hostile or compromised provider can send huge literals or drip bytes slowly; every read
  is under the call's socket timeout and `abort` frees the thread at the deadline, so the cost is
  one call's budget.
- **L5:** no per-client rate limit; reserved concurrency (5) caps cost now, and Cognito client
  credentials (EML-005) make clients attributable before any wider use.
- **N2:** `abort` cannot wake a worker mid-STARTTLS handshake (`imaplib.starttls` assigns the
  wrapped socket only afterwards). Only generic STARTTLS accounts with a hostile provider are
  affected; the request still returns at its deadline, the cost is one lingering worker thread.

### EML-003c live-gate checklist (Security L1 and the review notes)
- Gmail: `in:trash` and `in:anywhere` in `query` return nothing beyond the examined folder.
- UTF-8 literal search works on Gmail (`X-GM-RAW`) and iCloud (`CHARSET UTF-8`).
- A non-ASCII app password logs in (or is documented as unsupported).
- A deeply nested and a very wide message on each provider: search still works, `get_message`
  falls back, `attachments_unknown` appears.
- Send yourself a message with broken MIME and confirm `search_messages` and `get_message` still
  work on Gmail and iCloud (a provider may answer the `BODYSTRUCTURE` fetch with `NO`/`BAD`).
- Transient login refusals from a real provider are not counted by the breaker.
- Latency and cloud-IP login per provider; folder names resolve.

### Output shapes
`search_messages`:
```
{"results": [{"id", "account", "folder", "date", "unread", "attachments", "attachments_unknown",
              "untrusted": {"subject", "from", "from_more", "sent_date"}}],
 "truncated": bool, "skipped": [{"account", "reason"}], "note": "...", "untrusted_content": true}
```
`get_message`:
```
{"id", "account", "folder", "date", "unread_before",
 "untrusted": {"subject", "from", "from_more", "reply_to", "to", "to_more", "cc", "cc_more",
               "sent_date", "attachments", "attachments_more"},
 "auth": {"sender_verified", "dmarc", "spf", "dkim"}, "reply_to_differs", "from_is_self",
 "body": "<fenced>", "body_chars_total", "body_truncated", "next_offset", "source",
 "hidden_text_note", "untrusted_content": true}
```
Null and false-by-default fields are omitted.
