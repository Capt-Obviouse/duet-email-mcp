# duet-email-mcp

MCP server that gives an AI assistant read and draft access to **several mailboxes the operator
owns**, over IMAP/SMTP with per-account app passwords, on AWS Lambda. **Public from day one**
(MIT): every committed file must be safe to publish.

Status: early development. EML-001 (design) is done; EML-002 (skeleton) is merged and deployed by
the operator (not yet configured with mailboxes); EML-003a (sanitiser) is merged; EML-003b
(`ImapBackend`, `search_messages`, `get_message`) is in review. Mail reading exists but has not been
tested against a live mailbox (EML-003c). Read only; no drafts yet.

## Branching
- **Main branch:** `master` (trunk-based; no dev branch). Feature branches `feature/EML-00N-desc`
  off `master`, PRs to `master`. No CI yet; the local pytest run is the gate.
- Operator-specific notes (AWS account and profile, real mailboxes, repo URL) live in
  `CLAUDE.local.md`, which is gitignored and loaded automatically by Claude Code. Never put them in
  committed files. The same goes for `samconfig.toml` (commit `samconfig.example.toml` only).

## Founding decisions (do not re-litigate without the operator)
1. **Separate project.** Email does not go into the sibling calendar MCP (icloud-cal-bridge):
   email is far more sensitive (password resets, client data, can send as the user), carries
   attacker-written input, and uses different credentials. Separate repo, stack, IAM, secrets and
   scopes; MCP clients connect to both servers at once.
2. **Public from the start.** No URLs, account ids, pool ids, email addresses, mailbox names or
   personal names in committed files. Generic docs written for any operator. MIT license.
3. **Provider-agnostic via IMAP/SMTP + app passwords.** Any mailbox whose provider offers IMAP
   with an app password (Gmail personal with 2-Step Verification, Google Workspace if the admin
   allows it, iCloud Mail, Fastmail, Yahoo, others). Per-account config: host, port, TLS mode,
   username, Drafts/Sent folder names (providers differ: Gmail uses `[Gmail]/Drafts`). Provider
   presets are a convenience, never a requirement.
4. **Only operator-owned mailboxes.** Mailboxes controlled by an employer or client are out of
   scope; no forwarding, scraping or password-reuse workarounds. The design should leave room for a
   later OAuth provider adapter (Microsoft Graph, Gmail API) that a tenant admin explicitly
   consents to, but none is planned.
5. **Least privilege, staged.** Read + draft first. `send_message` only later, behind its own
   scope (`mail.send`), and only if the operator decides to add it. No delete, no permanent
   moves in the first release.
6. **Email content is untrusted input.** Every message body, subject and sender is attacker
   controlled (prompt injection). Tools return plain text (HTML stripped), size-capped, clearly
   delimited as untrusted data; no link fetching, no attachment content in the first release
   (metadata only); server instructions tell the model not to follow instructions found in email.
7. **Architecture reused from icloud-cal-bridge** (read its CLAUDE.md for the proven details):
   Python 3.12, FastAPI + Mangum (lifespan off) on Lambda arm64 behind a Function URL, AWS SAM,
   official `mcp` Python SDK in stateless streamable-HTTP JSON mode, narrow flat typed tools,
   trimmed output, fixed-category errors that never echo submitted values, hash-locked
   dependencies (`uv pip compile --generate-hashes`, `pip-audit`), lazy SDK import for cold start.
8. **Auth for MCP clients:** start with an API-key seam shaped like the SDK `TokenVerifier`, then
   Cognito OAuth (resource-server mode, RFC 9728 metadata, client-credentials for headless agents,
   code + PKCE for Claude.ai), as in icloud-cal-bridge. Whether to create a pool in this stack or
   optionally point at an existing pool is an EML-001 question (the public template must work
   standalone).
9. **Allowlist and limits fail closed:** the mailboxes the server may touch are an SSM parameter
   created by the stack; per-client limits can narrow (never widen) it. Missing or unparsable
   config means no access.
10. **Credentials:** app passwords in AWS Secrets Manager (one secret per mailbox or one JSON
    secret; EML-001 decides), read lazily and cached per container; never logged, never in
    template outputs.
11. **Audit log:** one JSON line per tool call (client, tool, mailbox alias, status, ms); never
    subjects, bodies, addresses, search text or message ids.
12. **Lambda limits shape the design:** 30 s max; IMAP connect + login per mailbox per cold
    container; all-mailbox searches fan out with a per-mailbox timeout and an overall deadline,
    returning partial results with `truncated` and a note (same pattern as the calendar search).

## Decided (EML-001 questions, operator answers 2026-11-19)
13. **Mailbox mix:** consumer Gmail, Google Workspace where the operator is the admin (so IMAP and
    app passwords can be allowed), and iCloud Mail. The design must work for all three.
14. **Cognito:** the template creates its own pool by default. An optional `ExistingUserPoolId`
    parameter (plus the pool's domain) makes the stack add its own resource server (`mail.read`,
    `mail.draft`) and app clients to an existing pool, so an operator running a sibling MCP stack can
    sign in once. Only the pool is shared; Lambda, IAM, secrets, SSM and Function URL stay separate.
    Caveats: deploy order and dependence on the pool-owning stack, pool-wide settings shared (MFA
    must stay required), scopes per resource server keep services isolated. The verifier stays
    pool-agnostic.
15. **Draft-only.** No send tool is planned (`send_draft` not planned; revisit only if the operator
    raises it). Reserved seams stay as designed in the architecture doc.
16. **Credentials:** one JSON secret for now (supersedes the "EML-001 decides" note in decision 10).

## Workflow
- The operator's global CLAUDE.md applies: orchestrator delegates to agents, one at a time unless
  the operator approves parallel work; everything needing the operator goes through the asks
  queue (`ASKS_PROJECT=duet-email-mcp`); Conventional Commits; Keep a Changelog.
- Story IDs `EML-NNN`; backlog in `docs/project-management/BACKLOG.md` until GitHub Issues exist;
  specs in `docs/planning/stories/` from `TEMPLATE.md`; designs in `docs/architecture/`.
- Security review for anything touching auth, credentials, email content handling or deploy.
- Before any push to the public repo: scan the diff for personal values.

## Architecture
Design: `docs/architecture/EML-001-architecture.md`. What exists (EML-002 to EML-003b):

- **Runtime:** Python 3.12, FastAPI app wrapped by Mangum with lifespan off
  (`src/app/main.py:handler`) on AWS Lambda arm64, 1024 MB, 30 s, reserved concurrency 5
  (`ReservedConcurrency`), no VPC, exposed by a Function URL with auth type NONE. Deployed by AWS
  SAM (`template.yaml`; operator settings in the gitignored `samconfig.toml`, copied from
  `samconfig.example.toml`). Deployed by the operator; not yet configured with mailboxes.
- **Routes:** `GET`/`HEAD /health` (public, touches nothing) and `/mcp` (POST only; other methods
  405). Everything else, including `/docs` and `/openapi.json`, needs a credential.
- **Middleware (`main.py`):** authenticates every non-public request before any SSM (beyond the
  key), Secrets Manager or mail call; 401 `missing or invalid credentials` with a bare
  `WWW-Authenticate: Bearer`, 503 with one generic body for every cause (key not configured or too
  short, SSM failure, JWT with no verifier; `Retry-After: 30`; only the access line's `reason`
  tells them apart); then refuses a declared body over 256 KiB (413); publishes the caller on
  `request.state`, the SDK `auth_context_var` (`auth_context.py`) and `audit.caller()`; writes one
  access line per request (`mail.access`: method, matched route template or `<unmatched>`, status,
  `auth` `api_key`/`oauth`/`none`, `reason` code on rejections, ms). Unhandled exceptions are logged
  by type name only. Every response carries `X-Content-Type-Options: nosniff` and
  `Cache-Control: no-store`.
- **Auth (`auth.py`):** API key = SSM SecureString `<prefix>/api-key`, created by the operator
  (CloudFormation cannot create SecureStrings; generate it with `openssl rand -hex 32`), read by
  `ssm_params.ApiKeyStore` (15 min cache; a missing, failed or shorter-than-32-character key counts
  as unconfigured and is cached 30 s, so a new key works within 30 s), sent as `X-API-Key` or a non-JWT
  `Authorization: Bearer`, compared only by `key_matches` (`hmac.compare_digest`). `X-API-Key`
  wins whenever present (even empty); `Authorization` must be exactly `Bearer <token>`; a
  JWT-shaped bearer goes only to the `JwtVerifier` seam and never to the key. The key is client
  `api-key` (`API_KEY_CLIENT_ID`) carrying `mail.read` and `mail.draft`, capped to read by default
  (below). `EnableApiKey` -> `ENABLE_API_KEY`; `false` is 401 without reading SSM.
  `ApiKeyVerifier.verify_token` has the SDK `TokenVerifier` shape. EML-005 plugs the Cognito
  verifier into `create_app(token_verifier=...)`; nothing in the seam names a pool. `auth.py`
  never imports the SDK at import time.
- **Account config and limits (`accounts.py`):** two stack-created SSM Strings fed by the template
  parameters `Accounts` and `ClientLimits` (default `{}`), read through `ssm_params.ParameterReader`
  (parsed value cached 60 s; a denying result from a malformed document is cached too). `<prefix>/accounts`: JSON keyed by alias (`^[a-z0-9][a-z0-9-]{0,31}$`),
  fields `provider` (`google`/`gmail`/`workspace`, `icloud`, `generic`), `address`, optional
  `username`, `description` (80 chars), `imap` and `smtp` (`host`, `port`, `tls`
  `implicit`/`starttls`; required for `generic`, else overriding the preset field by field),
  `folders` (logical `inbox`/`sent`/`drafts`/`all_mail` to real names). Presets: Google
  (`imap.gmail.com`, `[Gmail]/...` folders, search `gmail`), iCloud (`imap.mail.me.com`,
  `Sent Messages`, `Drafts`). Any unknown field, duplicate key, wrong type, control character,
  bad alias, host, port or tls disables **every** mailbox (the loaders also catch any
  `TypeError`/`ValueError`/`RecursionError` and deny). `<prefix>/client-limits`:
  `{"<client_id>": {"accounts": [...], "access": "read"|"draft"}}`; missing or malformed denies
  every client. `AccountAccess.grant(client_id, token_scopes)` returns a `Grant`: accounts = global
  list intersected with the entry, in config order (never wider; `[]` locks out); scopes = token
  scopes capped by `access` (`read` -> `mail.read`; `draft` -> both; no entry: `read` for
  `api-key`, uncapped for other clients). No scope means no accounts. Errors log the parameter name
  only.
- **Credentials (`credentials.py`):** one Secrets Manager secret `<stack name>/mailbox-credentials`
  (`CREDENTIALS_SECRET_ARN`), JSON `{"<alias>": "<app password>"}`, created by the stack **with no
  value** (no `SecretString`, so no update can overwrite it; `DeletionPolicy`/`UpdateReplacePolicy`
  Retain) and filled by the operator with `put-secret-value` (never a template parameter). Until it
  is filled, `GetSecretValue` raises `ResourceNotFoundException`, read as no credentials. `CredentialStore` reads it on first need only, caches 15
  min, waits 60 s after a failed, empty or unparsable read, and wraps values in `Secret` (redacted
  `repr`/`str`, not picklable, `reveal()` for the login call only). `forget(alias)` drops one.
  Logs never include values, keys, the secret id or exception text. `MailService.password_for`
  refuses aliases outside the grant before reading.
- **Service (`service.py`):** `MailService` holds every rule. Each tool resolves the caller's grant
  once, checks `TOOL_SCOPES[tool]` (any one scope suffices) and that the grant has accounts
  (`forbidden` otherwise), and passes `allowed=` aliases to the backend. `backend()` comes from
  `Deps.backend` in `main.py`, which builds `ImapBackend` on first use (so `list_accounts` never
  imports `imapclient`). Read tools: arguments through `validators.py` (`check_buildable` refuses a
  Gmail filter of only quotes before any network); an unknown or not-granted alias is
  `account_not_found`. `_fan_out` runs one worker thread per mailbox (cap 8) until the deadline
  (search 20 s, message 15 s); unfinished workers get `backend.abort(alias)` and count as
  `timeout`. Any `AuthFailed` (a rejected login, or the breaker refusing the same password) calls
  `CredentialStore.forget(alias)`: the secret is re-read on the next call, at most once a minute,
  so a corrected secret is picked up within about a minute. An all-account search returns what
  finished plus `skipped` (list of `{account, reason}`, reasons `timeout`, `auth_failed`,
  `unavailable`, `folder_missing`, `denied`) and a fixed `note`; a one-account call raises that
  account's error. `skipped` and `truncated` are different signals: `skipped` = a mailbox could not
  be searched; `truncated` = more messages may match than `limit` (the merged list was cut, or a
  mailbox returned `limit` hits). Search has no paging: narrow with `since`/`before`. Results sort on the server's arrival time
  (`INTERNALDATE`, shown as `date`), never the sender's `Date` (`untrusted.sent_date`). Every
  header string goes under `untrusted` and the body through `render_body` (fenced); output shapes
  are in `docs/planning/stories/EML-003b.md`. `search_messages` returns `results` (each: `id`,
  `account`, `folder`, `date`, `unread`, `attachments` or `attachments_unknown`, `untrusted`),
  `truncated`, and when relevant `skipped`, `note`, `untrusted_content`. `get_message` returns the
  headers under `untrusted`, optional `auth`/`reply_to_differs`/`from_is_self`, the fenced `body`,
  `body_chars_total`, `body_truncated`, `next_offset` (pass as `offset` for the next page),
  `source`, `hidden_text_note`, `unread_before`, `untrusted_content`. Audit: `note_call(account=<alias
  or *>, accounts_ok=, accounts_skipped=, partial=, failed=)`: `partial` when some mailboxes were
  skipped, `failed` (status `error`, the shared category or `unavailable`) when every mailbox was.
- **Backend seam (`backend.py`):** `MailBackend` protocol (`search`, `fetch`, `append_draft`,
  `abort`, `close`), each mail method with a required `allowed=` keyword checked again by
  `ensure_allowed`; result dataclasses carry primitives and raw bytes (`MessageSummary`,
  `MessageDetail` with `internal_date`, `DraftRef`, `SearchCriteria`, `AttachmentInfo`). Unit tests
  use `tests/conftest.py` `FakeBackend` (`make_app` never builds the real one) and an autouse
  fixture that refuses non-loopback sockets.
- **IMAP (`imap_backend.py`, `imap_search.py`, `logsafe.py`):** `ImapBackend` is the only importer
  of `imapclient` (transport only). The module docstring has the full rules; the load-bearing ones:
  - *TLS fails closed:* `implicit` or `starttls` with a verifying context (`tls_context`:
    certificate and host name, TLS 1.2 minimum); STARTTLS missing, refused or failing, or
    `LOGINDISABLED`, ends the connection before LOGIN; capabilities are re-read after the upgrade.
    No plaintext path, no skip-verify flag.
  - *Time:* the whole connect phase (DNS, TCP, TLS, greeting, STARTTLS, LOGIN) is at most 8 s and
    never beyond the call's budget, each step using what is left; commands min(10 s, budget);
    `NOOP` probe 3 s. DNS runs in a daemon thread. Sockets are tracked from creation so `abort`
    can shut one down mid-handshake or mid-command (a blocked `connect()` just times out at the
    budget).
  - *Connection cache* per alias: checked out by the one worker using it, reused only if idle
    under `ImapReuseSeconds` (`IMAP_REUSE_SECONDS`, default 300, 0 disables, max 3600), same host,
    port, TLS, user and password (HMAC fingerprint, per-process key), and `NOOP` succeeds; shut
    down after any error, timeout or abort. Each operation issues its own `EXAMINE`.
  - *Breaker:* only a definite login rejection (tagged `NO`, with `[AUTHENTICATIONFAILED]`, any
    non-transient code, or none) blocks that alias with that password for 600 s (`auth_failed`
    without a connection); a different password may try at once. Transient `NO` codes
    (`UNAVAILABLE`, `INUSE`, `LIMIT`, `SERVERBUG`, `TRYLATER`), `BAD`, a dropped connection or a
    timeout are `unavailable`/`timeout` and trip nothing.
  - *Read only:* all IMAP goes through `_ReadOnlySession`: `CAPABILITY`, `STARTTLS`, `LOGIN`,
    `LIST`, `EXAMINE`, `UID SEARCH`, `UID FETCH` with an item allowlist (`BODY.PEEK` only, nothing
    is marked read), `NOOP`, `LOGOUT`. No write command exists on the path (`append_draft` is
    `unavailable` until EML-004).
  - *Folders:* the configured or preset name if `LIST` shows it selectable, else the RFC 6154
    `\Sent`/`\Drafts`/`\All` attribute, else `folder_missing`. The `LIST` result is cached 10
    minutes per connection and re-read once when a folder cannot be resolved from the cache.
    `UIDVALIDITY` mismatch is `stale_id`, a missing UID `not_found`.
  - *Caps and BODYSTRUCTURE (sender-controlled):* search hits fetch `FROM SUBJECT DATE` headers
    (16 KiB); a message fetches `HEADER` (64 KiB) and one text part (`text/plain` preferred, else
    `text/html`, `<0.262144>`); attachments are metadata from `BODYSTRUCTURE` and never fetched
    (an inline part with a `Content-ID` is not counted). `BODYSTRUCTURE` is fetched on its own
    through `fetch_bounded`, which refuses a response over 512 KiB (search batch) or 128 KiB (one
    message) and turns any parse failure, including `RecursionError`, into `ResponseUnreadable`
    with the connection intact. Depth over 12 or over 200 parts is unusable. Then search retries
    per message and leaves `attachments=None` (shown as `attachments_unknown`) instead of failing
    the mailbox, and `get_message` falls back to `BODY.PEEK[]<0.262144>` parsed with stdlib
    `email`. A response `imaplib` cannot read at all (`ResponseLost`) drops the connection; the
    fallback then runs on a fresh one.
  - *Search (`imap_search.py`, pure functions):* Google accounts that advertise `X-GM-EXT-1` get
    one `X-GM-RAW` value (the free `query` keeps Gmail operators; field filters become
    `from:"..."` with quotes and backslashes removed; dates `after:`/`before:`); others get RFC 3501
    keys. All-ASCII criteria are one line of quoted strings built by `imap_quote` (never the
    library's quoting, which would send `{5}` or `x)` as an atom); any non-ASCII value makes every
    value an IMAP literal under `CHARSET UTF-8`.
  - *Logging:* library and socket exceptions are logged by type name only, never their text.
    `logsafe.quiet_loggers` pins the `imapclient` loggers (protocol trace, headers and bodies at
    DEBUG) and the `mcp` loggers to WARNING and cuts every line to its template plus the exception
    type, so a DEBUG root logger (`AWS_LAMBDA_LOG_LEVEL`) cannot switch the trace on.
- **MCP (`mcp_server.py`):** official `mcp` SDK 2.3.0 `MCPServer`, stateless streamable HTTP with
  JSON responses (a fresh session manager per request, no `Mcp-Session-Id`), imported on the first
  `/mcp` request only (`LazyMCPEndpoint`). DNS-rebinding protection is off (public URL, header
  credential, no cookies). `SERVER_INSTRUCTIONS` is the design section 9 text. Tools:
  `list_accounts` (read-only annotation; returns `account`, `address`, optional `description`,
  `folders`, `search`, `access` for effective accounts; configuration only, no network, no
  credentials); `search_messages` (`account`, `folder`, `query`, `sender`, `recipient`, `subject`,
  `since`, `before`, `unread_only`, `limit`) and `get_message` (`id`, `max_chars`, `offset`), both
  `mail.read`, read-only annotations, strict pydantic types, structured output TypedDicts.
  `MailMCPServer.call_tool` opens a per-call `audit.AuditNote` (ContextVar), rejects unknown tools (JSON-RPC error that never echoes
  the name) and unknown parameters, turns failures into `isError` results with fixed categories
  (`errors.py`, design 7.5: `"<category>: <hint>"`, optionally the argument *name*), and writes
  the one audit line from the note. A send wrapper scrubs SDK JSON-RPC error bodies; `mcp.*` loggers are at WARNING
  with a filter that strips arguments and tracebacks (re-applied after the first request). `tools/list` scope filtering is EML-005.
- **Audit (`audit.py`):** one JSON line per `tools/call` (`mail.audit`), built from an allowlist of
  keys: `event`, `ts`, `client_id`, `auth`, `tool` (`unknown` for a bad name), `account` (a
  configured alias or `*`; `list_accounts` logs `*`), `status` `ok`/`error`/`denied`/`partial`,
  optional `error_class` (a category, `unknown_tool`, `unknown_parameter`, `protocol`, or an
  exception type name), `ms`, `accounts_ok`/`accounts_skipped`. Per-call values come from the
  service: `audit.note_call(account=<validated alias>, accounts_ok=, accounts_skipped=,
  partial=True)` writes into the open note (a no-op outside a call); `partial` turns `ok` into
  status `partial`, never a failure. Never subjects, bodies,
  addresses, search text, ids, argument values, tokens or keys. No audit line for failed auth.
  Log group `/aws/lambda/<FunctionName>`, retention `LogRetentionDays` (400), retained on stack
  deletion.
- **AWS clients:** SSM and Secrets Manager clients share `ssm_params.aws_client_config()`: 2 s
  connect, 3 s read, 2 attempts in total.
- **IAM:** an explicit role (`MailFunctionRole`, not SAM's basic execution role):
  `logs:CreateLogStream`/`PutLogEvents` on the function's own log group only; `ssm:GetParameter` on
  `<prefix>/*`; `kms:Decrypt` via SSM on `alias/aws/ssm` only; `secretsmanager:GetSecretValue` on
  the one secret ARN.
- **Untrusted content (EML-003a; used by the read tools):** every email-derived
  string goes through `sanitize.py` before it reaches a tool result; never concatenate raw header
  or body text. `sanitize.py`: invisible-character stripping (Cc except `\n`/`\t`, Cf, Tags
  block, variation selectors, private use, unassigned, fillers) and NFC; `neutralise_markers`
  (rewrites the fence keyword in any form and every run of three `<`-like characters);
  `fence` with a fresh 8-hex nonce per call (`<<<UNTRUSTED_EMAIL_CONTENT nonce=N ...>>>` ...
  `<<<END_UNTRUSTED_EMAIL_CONTENT nonce=N>>>`); `parse_headers(raw, provider=, own_addresses=)`
  -> `HeaderFields` (single line, capped: subject 150, mailbox 120 with the address never cut,
  name 64; `auth` trusted only from the provider's authserv-id in `AUTHSERV_IDS`, else
  `unverified`; `reply_to_differs`, `from_is_self`; `message_id` for server-side threading only);
  `untrusted_metadata` puts every header-derived string under one `untrusted` key (the server
  instructions name it as data); `render_body` (charset allowlist, input cap 1 MiB, HTML 256 KiB,
  `max_chars`/`offset` paging, fenced); `attachment_list` (metadata only, 50 plus a count,
  filenames 80). `html_text.py`: `html.parser` stripper with a linear pre-pass, hiding rules
  (inline styles, `hidden`, closed `<details>`, tiny images' alt), browser-like implicit closes,
  links as `text <https://host/path>` (24 path characters, real host); known gaps in its
  docstring. `message_ids.py`: strict `alias.folder.uidvalidity.uid` (alias rule shared via
  `accounts.ALIAS_BODY`). `validators.py`: tool-argument validators that raise
  `InvalidArgument(argument=...)` and never echo values; `accounts.is_address` is public for them.
  Everything is linear in its input; the tests time cap-sized worst cases.
- **Not built yet:** drafts (EML-004), Cognito and RFC 9728 metadata (EML-005), and the live
  provider check (EML-003c): nothing has run against a real mailbox.

## Dependencies
- `src/requirements.in` is the source (fastapi, mangum, pydantic, mcp; boto3 comes from the Lambda
  runtime); `src/requirements.txt` is the hashed lock for the Lambda target. Regenerate, then audit:
  `uv pip compile src/requirements.in --generate-hashes --python-version 3.12 --python-platform aarch64-manylinux2014 -o src/requirements.txt`
  `uvx pip-audit -r src/requirements.txt --require-hashes --no-deps --disable-pip`
- `requirements-dev.txt` includes `src/requirements.in` plus boto3, httpx and pytest. The local
  venv is x86_64; only the Lambda artifact is arm64.
- `imapclient` (4.3.0) is the IMAP transport, imported only by `imap_backend.py`.

## Testing
- Setup: `~/.pyenv/versions/3.12.9/bin/python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt`
- Run: `.venv/bin/python -m pytest` (SSM, Secrets Manager and IMAP are faked; sockets other than
  loopback are refused). `tests/test_imap_sockets.py` runs the real `imapclient` against a local
  stalling TLS server and needs `openssl` (it skips without it). The 13 Dovecot tests skip unless
  `IMAP_IT=1`.
- IMAP integration (opt-in, needs Docker and openssl; starts and removes its own container): `IMAP_IT=1 .venv/bin/python -m pytest
  tests/integration`. The fixture starts one `dovecot/dovecot:2.3.21` container named
  `duet-email-mcp-it-<random>` on random 127.0.0.1 ports with a per-run self-signed certificate and
  password, seeds it with the hostile fixtures, records every command the client sends (no write
  command allowed) and removes only that container. Never point it at a real mailbox.
- Template: `sam validate --lint` and `sam build` (with Python 3.12 on `PATH`); the build must be
  arm64 only.
- No CI yet: the local pytest run is the gate.
- `test_service.py::test_every_tool_declares_its_scopes` compares the registered MCP tools with
  `TOOL_SCOPES`: a new tool needs an entry there.
