# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Project skeleton: CLAUDE.md with the founding decisions, MIT license, planning folders.
- EML-001 architecture and threat-model spike: `docs/architecture/EML-001-architecture.md` (IMAP on Lambda, fan-out, account config, credentials, tool surface, untrusted-content handling, auth, send seams, STRIDE threat model, cost, story revisions).
- EML-002 skeleton:
  - FastAPI + Mangum (lifespan off) app on Lambda: public `GET /health`, stateless MCP
    (streamable HTTP, JSON responses, SDK imported lazily) at `POST /mcp`.
  - API-key auth (SSM SecureString `<prefix>/api-key`, `X-API-Key` or non-JWT Bearer,
    constant-time compare), `EnableApiKey` switch, and a pool-agnostic JWT verifier seam
    (a JWT bearer is 503 until EML-005). The verifier has the SDK `TokenVerifier` shape.
  - Account config (`<prefix>/accounts`) and client limits (`<prefix>/client-limits`) parsers
    that fail closed; provider presets for Google and iCloud; limits only narrow; the API key
    client is read only unless `client-limits` grants `draft`.
  - Secrets Manager credentials reader for one JSON secret: lazy, cached 15 minutes, values
    redacted, never logged.
  - `MailBackend` protocol and result types (no IMAP code yet).
  - `list_accounts` tool (configuration only, no network).
  - One audit JSON line per tool call, built from an allowlist of fields; access line per request.
  - Server instructions text telling the model that email content is untrusted data.
  - Fixed error categories that never echo submitted values.
  - SAM template (arm64, Python 3.12, 1024 MB, 30 s, reserved concurrency 5, no VPC, Function
    URL), `samconfig.example.toml`, hash-locked `src/requirements.txt`, test suite.
  - Per-call audit note so tools can record the alias addressed, fan-out counts and `partial`.
  - README: creating the API key and filling the credentials secret; forcing a key rotation.
- EML-003a untrusted-content sanitiser (pure code, stdlib only, not yet wired into a tool):
  - `sanitize.py`: strips control and format characters (zero-width, bidi, BOM), the Unicode
    Tags block, variation selectors, private-use, unassigned code points and invisible fillers;
    NFC; caps; the per-call random-nonce untrusted-content fence, with every run of three
    `<`-like characters in content rewritten so no marker can be forged; header decoding and
    sanitising (single line, capped, spoofed display names defanged, at most 10 addresses per
    list, well-formed Message-ID only, ISO UTC dates, topmost `Authentication-Results` summary,
    `reply_to_differs`); body decoding, paging (`max_chars`, `offset`) and fencing; attachment
    metadata only.
  - `html_text.py`: HTML to text with `html.parser`; drops active content, comments and hidden
    elements (`hidden`, `aria-hidden`, inline styles that hide text, CSS escapes undone);
    lists, tables, `[image: alt]`; links shown as `text <https://host/path>` for http(s) only,
    without query, fragment or user info, host in punycode; a linear pre-pass cuts unterminated
    constructs so the parser never goes quadratic.
  - `message_ids.py`: strict `alias.folder.uidvalidity.uid` parser and formatter.
  - `validators.py`: argument validators for search, `get_message` and `create_draft`.
  - Hostile-mail fixtures and bounded random fuzz tests.
- EML-003b IMAP read path:
  - `ImapBackend` (`imapclient` 4.3.0, pinned with hashes): implicit TLS or STARTTLS, both
    fail closed with certificate and host name checks and TLS 1.2 minimum; one 8 s budget for the
    whole connect phase (DNS, TCP, TLS, greeting, STARTTLS, login), per-command timeouts bounded by
    the call's budget; a per-container connection cache with an idle limit (`IMAP_REUSE_SECONDS`,
    template parameter `ImapReuseSeconds`, default 300) and a `NOOP` probe, never reused after an
    error, timeout or abort; a 600 s failed-login breaker per mailbox and password that trips only
    on a definite rejection (transient `[UNAVAILABLE]`/`[INUSE]`/`[LIMIT]`/`[SERVERBUG]` refusals
    are `unavailable`).
  - Read only by construction: `EXAMINE` and `BODY.PEEK` through a guard that offers no write
    command, so reading never marks mail as read.
  - Folder resolution by configured name or RFC 6154 special-use flag; `UIDVALIDITY` in every id
    (`stale_id` on a mismatch); fetch caps of 16 KiB (search headers), 64 KiB (message header)
    and 256 KiB (one text part, or the whole-message fallback); attachments listed, never fetched.
  - Search arguments built and quoted by our own code (`imap_search.py`): `X-GM-RAW` for Google
    accounts, IMAP `SEARCH` elsewhere, UTF-8 literals for non-ASCII values.
  - Tools `search_messages` (one account or all at once, newest first by arrival time) and
    `get_message` (fenced plain-text body with paging, sanitised headers under `untrusted`,
    attachment metadata), both `mail.read`.
  - All-account fan-out: one thread per mailbox, 20 s deadline, slow mailboxes aborted (their
    sockets shut down in every phase, including the TLS handshake), partial results with `skipped`
    reasons and a note; `truncated` means only that more messages may match. Audit lines record
    the alias, counts and `partial`, or `error` when every mailbox failed.
  - Opt-in Dovecot integration tests (`IMAP_IT=1`) seeded with the hostile fixtures, including
    1500-deep and 20 000-part MIME messages; real-socket stall tests against a loopback TLS
    server (`tests/test_imap_sockets.py`).

### Security
- EML-003b: a tagged `NO`/`BAD` reply to the `BODYSTRUCTURE` fetch no longer fails the whole search or
  `get_message`; it is treated like an unreadable structure (hits kept with `attachments_unknown`,
  `get_message` uses its whole-message fallback).
- EML-003b review fixes:
  - One attacker-sent message can no longer make a mailbox unsearchable or a message unreadable:
    `BODYSTRUCTURE` is fetched apart from the headers and parsed only under a size bound, and any
    parse failure (including `imapclient`'s `RecursionError` on deep nesting) leaves that hit with
    `attachments_unknown` or takes the capped whole-message fallback (on a fresh connection if
    needed); a fallback the stdlib parser cannot handle shows the raw text, fenced.
  - `imapclient` and `imaplib` loggers are pinned to WARNING with the redaction filter, and the
    protocol trace is discarded, so a DEBUG root logger cannot write mail data to the logs.
  - RFC 2231 attachment names decode only through the sanitiser's charset allowlist.
  - After an `auth_failed` the secret is re-read at most once a minute, so a corrected app
    password is used within about a minute without hammering Secrets Manager.
- EML-002 review fixes: the credentials secret is created with no value, retained on deletion
  and replacement, and named after the stack, so stored app passwords cannot be overwritten or
  orphaned; SSM and Secrets Manager calls have 2 s/3 s timeouts and 2 attempts; a missing,
  failed or throttled API-key read is cached 30 s; a stored key under 32 characters counts as
  unconfigured; every 503 has the same generic body; malformed accounts or client-limits of any
  shape deny, log once and are cached; the function role writes only to its own log group; the
  log group is retained; responses carry `nosniff` and `no-store`.
- EML-003a review fixes (sanitiser, not yet wired into a tool):
  - Every sanitiser step is linear: trailing blanks are trimmed per line (a 256 KiB run of
    spaces took over a minute), comment terminators are found with one search, end tags and
    implicit closes use a per-name index of open elements, plain tags are pre-scanned in bulk,
    parsing stops once nesting overflows; HTML is cut at 256 KiB before parsing. Timing tests
    cover each shape and a combined worst case at the fetch cap.
  - More hidden text is dropped: off-screen positioning, margins and `translate`, `clip` and
    `clip-path` that leave nothing, 1px boxes with `overflow:hidden`, fonts under 3px, closed
    `<details>` beyond the first `<summary>`, `<rp>`, alt text of images of 2px or less; link
    paths are shown up to 24 characters.
  - HTML is read closer to a browser: an unclosed `<head>` no longer blanks the mail; `<p>` and
    `<li>` close implicitly, so a hidden paragraph cannot hide the next one.
  - The fence keyword (`UNTRUSTED` `EMAIL` `CONTENT` in any case, spacing, accents or look-alike
    letters) and more `<` look-alikes (`«`, `《`, `≪`, `⟪`, `<` with combining marks) are
    neutralised in content; the open marker and the server instructions say only markers with
    the call's nonce are real.
  - `Authentication-Results` is trusted only from the provider's own authserv-id
    (`mx.google.com` for Google accounts; none yet for iCloud and generic accounts, shown as
    `unverified`) and parsed strictly, so a sender-chosen property value cannot pose as a result.
  - Links: backslashes are read as `/`, as browsers do, so the shown host is the real one;
    numeric IPv4 forms are normalised and IPv6 keeps its brackets.
  - Header text has tight caps (subject 150, shown mailbox 120 with the name cut and never the
    address, display name 64, filename 80) and `untrusted_metadata` groups it under one
    `untrusted` key; Message-ID is never shown. `from_is_self` flags mail claiming the operator's
    own address.
  - Body charsets come from an allowlist (UTF-7, HZ and other escape codecs are read as UTF-8);
    draft recipients with `%` or `!` in the local part are rejected.
- EML-003a round-2 review fixes:
  - A `font-size:0` container no longer blanks descendants that set a readable size of their
    own (the column trick of newsletter and receipt templates); text in an unreadable inherited
    font is still dropped. `render_body` sets `hidden_text_removed` when a significant amount of
    invisible text was dropped, with `HIDDEN_TEXT_NOTE` for the tool to show outside the fence.
  - Table cells, rows and sections, `<dt>`/`<dd>` and `<option>` close implicitly, so an
    unclosed-cell table no longer hits the nesting cap and drops the rest of the mail; a
    `<table>` closes an open `<p>`; text after an unclosed `<head>` is shown; `aria-hidden` alone
    no longer hides text; a nesting-cap cut is reported as `truncated`.
  - The auth summary leads with `sender_verified` (DMARC pass only) and `dmarc`; the server
    instructions say SPF or DKIM pass alone does not verify the visible sender.
  - Link hosts over 253 characters are dropped before IDNA encoding (worst case at the fetch cap
    3.7 s to about 0.6 s).

### Changed
- Recorded the EML-001 operator decisions (2026-11-19): optional reuse of an existing Cognito pool via `ExistingUserPoolId`, draft-only (no send tool planned), one JSON secret for credentials.
- Backlog: EML-003 split into 003a, 003b and 003c; EML-002 grows to include account config, audit and `list_accounts`.
- `HeaderFields` gains `from_more`; `untrusted_metadata` shows the sender's `Date` as
  `sent_date`. Search filters are named `sender` and `recipient` (not `from`/`to`) [EML-003b].
- `MailBackend` gains `abort(alias)`; `MessageDetail` gains `internal_date` [EML-003b].
- `MessageSummary.attachments` may be `None` (unknown); inline images with a `Content-ID` are not
  counted or listed as attachments; folder listings refresh after 10 minutes per connection;
  `PART_FETCH_MAX` lives in `backend.py`; the client factory takes `remaining` and `track`
  callables; the SDK log filter moved to `logsafe.py` [EML-003b].
