# Story: EML-003a Sanitiser: untrusted-content handling, message ids, argument validators

**Epic:** none
**Layer:** backend
**Estimate:** M
**Priority:** P1
**Status:** In Review
**Visual:** none
**Assign to:** Developer (then Security: email content handling)

## Description
As the operator, I want every email-derived string cleaned, capped and clearly marked as
untrusted data, and every tool argument strictly validated, so that the read and draft tools
(EML-003b, EML-004) are built on tested, pure functions and an email cannot smuggle hidden
instructions or forge the boundary of the data it sits in.

## Locked decisions
- Founding decision 6 in `CLAUDE.md`; sections 7.2 to 7.5, 8, 9 and 12 (T1, T2, T10) of
  `docs/architecture/EML-001-architecture.md`.
- Pure code, stdlib only: no new runtime dependency, no IMAP, no AWS. HTML to text with a
  `html.parser.HTMLParser` subclass, headers with stdlib `email`.
- Fence format and nonce per section 9 step 5: a fresh 8-hex-digit nonce per call from `secrets`.
- Message id `<alias>.<folder>.<uidvalidity>.<uid>` (section 8): alias per the accounts regex,
  folder the logical name (`inbox`, `sent`, `drafts`, `all_mail`; no encoding needed, since the
  logical names are a closed set without dots), both numbers 1 to 2^32-1.
- Errors are `InvalidArgument` with the argument name only (section 7.5); never the value.

## Acceptance Criteria
- [x] `sanitize.py`: strips `Cc` (except `\n`, `\t`), all `Cf` (zero-width, bidi, BOM), the
      Tags block U+E0000 to U+E007F, variation selectors, private-use, surrogates and
      unassigned code points, plus invisible fillers; NFC; collapses blank lines.
- [x] `html_text.py`: drops `script`, `style`, `head`, `title`, `template`, `noscript`, `svg`,
      `object`, `iframe`, `embed`, comments, and elements with `hidden` or
      an inline style hiding them (`aria-hidden` alone no longer hides: round-2 N3) (`display:none`, `visibility:hidden`, `font-size:0`,
      `opacity:0`, and the other common hiding styles); block tags, list items, tables, images
      and links per section 9 step 3; falls back to a regex strip if the parser fails.
- [x] Fence: fresh nonce per call; any `<<<UNTRUSTED_EMAIL` / `<<<END_UNTRUSTED` in the content
      (any case, spaced, or built from invisible characters) is rewritten so the output never
      contains a forged marker.
- [x] Caps: body `max_chars` (default 20000, max 50000) with `offset` paging and
      `body_chars_total`/`body_truncated`; input capped at 1 MiB before parsing; header fields
      200, display names 120, filenames 120, alt text 80, links 200.
- [x] Header sanitising: RFC 2047 decode that never raises; single line; capped; addresses as
      `Name <addr>` with at most 10 per list and a count of the rest; Message-ID kept only if
      well formed; date as ISO 8601 UTC; best-effort topmost `Authentication-Results` summary and
      `reply_to_differs`.
- [x] Attachment metadata shape: filename, content type, size only, sanitised.
- [x] `message_ids.py`: parse and format round-trip; anything outside the regex is
      `invalid_argument` naming the argument, never echoing the value.
- [x] `validators.py`: alias, folder enum, search text (no CR/LF/NUL/control, caps), dates,
      `limit`, `max_chars`, `offset`, booleans, draft recipients (1 to 10 with cc, strict address,
      display names dropped), draft subject and body, `draft_key`.
- [x] Fixtures for every section 9 rule (hostile HTML mails), plus bounded random fuzz loops (no
      new dev dependency); a 5 MB body finishes under a time bound.
- [x] Unit tests cover new functionality
- [x] CHANGELOG.md `[Unreleased]` updated

## Test Plan
- `.venv/bin/python -m pytest tests/test_sanitize.py tests/test_html_text.py tests/test_message_ids.py tests/test_validators.py`
- `.venv/bin/python -m pytest` (full suite, once at the end)

## Dependencies
- Depends on: EML-002
- Blocks: EML-003b, EML-004

## Notes
- Module layout: `sanitize.py` (text, fence, headers, bodies, attachments), `html_text.py`,
  `message_ids.py`, `validators.py`. `accounts.is_address` is now public for the validators.
- Beyond the design, recorded for review:
  - Fence: every run of three `<`-like characters (ASCII and look-alikes, whitespace between
    allowed) is rewritten to `<<_`, not only the two literal marker prefixes. A superset of
    section 9 step 5; it also defeats case, spacing and invisible-character variants.
  - A linear pre-pass before `html.parser` removes comments, declarations and CDATA and cuts the
    document at any construct that never terminates (as a browser swallows the rest). CPython
    3.12.9's parser is quadratic on such input: a 200 KB unclosed comment or attribute quote took
    minutes (T10).
  - Extra hiding rules: near-zero font size and opacity, transparent colour, zero height or width
    with `overflow:hidden`, `mso-hide:all`, large negative `text-indent`, `scale(0)`; extra dropped
    elements (`math`, `audio`, `video`, `canvas`, `select`, `dialog` and others).
  - Display names lose `<`, `>` and `"`, and are quoted when they hold `@ , ; :`, so a name
    cannot show a fake address before the real one.
  - Unassigned code points are stripped too (an emoji newer than the runtime's Unicode database
    disappears; acceptable).
  - Attachments are listed up to 50 with a count of the rest (the design names no cap).
  - Draft recipients accept only `addr` or `Name <addr>`; the draft body has invisible
    characters removed rather than rejected, so a draft cannot carry Tags-block text.
  - Leading indentation inside `<pre>` is trimmed with every other line.
- Not wired into any tool yet: EML-003b calls these functions from `search_messages` and
  `get_message`, EML-004 from `create_draft`.
- Known gaps (section 9): same-colour text (white on white), text hidden by a class in a
  `<style>` block, and `line-height:0` tricks cannot be detected without a renderer; nor can every
  place where a browser's tree differs from this parser's stack (formatting elements a browser
  re-opens after a misnested end tag, foster-parented table content). The fence and the server
  instructions cover them.

### Review fixes (QA and Security, 2026-12-01)
- DoS (QA B1, W1; Security H1): trailing blanks trimmed per line (no `[ \t]+\n` regex);
  comment end found with one `--!?>` search; open elements indexed by name, so a stray end tag
  is O(1) and implicit closes never scan; plain tags pre-scanned in bulk; parsing stops at the
  nesting cap; HTML cut at 256 KiB before parsing; `Authentication-Results` quoted strings and
  comments removed by a hand-written scan. Worst cases at 256 KiB went from over 60 s (spaces),
  9.5 s (comments) and 4.9 s (end tags over a deep stack) to under 1.1 s. Tests time each
  shape and a combined body at the fetch cap (1 s plain, 3 s HTML: the stdlib parser alone needs
  about 0.9 s for 256 KiB of tags on a loaded box) and check n vs 4n scaling.
- Hidden text (QA W2, Security M3): off-screen `left/top/right/bottom` on positioned elements,
  large negative margins and `translate`, empty `clip:rect`, `clip-path` that clips everything,
  boxes of 1px or less with `overflow:hidden`, fonts under 3px, closed `<details>` beyond the
  first `<summary>`, `<rp>`, alt text of images of 2px or less; link paths shown up to 24
  characters.
- HTML structure (QA W3): an unclosed `<head>` closes at the first body element; `<p>` and `<li>`
  close implicitly as in HTML (scope respected), except when a hidden formatting element a
  browser would re-open sits above them (kept hidden, fail safe). `<table>` does not close `<p>`
  (quirks mode, which most mail is in).
- Caps (QA W4, W6; Security M6): `SEARCH_*` constants removed; subject 150, a shown mailbox 120
  (`FROM_MAX`) with the display name cut and never the address, display name 64, filename 80.
- Header-derived text (Security M6), decision: not fenced, but grouped by
  `sanitize.untrusted_metadata(fields, attachments)` into one dict that every EML-003b/004 result
  puts under the `untrusted` key (`UNTRUSTED_KEY`); the server instructions name that key as
  data. Message-ID is not in it: it stays in `HeaderFields.message_id` for server-side threading.
  Chosen over moving headers into the fence because search hits need structured fields.
- `Authentication-Results` (Security M1, QA N5): only the topmost header, only if its authserv-id
  is the provider's own (`AUTHSERV_IDS`: Google `mx.google.com`; iCloud and generic none, so
  always `unverified`; `trusted_authserv_ids=` overrides), and only `;`-clauses starting with
  `method=result`. The provider's own header is the only trusted one. iCloud writes one header
  per method under several ids; supporting it needs a real sample (follow-up).
- Links (Security M2, QA N3): `\` read as `/` before parsing; percent-escaped hosts decoded;
  numeric IPv4 forms normalised (`0x7f.1` is `127.0.0.1`); IPv6 in brackets; a host IDNA cannot
  encode drops the link (text kept).
- Fence (Security M4, QA N1): the keyword `UNTRUSTED EMAIL CONTENT` in any case, spacing, accent,
  fullwidth or Cyrillic/Greek look-alike form becomes `[fake marker]`; `«`, `《`, `≪`, `⟪`, `⦉`,
  `≮` and `<` with combining marks count as `<`. The open marker and the server instructions
  say only markers carrying the call's nonce are real.
- Lows: charset allowlist (UTF-7, HZ, ISO-2022 other than Japanese read as UTF-8; QA N4);
  `Mailbox.display` neutralised after dropping quotes; `%` and `!` rejected in draft recipient
  local parts; `from_is_self` when From is one of the operator's addresses; message-id alias
  rule shared via `accounts.ALIAS_BODY`; independent invisible-character and look-alike lists in
  the tests; vacuous nonce and weak no-echo assertions replaced; header fuzz covers Reply-To,
  Cc, encoded CRLF and Authentication-Results.

### Round-2 security fixes (2026-12-02)
- N1 (font size): `font-size` is inherited state, not a hidden region. Rule
  (`html_text.font_size_state`): a size below 3px (or its unit's equivalent, `_TINY_FONT`) makes
  text unreadable; an absolute length at or above it, a viewport unit or a keyword (`small`,
  `medium`, ...) makes it readable again; `rem` is readable unless the `<html>` element's own font
  is tiny; a parent-relative size (`em`, `%`, `ex`, `ch`, `smaller`, `larger`, `inherit`,
  `calc()`) keeps the parent's state (a share of zero is zero). Images and structure show in a
  tiny font; a link whose only text is unreadable is not shown. Fixtures: column newsletter with
  the `font-size:0` whitespace trick, receipt with a "Pay now" button in a `font-size:0` cell.
- N1 (signal): `html_to_text_report` counts the letters and digits the hiding rules removed (not
  `script`, `style`, `head`, ...). `BodyText.hidden_text_removed` is set when that is at least 200
  (`HIDDEN_NOTE_MIN_CHARS`) or at least the visible letters and digits (a blank result). A
  preheader alone does not set it. EML-003b shows `HIDDEN_TEXT_NOTE` outside the fence when set;
  the server instructions tell the model to pass it on.
- N3: implicit closes for `td`/`th`, `tr`, `tbody`/`thead`/`tfoot` (table scope), `dt`/`dd` (like
  `li`, with `li` as a boundary) and `option`; a `<table>` closes an open `<p>` (standards mode;
  this reverses the round-1 quirks-mode choice); non-blank text after an unclosed `<head>` closes
  it; `aria-hidden` dropped as a hiding rule (it hides nothing from a sighted reader; combined
  with a visual rule, the visual rule hides). A nesting-cap cut sets `truncated`. Fixture: a
  300-row table with unclosed cells.
- N4: `auth_summary` returns `sender_verified` (true only for `dmarc=pass` in the trusted header)
  first, then `dmarc`, `spf`, `dkim`. SPF and DKIM pass for whatever domain the sender chose, so
  they stay as detail. The server instructions say so.
- N2 (perf notes): worst cases at the 256 KiB fetch cap measured by Security: HTML with 65
  links each with a 4000-character non-ASCII host 3.7 s (IDNA, ~60 ms a link), now about 0.6 s
  because hosts over 253 characters (invalid anyway) are dropped before IDNA; implicit `p`/`li`
  storms 1.0 to 2.0 s; 131k distinct CJK characters 1.8 to 2.4 s (keyword fold, `_fold_char`
  NFKD per distinct character). At the sanitiser's own 1 MiB plain-text cap the fold costs 13 to
  15 s on hostile distinct-character text. See the EML-003b hand-off below.

### Hand-offs (deferred by decision, not implemented here)
- EML-003b (review N2): keep the 256 KiB per-part fetch cap. Do **not** use the 1 MiB fallback
  fetch named in architecture T10 unless the keyword fold is first time-bounded (or skips
  characters that cannot fold to a Latin letter, such as CJK ideographs and Hangul) or its cache
  enlarged: at 1 MiB a hostile body costs about 15 s of the 30 s budget.
- EML-003b: put `HIDDEN_TEXT_NOTE` next to the fenced body when `hidden_text_removed` is set, and
  show `auth` as returned (`sender_verified` first).
- EML-003b: search-hit mapping from `MessageSummary` (which date to show: sender `Date` header vs
  server `internal_date`), whether hits carry the Message-ID header (QA W5, Security M6);
  `next_offset`/`offset` in the `get_message` result; the JSON shape of `to`/`cc` counts;
  showing every From mailbox or a `from_multiple` flag (Security Low 2); IMAP quoting of search
  text with a shared `imap_quote` and tests such as `x" OR ALL "` (Security Low 4).
- EML-004: `References`/`In-Reply-To` from the target (well-formed tokens only) and a `Re: `
  helper (QA W5); draft recipient echo and `new_recipient` flags, reply defaults from
  `Reply-To`/`From`, collapsing blank-line runs in the draft body and a `sanitised` flag
  (Security M5, QA note 7).
