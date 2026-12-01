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
      `object`, `iframe`, `embed`, comments, and elements with `hidden`, `aria-hidden="true"` or
      an inline style hiding them (`display:none`, `visibility:hidden`, `font-size:0`,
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
- Known gaps (section 9): same-colour text and text hidden by a class in a `<style>` block cannot
  be detected without a renderer; the fence and the server instructions cover them.
