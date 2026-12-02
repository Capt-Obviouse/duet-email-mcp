"""HTML to plain text for untrusted email bodies (design section 9, step 3). Stdlib only.

A ``html.parser.HTMLParser`` subclass, so there is no new supply chain. It keeps what a reader
would see and drops what they would not:

- Active and invisible content: ``script``, ``style``, ``head``, ``title``, ``template``,
  ``noscript``, ``svg``, ``math``, ``object``, ``iframe``, ``embed``, ``rp`` and friends, comments,
  and the content of a ``<details>`` without ``open`` beyond its first ``<summary>``.
- Elements hidden by the ``hidden`` attribute or an inline style that hides them:
  ``display:none``, ``visibility:hidden``, ``opacity:0`` (and near zero), ``mso-hide:all``, ``color:transparent``, a box of at most 1px
  with ``overflow:hidden`` (the screen-reader-only pattern), off-screen positioning (``left``,
  ``top``, ``right`` or ``bottom`` beyond -999px on a positioned element, a large negative
  ``margin`` or ``text-indent``, ``translate`` off-screen), ``clip:rect`` with no area,
  ``clip-path`` that clips everything, ``transform:scale(0)``. CSS escapes and comments inside
  the style are undone first, so ``d\\69splay:none`` is still recognised. ``aria-hidden`` alone
  hides nothing a sighted reader misses, so it is not a hiding rule (review N3).
- Text in an unreadable font (``font-size:0``, or below 3px; ``_TINY_FONT``). Font size is
  inherited, not a hidden region: a descendant that sets a readable size of its own shows again,
  as in a browser (review N1; the ``font-size:0`` column trick of newsletter templates). The rule:
  an absolute length at or above the threshold, a ``rem`` (unless the ``<html>`` element's font is
  tiny), a viewport unit or a size keyword (``small``, ``medium``, ...) is readable; a relative
  size (``em``, ``%``, ``ex``, ``ch``, ``smaller``, ``larger``, ``inherit``, ``calc()``) keeps the
  parent's state, since a share of nothing is still nothing. Images and structure in tiny text
  still show; only text is dropped.
- Block tags become line breaks, list items ``- ``, table cells tab-separated rows, images
  ``[image: alt]`` (alt capped at 80, none for an image of at most 2px; no image is fetched),
  links ``text <https://host/path>`` for http(s) only, with the query string, fragment and any
  ``user@`` part removed, backslashes read as ``/`` (as browsers do), the host in punycode (so a
  look-alike host shows as ``xn--``), numeric IPv4 forms normalised, IPv6 in brackets, and at most
  24 characters of path (a long path is text the reader never sees).

Like a browser, a ``<p>`` closes when a block or a ``<table>`` starts (so a hidden paragraph cannot
hide the next one), an ``<li>``, ``<dt>``/``<dd>``, ``<td>``/``<th>``, ``<tr>``, table section or
``<option>`` when the next one starts (review N3: an unclosed-cell table must not reach the
nesting cap), and an unclosed ``<head>`` when body content or text starts. A non-void element
written self-closing (``<div hidden/>``) stays open, as in a browser; any other unclosed element
hides everything after it. Nesting beyond ``MAX_DEPTH`` stops parsing and is reported
(``HtmlText.depth_truncated``).

``html_to_text_report`` also counts the letters and digits the hiding rules removed (not those of
``script``, ``style``, ``head`` and other active or metadata elements), so the caller can tell the
operator that the mail may look different in a mail client.

Known gaps (a renderer would be needed): text in the background colour, text hidden by a class
rule in a ``<style>`` block, ``line-height:0`` tricks, and the places where a browser's tree
differs from this parser's stack (formatting elements a browser reconstructs after a misnested end
tag, foster-parented table content). The fence and the server instructions cover these.

Every step is linear in the input (reviews W1, H1): open elements are indexed by name, so an end
tag or an implicit close finds its element without scanning the stack.
"""

from __future__ import annotations

import html
import ipaddress
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import quote, unquote, urlsplit

from .sanitize import ALT_TEXT_MAX, LINK_MAX, cap, single_line, strip_invisible

DROP_ELEMENTS = frozenset(
    {
        "script", "style", "head", "title", "template", "noscript", "svg", "math", "object",
        "iframe", "embed", "applet", "frameset", "frame", "noframes", "noembed", "xml", "audio",
        "video", "canvas", "map", "select", "datalist", "dialog", "rp",
    }
)
VOID_ELEMENTS = frozenset(
    {
        "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
        "source", "track", "wbr", "keygen", "basefont", "bgsound", "frame", "image", "isindex",
    }
)
BLOCK_ELEMENTS = frozenset(
    {
        "address", "article", "aside", "blockquote", "center", "dd", "details", "dir", "div", "dl",
        "dt", "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5",
        "h6", "header", "hr", "main", "nav", "ol", "p", "pre", "section", "summary", "table",
        "tbody", "tfoot", "thead", "ul", "caption", "body", "html", "legend", "hgroup", "menu",
    }
)
# Elements allowed inside <head>; any other start tag right after an unclosed <head> closes it.
HEAD_CONTENT = frozenset(
    {"base", "basefont", "bgsound", "link", "meta", "title", "noscript", "noframes", "style", "script", "template"}
)
# Start tags that close an open <p> (HTML "in body"; <table> as in no-quirks mode, review N3).
CLOSES_P = frozenset(
    {
        "address", "article", "aside", "blockquote", "center", "details", "dialog", "dir", "div", "dl",
        "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6",
        "header", "hgroup", "hr", "main", "menu", "nav", "ol", "p", "pre", "listing", "search",
        "section", "summary", "ul", "li", "dd", "dt", "xmp", "plaintext", "table",
    }
)
# A <p> closes only if none of these is open above it ("button scope").
P_SCOPE = frozenset({"applet", "caption", "html", "table", "td", "th", "marquee", "object", "template", "button"})
# An <li> closes only if no "special" element other than address, div and p is open above it.
LI_SCOPE = frozenset({
    "applet", "article", "aside", "blockquote", "body", "button", "caption", "center", "colgroup",
    "dd", "details", "dir", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form", "h1",
    "h2", "h3", "h4", "h5", "h6", "header", "hgroup", "html", "listing", "main", "marquee", "menu",
    "nav", "ol", "plaintext", "pre", "search", "section", "summary", "table", "tbody", "td",
    "textarea", "tfoot", "th", "thead", "tr", "ul", "xmp", "object", "template",
})
# <dd>/<dt> close like <li>, with <li> as a boundary and themselves as targets.
DD_SCOPE = (LI_SCOPE - {"dd", "dt"}) | {"li"}
TABLE_SCOPE = frozenset({"html", "table", "template"})
# Implicitly closed groups: the tags a group closes, and the open tags that bound its scope.
_TARGETS = {
    "p": ("p",),
    "li": ("li",),
    "dd": ("dd", "dt"),
    "cell": ("td", "th"),
    "tr": ("tr",),
    "section": ("tbody", "thead", "tfoot"),
}
_SCOPES = {
    "p": P_SCOPE, "li": LI_SCOPE, "dd": DD_SCOPE, "cell": TABLE_SCOPE, "tr": TABLE_SCOPE, "section": TABLE_SCOPE,
}
# Start tags and the groups they close, in order (a new table section closes the row first).
_CLOSED_BY: dict[str, tuple[str, ...]] = {
    "li": ("li",), "dd": ("dd",), "dt": ("dd",), "td": ("cell",), "th": ("cell",), "tr": ("tr",),
    "tbody": ("tr", "section"), "thead": ("tr", "section"), "tfoot": ("tr", "section"),
}
# A browser re-opens hidden formatting after closing these (not after a table cell or row: the
# active formatting list has a marker at each cell).
_REOPENS_FORMATTING = frozenset({"p", "li", "dd"})
# For each boundary tag, the implicitly closed groups whose scope it bounds.
_BOUNDS = {
    tag: tuple(group for group, scope in _SCOPES.items() if tag in scope)
    for tag in frozenset().union(*_SCOPES.values())
}
# A browser re-opens these after an implicit close; a hidden one would hide the next block too.
FORMATTING = frozenset(
    {"a", "b", "big", "code", "em", "font", "i", "nobr", "s", "small", "strike", "strong", "tt", "u"}
)
MAX_DEPTH = 512  # open elements tracked; deeper nesting hides the rest (fail safe, T10)
LINK_PATH_MAX = 24
HOST_MAX = 253  # longest valid DNS name
TINY_IMAGE_PX = 2

_SPACE_RUN = re.compile(r"[ \t\n\r\f]+")
_NON_WORD = re.compile(r"[\W_]+")  # what is left is letters and digits: the "amount of text"

# Stack entry kinds.
_PLAIN, _PRE, _DETAILS, _DETAILS_USED = "", "pre", "details", "details-used"

# ------------------------------------------------------------------ CSS hiding rules

_CSS_HEX_ESCAPE = re.compile(r"\\([0-9a-fA-F]{1,6})[ \t\n\r\f]?")
_CSS_CHAR_ESCAPE = re.compile(r"\\(.)", re.S)
_CSS_COMMENT = re.compile(r"/\*.*?(?:\*/|$)", re.S)
_LENGTH = re.compile(r"^(-?(?:[0-9]+\.?[0-9]*|\.[0-9]+))([a-z%]*)")
_LENGTHS = re.compile(r"(-?(?:[0-9]+\.?[0-9]*|\.[0-9]+))([a-z%]*)")
_ZERO_NUMBER = r"(?:0+(?:\.0*)?|\.0+)"
_ZERO_ALPHA = re.compile(rf"^(?:rgba?|hsla?)\(.*[,/]\s*{_ZERO_NUMBER}%?\s*\)$")
_SCALE_ZERO = re.compile(rf"scale[xy]?\(\s*{_ZERO_NUMBER}\s*[,)]")
_TRANSLATE = re.compile(r"translate(?:[xyz]|3d)?\(([^)]*)\)")
_CLIP_RECT = re.compile(r"rect\(([^)]*)\)")
_CLIP_PATH_EMPTY = re.compile(r"(?:circle|ellipse)\(\s*0+(?:\.0*)?(?:px|%)?[\s)]")
_CLIP_INSET = re.compile(r"inset\(([^)]*)\)")

# Font sizes below these are unreadable: the classic "tiny text" hiding trick.
_TINY_FONT = {
    "": 3.0, "px": 3.0, "pt": 2.25, "pc": 0.19, "em": 0.19, "rem": 0.19, "ex": 0.38, "ch": 0.38, "%": 19.0,
    "mm": 0.8, "cm": 0.08, "in": 0.031, "q": 3.2, "vw": 0.1, "vh": 0.1, "vmin": 0.1, "vmax": 0.1,
}
# Approximate CSS pixels per unit, for "off-screen" and "tiny box" checks (16px font assumed).
_PX_PER = {"": 1.0, "px": 1.0, "pt": 4 / 3, "pc": 16.0, "em": 16.0, "rem": 16.0, "ex": 8.0, "ch": 8.0,
           "mm": 3.78, "cm": 37.8, "in": 96.0, "q": 0.945}
OFFSCREEN_PX = -999.0
POSITIONED = frozenset({"absolute", "fixed", "relative", "sticky"})


def _css_unescape(text: str) -> str:
    def hex_char(m: re.Match[str]) -> str:
        cp = int(m.group(1), 16)
        return chr(cp) if 0 < cp <= 0x10FFFF and not 0xD800 <= cp <= 0xDFFF else "�"

    return _CSS_CHAR_ESCAPE.sub(r"\1", _CSS_HEX_ESCAPE.sub(hex_char, text))


def _length(value: str) -> tuple[float, str] | None:
    m = _LENGTH.match(value)
    if not m:
        return None
    try:
        return float(m.group(1)), m.group(2)
    except ValueError:
        return None


def _px(number: float, unit: str) -> float | None:
    factor = _PX_PER.get(unit)
    return None if factor is None else number * factor


def _is_zero(value: str) -> bool:
    length = _length(value)
    return length is not None and length[0] == 0


def _at_most_1px(value: str) -> bool:
    length = _length(value)
    if length is None:
        return False
    px = _px(*length)
    return length[0] == 0 or (px is not None and px <= 1.0)


def _offscreen(number: float, unit: str) -> bool:
    if unit == "%":
        return number <= -100
    px = _px(number, unit)
    return px is not None and px <= OFFSCREEN_PX


def _any_offscreen(value: str) -> bool:
    return any(_offscreen(float(n), u) for n, u in _LENGTHS.findall(value) if n not in ("-", ".", "-."))


def _clip_rect_empty(value: str) -> bool:
    m = _CLIP_RECT.search(value)
    if not m:
        return False
    parts = [p for p in re.split(r"[\s,]+", m.group(1).strip()) if p]
    if len(parts) != 4:
        return False
    nums = []
    for part in parts:
        length = _length(part)
        if length is None:
            return False  # "auto" and friends: not an empty clip
        nums.append(_px(*length))
    if any(n is None for n in nums):
        return False
    top, right, bottom, left = nums
    return bottom - top <= 1 or right - left <= 1  # type: ignore[operator]


def _clip_path_hides(value: str) -> bool:
    if _CLIP_PATH_EMPTY.search(value + " "):
        return True
    m = _CLIP_INSET.search(value)
    if not m:
        return False
    return any(u == "%" and float(n) >= 50 for n, u in _LENGTHS.findall(m.group(1)) if n not in ("-", ".", "-."))


def _parse_style(style: str) -> dict[str, str]:
    text = _css_unescape(style[:4096])
    text = strip_invisible(_CSS_COMMENT.sub("", text)).lower()
    decls: dict[str, str] = {}
    for decl in text.split(";"):
        prop, sep, value = decl.partition(":")
        if not sep:
            continue
        value = _SPACE_RUN.sub(" ", value.replace("!important", "")).strip()
        decls[prop.strip()] = value  # later declarations win, as in CSS
    return decls


def style_hides(style: str) -> bool:
    """Whether an inline ``style`` attribute hides the element from a human reader."""
    decls = _parse_style(style)
    for prop, value in decls.items():
        if prop == "display" and value.split(" ")[0] == "none":
            return True
        if prop in ("visibility", "content-visibility") and value in ("hidden", "collapse"):
            return True
        if prop == "mso-hide" and value == "all":
            return True
        if prop == "opacity":
            length = _length(value)
            if length is not None and (length[0] / 100 if length[1] == "%" else length[0]) < 0.1:
                return True
        if prop in ("color", "-webkit-text-fill-color") and (value == "transparent" or _ZERO_ALPHA.match(value)):
            return True
        if prop in ("text-indent", "margin", "margin-left", "margin-top") and _any_offscreen(value):
            return True
        if prop == "transform":
            if _SCALE_ZERO.search(value):
                return True
            if any(_any_offscreen(m.group(1)) for m in _TRANSLATE.finditer(value)):
                return True
        if prop == "clip" and _clip_rect_empty(value):
            return True
        if prop in ("clip-path", "-webkit-clip-path") and _clip_path_hides(value):
            return True
    if decls.get("position", "") in POSITIONED:
        if any(_any_offscreen(decls[p]) for p in ("left", "top", "right", "bottom", "inset") if p in decls):
            return True
    if decls.get("overflow", decls.get("overflow-y", decls.get("overflow-x", ""))) in ("hidden", "clip"):
        if any(_at_most_1px(decls[p]) for p in ("height", "max-height", "width", "max-width") if p in decls):
            return True
    return False


_FONT_KEYWORDS = frozenset(
    {"xx-small", "x-small", "small", "medium", "large", "x-large", "xx-large", "xxx-large", "initial"}
)
_RELATIVE_FONT_UNITS = frozenset({"em", "%", "ex", "ch"})
FONT_TINY, FONT_READABLE, FONT_REM = "tiny", "readable", "rem"


def font_size_state(style: str) -> str | None:
    """What an inline ``style`` does to the font: ``FONT_TINY`` (unreadable), ``FONT_READABLE``
    (a readable size of its own, whatever the parent's), ``FONT_REM`` (readable unless the root
    font is tiny), or ``None`` (no size, or one relative to the parent's: inherit its state)."""
    value = _parse_style(style).get("font-size")
    if value is None:
        return None
    length = _length(value)
    if length is None:
        return FONT_READABLE if value in _FONT_KEYWORDS else None
    number, unit = length
    if number <= 0 or number < _TINY_FONT.get(unit, 0.0):
        return FONT_TINY
    if unit in _RELATIVE_FONT_UNITS or unit not in _TINY_FONT:
        return None
    return FONT_REM if unit == "rem" else FONT_READABLE


def attrs_hide(attrs: list[tuple[str, str | None]]) -> bool:
    """Whether the element is hidden (``hidden`` or a hiding inline style). ``aria-hidden`` alone
    is not: it hides nothing from a sighted reader (review N3)."""
    for name, value in attrs:
        name = name.lower()
        if name == "hidden":
            return True
        if name == "style" and value and style_hides(value):
            return True
    return False


def _attr(attrs: list[tuple[str, str | None]], name: str) -> str | None:
    return next((v for k, v in attrs if k.lower() == name), None)


def _tiny_image(attrs: list[tuple[str, str | None]]) -> bool:
    """An image of at most 2px in either direction: its alt text is never seen by the reader."""
    style = _attr(attrs, "style")
    decls = _parse_style(style) if style else {}
    for name in ("width", "height"):
        for value in (_attr(attrs, name), decls.get(name)):
            length = _length((value or "").strip().lower())
            if length is None:
                continue
            px = _px(*length)
            if px is not None and px <= TINY_IMAGE_PX:
                return True
    return False


# ------------------------------------------------------------------ links

_URL_STRIP = re.compile(r"[\t\n\r]")
_PATH_SAFE = "/%:@!$&'()*+,;=-._~"
_IPV4_PART = re.compile(r"0[xX][0-9a-fA-F]*|[0-9]+")


def _ipv4(host: str) -> str | None | bool:
    """WHATWG IPv4 parsing: ``0x7f.1`` is ``127.0.0.1``. ``False`` if the host is not numeric,
    ``None`` if it looks numeric but is invalid (a browser rejects it too)."""
    labels = host.split(".")
    if labels and labels[-1] == "" and len(labels) > 1:
        labels = labels[:-1]
    if not labels or not _IPV4_PART.fullmatch(labels[-1]):
        return False
    if len(labels) > 4 or not all(_IPV4_PART.fullmatch(label) for label in labels):
        return None
    numbers = []
    for label in labels:
        if label[:2].lower() == "0x":
            numbers.append(int(label[2:] or "0", 16))
        elif len(label) > 1 and label.startswith("0"):
            if not all(c in "01234567" for c in label):
                return None
            numbers.append(int(label, 8))
        else:
            numbers.append(int(label))
    *head, last = numbers
    if any(n > 255 for n in head) or last >= 256 ** (5 - len(numbers)):
        return None
    value = last
    for i, n in enumerate(head):
        value += n << (8 * (3 - i))
    return str(ipaddress.IPv4Address(value))


def _safe_host(host: str) -> str | None:
    host = strip_invisible(unquote(host)).strip(".").lower() if "%" in host else host.lower()
    if not host:
        return None
    if ":" in host:
        try:
            return f"[{ipaddress.IPv6Address(host).compressed}]"
        except ValueError:
            return None
    ipv4 = _ipv4(host)
    if ipv4 is not False:
        return ipv4 or None
    if len(host) > HOST_MAX:
        return None  # not a valid host name; IDNA on 4000 characters costs ~60 ms (review N2)
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    host = host.lower()
    return host if re.fullmatch(r"[a-z0-9.\-_]+", host) else None


def safe_link(href: str | None) -> str | None:
    """``https://host[:port]/path`` for an http(s) link: no user info, query or fragment, the host
    the browser would really visit, at most ``LINK_PATH_MAX`` characters of path."""
    if not href:
        return None
    # Browsers ignore tabs and newlines inside URLs ("java\tscript:") and read "\" as "/" in http(s)
    # URLs, so "http://evil.example\@bank.example/" goes to evil.example (review M2).
    href = _URL_STRIP.sub("", strip_invisible(href[:4096])).strip(" \x0c").replace("\\", "/")
    try:
        parts = urlsplit(href)
        scheme = parts.scheme.lower()
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if scheme not in ("http", "https") or not host:
        return None
    host = _safe_host(host)
    if not host:
        return None
    netloc = f"{host}:{port}" if port is not None else host
    path = cap(quote(parts.path, safe=_PATH_SAFE), LINK_PATH_MAX)
    return cap(f"{scheme}://{netloc}{path}", LINK_MAX)


# ------------------------------------------------------------------ parser


class _StopParsing(Exception):
    """Raised by a handler when nothing after this point can be shown."""


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        # Open elements: (tag, change to ``hidden`` it made, kind, text in a tiny font). ``positions``
        # indexes them by name (stack indices, ascending), so end tags and implicit closes never
        # scan the stack.
        self.stack: list[tuple[str, int, str, bool]] = []
        self.positions: dict[str, list[int]] = {}
        self.hidden_formatting: list[int] = []  # stack indices of hidden formatting elements
        # Stack indices of open scope boundaries, per implicitly closed group (p, li, cell, ...).
        self.scope_marks: dict[str, list[int]] = {group: [] for group in _SCOPES}
        self.hidden = 0  # hidden regions currently open (a <summary> in a closed <details> is -1)
        self.dropping = 0  # open active or metadata elements (script, style, head, ...)
        self.root_tiny = False  # the <html> element's own font is tiny: rem sizes are too
        self.hidden_chars = 0  # letters and digits the hiding rules removed
        self.overflow = False  # nesting beyond MAX_DEPTH: everything after is hidden
        self.pre = 0
        self.cells = 0  # cells so far in the current table row
        # (safe href, output index at <a>, hidden_chars at <a>, tiny at <a>)
        self.link: tuple[str | None, int, int, bool] | None = None

    # -------------------------------------------------------------- helpers

    @property
    def suppressed(self) -> bool:
        return self.hidden > 0 or self.overflow

    @property
    def tiny(self) -> bool:
        return self.stack[-1][3] if self.stack else False

    def _newline(self) -> None:
        self.out.append("\n")

    def _font_tiny(self, tag: str, attrs: list[tuple[str, str | None]]) -> bool:
        """Whether text inside this element is in an unreadable font (inherited unless it sets one)."""
        style = _attr(attrs, "style")
        state = font_size_state(style) if style else None
        if tag == "html" and not self.positions.get("html"):
            self.root_tiny = state == FONT_TINY
        if state == FONT_TINY:
            return True
        if state == FONT_READABLE:
            return False
        if state == FONT_REM:
            return self.root_tiny
        return self.tiny

    def _push(self, tag: str, delta: int, kind: str, tiny: bool) -> None:
        index = len(self.stack)
        self.positions.setdefault(tag, []).append(index)
        if delta > 0 and tag in FORMATTING:
            self.hidden_formatting.append(index)
        for group in _BOUNDS.get(tag, ()):
            self.scope_marks[group].append(index)
        if tag in DROP_ELEMENTS:
            self.dropping += 1
        self.stack.append((tag, delta, kind, tiny))
        self.hidden += delta

    def _pop_to(self, index: int, was_suppressed: bool) -> None:
        """Close the element at ``index`` and everything above it."""
        for k in range(len(self.stack) - 1, index - 1, -1):
            name, delta, kind, _ = self.stack[k]
            self.positions[name].pop()
            if self.hidden_formatting and self.hidden_formatting[-1] == k:
                self.hidden_formatting.pop()
            for group in _BOUNDS.get(name, ()):
                self.scope_marks[group].pop()
            if name in DROP_ELEMENTS:
                self.dropping -= 1
            self.hidden -= delta
            if kind == _PRE:
                self.pre -= 1
            if name == "a" and not was_suppressed:
                self._close_link()
        del self.stack[index:]

    def _close_implicit(self, group: str) -> None:
        """Close the nearest open element of ``group`` as a browser would before a new element."""
        index = -1
        for tag in _TARGETS[group]:
            where = self.positions.get(tag)
            if where and where[-1] > index:
                index = where[-1]
        if index < 0:
            return
        marks = self.scope_marks[group]
        if marks and marks[-1] > index:
            return  # a scope boundary (a table cell, a nested list, ...) is open above it
        # A browser re-opens a formatting element after the close; if it hides, the next block
        # would be hidden too. Keep the element open instead (fail safe).
        if group in _REOPENS_FORMATTING and self.hidden_formatting and self.hidden_formatting[-1] > index:
            return
        self.handle_endtag(self.stack[index][0])

    # -------------------------------------------------------------- tags

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.overflow:
            return
        tag = tag.lower()
        if self.stack and self.stack[-1][0] == "head" and tag not in HEAD_CONTENT and tag != "head":
            self.handle_endtag("head")  # body content after an unclosed <head> (review W3)
        if tag in CLOSES_P:
            self._close_implicit("p")
        for group in _CLOSED_BY.get(tag, ()):
            self._close_implicit(group)
        if tag == "option" and self.stack and self.stack[-1][0] == "option":
            self.handle_endtag("option")
        hides = tag in DROP_ELEMENTS or attrs_hide(attrs)
        if tag in VOID_ELEMENTS:
            if not (hides or self.suppressed):
                self._void(tag, attrs)
            return
        if len(self.stack) >= MAX_DEPTH:
            self.overflow = True
            raise _StopParsing  # everything after is hidden: no need to parse it
        delta, kind = (1 if hides else 0), _PLAIN
        if tag == "details" and not any(k.lower() == "open" for k, _ in attrs):
            if not hides:
                kind = _DETAILS  # hidden only because it is closed: its first <summary> shows
            delta = 1
        elif tag == "summary" and self.stack and self.stack[-1][2] == _DETAILS and self.hidden == 1:
            name, d, _, t = self.stack[-1]
            self.stack[-1] = (name, d, _DETAILS_USED, t)
            delta -= 1
        if tag == "pre" and not self.suppressed and not hides:
            kind = _PRE
            self.pre += 1
        self._push(tag, delta, kind, self._font_tiny(tag, attrs))
        if self.suppressed:
            return
        # Structure shows even in a tiny font: a readable descendant may fill it.
        if tag in BLOCK_ELEMENTS:
            self._newline()
        elif tag == "li":
            self.out.append("\n- ")
        elif tag == "tr":
            self._newline()
            self.cells = 0
        elif tag in ("td", "th"):
            if self.cells:
                self.out.append("\t")
            self.cells += 1
        elif tag == "a":
            self._close_link()
            self.link = (safe_link(_attr(attrs, "href")), len(self.out), self.hidden_chars, self.tiny)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # HTML ignores the slash on a non-void element: <div hidden/> stays open, as in a browser.
        self.handle_starttag(tag, attrs)

    def _void(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "br":
            self._newline()
        elif tag == "hr":
            self.out.append("\n---\n")
        elif tag in ("img", "image") and not _tiny_image(attrs):
            alt = single_line(_attr(attrs, "alt"), ALT_TEXT_MAX)
            if alt:
                self.out.append(f"[image: {alt}]")

    def handle_endtag(self, tag: str) -> None:
        if self.overflow:
            return
        tag = tag.lower()
        where = self.positions.get(tag)
        if not where:
            return  # a stray end tag closes nothing, in O(1) (review W1)
        was_suppressed = self.suppressed
        self._pop_to(where[-1], was_suppressed)
        if was_suppressed:
            return
        if tag in BLOCK_ELEMENTS or tag == "tr":
            self._newline()
        if tag in ("table", "tr"):
            self.cells = 0

    def _close_link(self) -> None:
        if self.link is None:
            return
        href, start, hidden_at_open, tiny_at_open = self.link
        self.link = None
        if not href:
            return
        text = "".join(self.out[start:]).strip()
        if not text and (tiny_at_open or self.hidden_chars > hidden_at_open):
            return  # a link whose only text is unreadable: the reader sees no link
        if text.rstrip("/") != href.rstrip("/"):
            self.out.append(f" <{href}>" if text else f"<{href}>")

    # -------------------------------------------------------------- text

    def handle_data(self, data: str) -> None:
        if self.stack and self.stack[-1][0] == "head" and data.strip(_HTML_SPACE):
            self.handle_endtag("head")  # text after an unclosed <head> starts the body (review N3)
        if self.suppressed or self.tiny:
            if not self.dropping and not self.overflow:
                self.hidden_chars += len(_NON_WORD.sub("", data))
            return
        self.out.append(data if self.pre else _SPACE_RUN.sub(" ", data))

    # Comments, declarations, processing instructions and CDATA are never shown.
    def handle_comment(self, data: str) -> None:
        return

    def handle_decl(self, decl: str) -> None:
        return

    def handle_pi(self, data: str) -> None:
        return

    def unknown_decl(self, data: str) -> None:
        return

    def text(self) -> str:
        if not self.suppressed:
            self._close_link()
        lines = "".join(self.out).split("\n")
        return "\n".join(line.strip(" ") for line in lines)


# ------------------------------------------------------------------ fallback

_FALLBACK_DROP = re.compile(r"<(script|style|head|title|template|noscript|svg)\b.*?(?:</\1\s*>|$)", re.I | re.S)
_FALLBACK_COMMENT = re.compile(r"<!--.*?(?:-->|$)", re.S)
_FALLBACK_TAG = re.compile(r"<[^>]*(?:>|$)")


def _regex_strip(markup: str) -> str:
    text = _FALLBACK_COMMENT.sub(" ", markup)
    text = _FALLBACK_DROP.sub(" ", text)
    text = _FALLBACK_TAG.sub(" ", text)
    return html.unescape(text)


# ------------------------------------------------------------------ linear pre-pass

_TAG_STOP = re.compile(r"[>=]")
_COMMENT_END = re.compile(r"--!?>")
# Text and tags without quotes or "=" (complete as they stand). Linear: after the last tag only
# the text run before the next "<" is retried.
_SIMPLE_RUN = re.compile(r"(?:[^<]*</?[A-Za-z][^<>\"'=]*>)+[^<]*")
_LETTER = re.compile(r"[A-Za-z]")
_HTML_SPACE = " \t\n\r\f"


def _tag_end(markup: str, start: int) -> int:
    """Index just past the ``>`` closing the tag that opens at ``start``, or -1 if it never closes.

    Quote-aware for attribute values (a quote only opens a value right after ``=``), and linear:
    every character is looked at once.
    """
    n = len(markup)
    i = start + 1
    while True:
        m = _TAG_STOP.search(markup, i)
        if m is None:
            return -1
        if m.group() == ">":
            return m.end()
        j = m.end()
        while j < n and markup[j] in _HTML_SPACE:
            j += 1
        if j < n and markup[j] in "\"'":
            close = markup.find(markup[j], j + 1)
            if close < 0:
                return -1
            i = close + 1
        else:
            i = j


def complete_markup(markup: str) -> str:
    """Comments, declarations, CDATA and processing instructions removed; cut at anything unterminated.

    ``html.parser`` re-scans an unterminated construct (an unclosed comment, an attribute quote
    that never closes) once per later ``<``, which is quadratic: a 200 KB hostile body took
    minutes on CPython 3.12.9. A browser swallows everything after such a construct, so cutting
    there shows the reader's view, and the parser then only ever sees complete constructs.
    Linear in the input.
    """
    out: list[str] = []
    i = 0
    n = len(markup)
    while i < n:
        run = _SIMPLE_RUN.match(markup, i)  # text and plain tags in bulk, in C
        if run:
            out.append(run.group())
            i = run.end()
            continue
        lt = markup.find("<", i)
        if lt < 0:
            out.append(markup[i:])
            break
        out.append(markup[i:lt])
        if markup.startswith("<!--", lt):
            if markup.startswith("<!-->", lt) or markup.startswith("<!--->", lt):  # empty comments
                i = markup.index(">", lt) + 1
                continue
            # One search for whichever terminator comes first: two separate finds would rescan to
            # the end for the absent one at every comment, which is quadratic (review H1).
            close = _COMMENT_END.search(markup, lt + 4)
            if close is None:
                break
            out.append(" ")
            i = close.end()
        elif markup.startswith("<![CDATA[", lt):
            end = markup.find("]]>", lt + 9)
            if end < 0:
                break
            i = end + 3
        elif markup.startswith(("<!", "<?"), lt) or (markup.startswith("</", lt) and not _LETTER.match(markup, lt + 2)):
            end = markup.find(">", lt + 2)  # declaration, processing instruction or bogus comment
            if end < 0:
                break
            i = end + 1
        elif _LETTER.match(markup, lt + 1) or (markup.startswith("</", lt) and _LETTER.match(markup, lt + 2)):
            end = _tag_end(markup, lt)
            if end < 0:
                break
            out.append(markup[lt:end])
            i = end
        else:  # a "<" that starts no construct is text
            out.append("<")
            i = lt + 1
    return "".join(out)


@dataclass(frozen=True)
class HtmlText:
    text: str
    hidden_chars: int = 0  # letters and digits the hiding rules removed (not script, style, ...)
    depth_truncated: bool = False  # nesting beyond MAX_DEPTH: everything after it was left out


def html_to_text_report(markup: str) -> HtmlText:
    """Visible text of an HTML document, with what the hiding rules and the nesting cap removed.
    Never raises; hidden and active content is dropped."""
    parser = _TextExtractor()
    try:
        parser.feed(complete_markup(markup))
        parser.close()
    except _StopParsing:
        pass
    except Exception:  # noqa: BLE001 - any parser failure: degrade, never raise
        return HtmlText(_regex_strip(markup))
    return HtmlText(parser.text(), parser.hidden_chars, parser.overflow)


def html_to_text(markup: str) -> str:
    """Visible text of an HTML document. Never raises; hidden and active content is dropped."""
    return html_to_text_report(markup).text
