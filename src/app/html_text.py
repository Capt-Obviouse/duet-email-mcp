"""HTML to plain text for untrusted email bodies (design section 9, step 3). Stdlib only.

A ``html.parser.HTMLParser`` subclass, so there is no new supply chain. It keeps what a reader
would see and drops what they would not:

- Active and invisible content: ``script``, ``style``, ``head``, ``title``, ``template``,
  ``noscript``, ``svg``, ``math``, ``object``, ``iframe``, ``embed`` and friends, and comments.
- Elements hidden by the ``hidden`` attribute, ``aria-hidden="true"``, or an inline style that
  hides them: ``display:none``, ``visibility:hidden``, ``font-size:0`` (and near zero),
  ``opacity:0`` (and near zero), ``mso-hide:all``, ``color:transparent``, a zero height or width
  with ``overflow:hidden``, a large negative ``text-indent``, ``transform:scale(0)``. CSS escapes
  and comments inside the style are undone first, so ``d\\69splay:none`` is still recognised.
- Block tags become line breaks, list items ``- ``, table cells tab-separated rows, images
  ``[image: alt]`` (alt capped at 80; no image is fetched), links ``text <https://host/path>``
  for http(s) only with the query string, fragment and any ``user@`` part removed, the host in
  punycode (so a look-alike host shows as ``xn--``), capped at 200 characters.

Known gaps (a renderer would be needed): text in the background colour, and text hidden by a
class rule in a ``<style>`` block. The fence and the server instructions cover these.

A non-void element written self-closing (``<div hidden/>``) stays open, as in a browser; an
element left unclosed hides everything after it. Erring that way can only hide text the sender
chose to hide. If the parser fails, a regex tag strip is the fallback.
"""

from __future__ import annotations

import html
import re
from html.parser import HTMLParser
from urllib.parse import quote, urlsplit

from .sanitize import ALT_TEXT_MAX, LINK_MAX, cap, single_line, strip_invisible

DROP_ELEMENTS = frozenset(
    {
        "script", "style", "head", "title", "template", "noscript", "svg", "math", "object",
        "iframe", "embed", "applet", "frameset", "frame", "noframes", "noembed", "xml", "audio",
        "video", "canvas", "map", "select", "datalist", "dialog",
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
MAX_DEPTH = 512  # open elements tracked; deeper nesting hides the rest (fail safe, T10)

_SPACE_RUN = re.compile(r"[ \t\n\r\f]+")

# ------------------------------------------------------------------ CSS hiding rules

_CSS_HEX_ESCAPE = re.compile(r"\\([0-9a-fA-F]{1,6})[ \t\n\r\f]?")
_CSS_CHAR_ESCAPE = re.compile(r"\\(.)", re.S)
_CSS_COMMENT = re.compile(r"/\*.*?(?:\*/|$)", re.S)
_LENGTH = re.compile(r"^(-?(?:[0-9]+\.?[0-9]*|\.[0-9]+))([a-z%]*)")
_ZERO_NUMBER = r"(?:0+(?:\.0*)?|\.0+)"
_ZERO_ALPHA = re.compile(rf"^(?:rgba?|hsla?)\(.*[,/]\s*{_ZERO_NUMBER}%?\s*\)$")
_SCALE_ZERO = re.compile(rf"scale[xy]?\(\s*{_ZERO_NUMBER}\s*[,)]")

# Font sizes below these are unreadable: the classic "tiny text" hiding trick.
_TINY_FONT = {"": 2.0, "px": 2.0, "pt": 1.5, "pc": 0.125, "em": 0.15, "rem": 0.15, "ex": 0.3, "ch": 0.3, "%": 15.0,
              "mm": 0.6, "cm": 0.06, "in": 0.025, "q": 2.4, "vw": 0.1, "vh": 0.1, "vmin": 0.1, "vmax": 0.1}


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


def _is_zero(value: str) -> bool:
    length = _length(value)
    return length is not None and length[0] == 0


def style_hides(style: str) -> bool:
    """Whether an inline ``style`` attribute hides the element from a human reader."""
    text = _css_unescape(style[:4096])
    text = strip_invisible(_CSS_COMMENT.sub("", text)).lower()
    decls: dict[str, str] = {}
    for decl in text.split(";"):
        prop, sep, value = decl.partition(":")
        if not sep:
            continue
        value = _SPACE_RUN.sub(" ", value.replace("!important", "")).strip()
        decls[prop.strip()] = value  # later declarations win, as in CSS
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
        if prop == "font-size":
            length = _length(value)
            if length is not None and (length[0] == 0 or length[0] < _TINY_FONT.get(length[1], 0.0)):
                return True
        if prop in ("color", "-webkit-text-fill-color") and (value == "transparent" or _ZERO_ALPHA.match(value)):
            return True
        if prop == "text-indent":
            length = _length(value)
            if length is not None and length[0] <= -999:
                return True
        if prop == "transform" and _SCALE_ZERO.search(value):
            return True
    if decls.get("overflow", decls.get("overflow-y", decls.get("overflow-x", ""))) in ("hidden", "clip"):
        if any(_is_zero(decls[p]) for p in ("height", "max-height", "width", "max-width") if p in decls):
            return True
    return False


def attrs_hide(attrs: list[tuple[str, str | None]]) -> bool:
    for name, value in attrs:
        name = name.lower()
        if name == "hidden":
            return True
        if name == "aria-hidden" and (value or "").strip().lower() == "true":
            return True
        if name == "style" and value and style_hides(value):
            return True
    return False


# ------------------------------------------------------------------ links

_URL_STRIP = re.compile(r"[\t\n\r]")
_PATH_SAFE = "/%:@!$&'()*+,;=-._~"


def safe_link(href: str | None) -> str | None:
    """``https://host[:port]/path`` for an http(s) link, without user info, query or fragment."""
    if not href:
        return None
    # Browsers ignore tabs and newlines inside URLs ("java\tscript:"), so they go first.
    # Leading and trailing spaces go too; inner spaces are percent-encoded below.
    href = _URL_STRIP.sub("", strip_invisible(href[:4096])).strip(" \x0c")
    try:
        parts = urlsplit(href)
        scheme = parts.scheme.lower()
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if scheme not in ("http", "https") or not host:
        return None
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        host = quote(host, safe=".-")
    host = re.sub(r"[^a-z0-9.\-\[\]:]", "", host.lower())
    if not host:
        return None
    netloc = f"{host}:{port}" if port is not None else host
    path = quote(parts.path, safe=_PATH_SAFE)
    return cap(f"{scheme}://{netloc}{path}", LINK_MAX)


# ------------------------------------------------------------------ parser


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.stack: list[tuple[str, bool]] = []  # (tag, starts a hidden region)
        self.hidden = 0  # hidden regions currently open
        self.overflow = False  # nesting beyond MAX_DEPTH: everything after is hidden
        self.pre = 0
        self.cells = 0  # cells so far in the current table row
        self.link: tuple[str | None, int] | None = None  # (safe href, output index at <a>)

    # -------------------------------------------------------------- helpers

    @property
    def suppressed(self) -> bool:
        return self.hidden > 0 or self.overflow

    def _newline(self) -> None:
        self.out.append("\n")

    # -------------------------------------------------------------- tags

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        hides = tag in DROP_ELEMENTS or attrs_hide(attrs)
        if tag in VOID_ELEMENTS:
            if not (hides or self.suppressed):
                self._void(tag, attrs)
            return
        if len(self.stack) >= MAX_DEPTH:
            self.overflow = True
            return
        self.stack.append((tag, hides))
        if hides:
            self.hidden += 1
        if self.suppressed:
            return
        if tag == "pre":
            self.pre += 1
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
            href = next((v for k, v in attrs if k.lower() == "href"), None)
            self.link = (safe_link(href), len(self.out))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # HTML ignores the slash on a non-void element: <div hidden/> stays open, as in a browser.
        self.handle_starttag(tag, attrs)

    def _void(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "br":
            self._newline()
        elif tag == "hr":
            self.out.append("\n---\n")
        elif tag in ("img", "image"):
            alt = single_line(next((v for k, v in attrs if k.lower() == "alt"), None), ALT_TEXT_MAX)
            if alt:
                self.out.append(f"[image: {alt}]")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        index = next((i for i in range(len(self.stack) - 1, -1, -1) if self.stack[i][0] == tag), None)
        if index is None:
            return  # a stray end tag closes nothing
        was_suppressed = self.suppressed
        for name, hides in self.stack[index:]:
            if hides:
                self.hidden -= 1
            if name == "pre" and not was_suppressed and self.pre:
                self.pre -= 1
            if name == "a" and not was_suppressed:
                self._close_link()
        del self.stack[index:]
        if was_suppressed:
            return
        if tag in BLOCK_ELEMENTS or tag == "tr":
            self._newline()
        if tag in ("table", "tr"):
            self.cells = 0

    def _close_link(self) -> None:
        if self.link is None:
            return
        href, start = self.link
        self.link = None
        if not href:
            return
        text = "".join(self.out[start:]).strip()
        if text.rstrip("/") != href.rstrip("/"):
            self.out.append(f" <{href}>" if text else f"<{href}>")

    # -------------------------------------------------------------- text

    def handle_data(self, data: str) -> None:
        if self.suppressed:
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
        lt = markup.find("<", i)
        if lt < 0:
            out.append(markup[i:])
            break
        out.append(markup[i:lt])
        if markup.startswith("<!--", lt):
            if markup.startswith("<!-->", lt) or markup.startswith("<!--->", lt):  # empty comments
                i = markup.index(">", lt) + 1
                continue
            end = markup.find("-->", lt + 4)
            bang = markup.find("--!>", lt + 4)
            if bang >= 0 and (end < 0 or bang < end):
                end, width = bang, 4
            else:
                width = 3
            if end < 0:
                break
            out.append(" ")
            i = end + width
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


def html_to_text(markup: str) -> str:
    """Visible text of an HTML document. Never raises; hidden and active content is dropped."""
    parser = _TextExtractor()
    try:
        parser.feed(complete_markup(markup))
        parser.close()
    except Exception:  # noqa: BLE001 - any parser failure: degrade, never raise
        return _regex_strip(markup)
    return parser.text()
