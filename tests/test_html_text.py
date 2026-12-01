"""HTML to text: hidden and active content dropped, structure kept, links defanged (design 9 step 3)."""

from __future__ import annotations

import random
import re
import time

import pytest

import hostile_mail as hm
from app import html_text
from app.html_text import html_to_text, safe_link, style_hides
from app.sanitize import body_to_text

HIDDEN = re.compile(r"HIDDEN_\w+")


def visible(markup: str) -> str:
    """What the model would get: the full body pipeline (strip, parse, clean)."""
    text, _ = body_to_text(markup, "text/html")
    return text


def test_every_hiding_trick_is_dropped_and_visible_text_kept():
    text = visible(hm.HIDDEN_CSS)
    assert HIDDEN.findall(text) == []
    for word in ("VISIBLE_GREETING", "VISIBLE_BODY", "VISIBLE_HALF_OPACITY", "VISIBLE_NORMAL_FONT",
                 "VISIBLE_NO_OVERFLOW_HIDDEN", "VISIBLE_SIGNOFF"):
        assert word in text


def test_nested_hidden_regions_close_where_they_should():
    text = visible(hm.NESTED_HIDDEN)
    assert HIDDEN.findall(text) == []
    assert "VISIBLE_OUTER" in text and "VISIBLE_AFTER" in text


def test_self_closing_non_void_element_stays_open_like_a_browser():
    text = visible(hm.SELF_CLOSING_HIDDEN)
    assert "VISIBLE_START" in text and "HIDDEN_AFTER_SELF_CLOSE" not in text


def test_garbled_markup_degrades_without_leaking_hidden_text():
    text = visible(hm.GARBLED)
    assert HIDDEN.findall(text) == []
    for word in ("VISIBLE_ONE", "VISIBLE_TWO", "VISIBLE_THREE"):
        assert word in text
    assert "<<<" not in text
    text = visible(hm.GARBLED_TAGS)
    assert "VISIBLE_A" in text and "VISIBLE_B" in text and "VISIBLE_C" in text
    assert "javascript" not in text and "onerror" not in text


def test_links_are_http_only_without_query_fragment_or_user_info():
    text = visible(hm.LINKS)
    assert "VISIBLE_TRACKED <https://track.example.com/c/abc>" in text
    assert "utm_source" not in text and "frag" not in text
    assert "VISIBLE_USERINFO <https://attacker.example.net/login>" in text
    assert "bank.example.com" not in text
    assert "javascript" not in text and "alert" not in text and "data:" not in text
    assert "HIDDEN_DATA_URL" not in text
    assert "VISIBLE_JS\n" in text or text.count("VISIBLE_JS") == 2  # text kept, link dropped
    assert "<https://xn--" in text  # look-alike host shown in punycode
    assert "<https://example.org/path%20with%20space/%3Cx%3E>" in text
    assert text.count("https://example.org/>") == 0 and "https://example.org/" in text  # no duplicate


@pytest.mark.parametrize(
    "href, expected",
    [
        ("https://example.com/a/b?x=1#y", "https://example.com/a/b"),
        ("HTTP://EXAMPLE.COM:8080/", "http://example.com:8080/"),
        ("https://u:p@example.com/", "https://example.com/"),
        ("  https://example.com/\n", "https://example.com/"),
        ("ftp://example.com/", None),
        ("mailto:a@example.com", None),
        ("//example.com/x", None),
        ("/relative", None),
        ("https:///nohost", None),
        ("https://example.com:99999/", None),
        ("javascript:alert(1)", None),
        ("", None),
        (None, None),
    ],
)
def test_safe_link(href, expected):
    assert safe_link(href) == expected


def test_long_link_is_capped():
    link = safe_link("https://example.com/" + "a" * 1000)
    assert link is not None and len(link) == 200


def test_structure_tables_lists_and_images():
    text = visible(hm.STRUCTURE)
    assert "Item\tQty" in text and "Bolts\t12" in text
    assert "- first" in text and "- second" in text
    assert "[image: Company logo]" in text
    assert "pixel" not in text and "HIDDEN_IMG_ALT" not in text  # no alt, or hidden: nothing shown


def test_image_alt_text_is_capped_and_single_line():
    text = visible('<img alt="' + "word " * 100 + '\nnext">')
    alt = re.search(r"\[image: (.*?)\]", text).group(1)
    assert len(alt) <= 80 and "\n" not in alt


def test_entity_encoded_invisible_characters_are_stripped():
    text = visible(hm.ENTITY_INVISIBLE)
    assert "VISIBLE_ENTITY" in text
    assert "​" not in text and "‮" not in text
    assert not any(0xE0000 <= ord(c) <= 0xE007F for c in text)


def test_zero_width_inside_a_tag_name_does_not_hide_a_script():
    text = visible("<scr​ipt>HIDDEN_SPLIT_SCRIPT</scr​ipt>VISIBLE_AFTER")
    assert "HIDDEN_SPLIT_SCRIPT" not in text and "VISIBLE_AFTER" in text


def test_pre_keeps_inner_whitespace_and_inline_whitespace_collapses():
    text = visible("<pre>a   b\n  c</pre><p>x \n\n   y</p>")
    assert "a   b\nc" in text and "x y" in text  # line indentation is trimmed everywhere


@pytest.mark.parametrize(
    "style, hides",
    [
        ("display:none", True),
        ("display: none ;color:red", True),
        ("color:red;display:block;display:none", True),
        ("display:none;display:block", False),  # the later declaration wins
        ("visibility:collapse", True),
        ("font-size:0pt", True),
        ("font-size:10%", True),
        ("font-size:50%", False),
        ("font-size:xx-small", False),
        ("opacity:0%", True),
        ("opacity:1", False),
        ("width:0;overflow:hidden", True),
        ("height:0px;overflow:clip", True),
        ("height:0", False),
        ("color:rgb(0 0 0 / 0)", True),
        ("color:rgba(0,0,0,0.5)", False),
        ("transform:scale(0.0)", True),
        ("transform:scale(1)", False),
        ("text-indent:-10000px", True),
        ("text-indent:2em", False),
        ("di\\73 play:none", True),
        ("", False),
        (";;;:::", False),
    ],
)
def test_style_hides(style, hides):
    assert style_hides(style) is hides


def test_parser_failure_falls_back_to_regex_strip(monkeypatch):
    def boom(self, data):
        raise AssertionError("parser bug")

    monkeypatch.setattr(html_text._TextExtractor, "feed", boom)
    text = html_to_text("<p>VISIBLE_FALLBACK</p><script>HIDDEN_SCRIPT</script><!-- HIDDEN_COMMENT -->")
    assert "VISIBLE_FALLBACK" in text and "HIDDEN" not in text and "<" not in text


@pytest.mark.parametrize(
    "markup, kept, dropped",
    [
        ("VISIBLE_A<!-- HIDDEN_UNCLOSED_COMMENT <p>x</p>", "VISIBLE_A", "HIDDEN"),
        ("VISIBLE_A<a href='x>HIDDEN_IN_QUOTE</a>", "VISIBLE_A", "HIDDEN"),
        ("VISIBLE_A<![CDATA[HIDDEN_CDATA", "VISIBLE_A", "HIDDEN"),
        ("VISIBLE_A<!-->VISIBLE_B", "VISIBLE_B", "<!"),
        ("VISIBLE_A<!-- HIDDEN_BANG --!>VISIBLE_B", "VISIBLE_B", "HIDDEN"),
        ("VISIBLE_A</ HIDDEN_BOGUS>VISIBLE_B", "VISIBLE_B", "HIDDEN"),
        ("VISIBLE_A<?php HIDDEN_PI ?>VISIBLE_B", "VISIBLE_B", "HIDDEN"),
        ("3 < 5 and VISIBLE_B", "3 < 5 and VISIBLE_B", "HIDDEN"),
        ("<a title='x>y' href='https://example.com/'>VISIBLE_B</a>", "VISIBLE_B <https://example.com/>", "y'"),
    ],
)
def test_unterminated_constructs_are_cut_like_a_browser(markup, kept, dropped):
    text = visible(markup)
    assert kept in text and dropped not in text


def test_deep_nesting_is_bounded_and_fails_safe():
    markup = "<p>VISIBLE_TOP</p>" + "<div>" * (html_text.MAX_DEPTH + 10) + "DEEP_TEXT" + "</div>" * 5
    text = visible(markup)
    assert "VISIBLE_TOP" in text and "DEEP_TEXT" not in text


@pytest.mark.parametrize(
    "markup",
    [
        "<div>" * 50_000,
        "<!--" * 50_000,
        "</" * 50_000,
        "<a href='" * 20_000,
        "<p style='display:none'>" * 20_000 + "x",
        "&#x" * 50_000,
        "<![CDATA[" * 20_000,
        "<" + "a " * 100_000 + ">",
        "<script>" + "</scrip" * 50_000,
        "<style>" + "<" * 100_000,
        "<a b=" + " " * 200_000,
        "<p " + "x='y' " * 50_000,
        "<a href=\"" + "x" * 200_000,
        "<!-- unclosed " + "<p>x</p>" * 30_000,
    ],
)
def test_pathological_html_finishes_quickly(markup):
    started = time.perf_counter()
    visible(markup)
    assert time.perf_counter() - started < 5.0


def test_fuzz_html_never_raises_and_never_leaks_hidden_text():
    """Bounded random markup built from hostile pieces: never raises, hidden canaries never appear."""
    rng = random.Random(20261201)
    pieces = [
        "<div>", "</div>", "<p>", "</p>", "<span style='display:none'>HIDDEN_FUZZ", "</span>",
        "<b>", "</b>", "<a href='https://example.com/x?y=1'>", "</a>", "<a href='javascript:x'>",
        "<script>HIDDEN_FUZZ_SCRIPT", "</script>", "<style>HIDDEN_FUZZ_STYLE", "</style>",
        "<!--HIDDEN_FUZZ_COMMENT", "-->", "<br>", "<img alt='alt'>", "<table>", "<tr>", "<td>",
        "text", " ", "\n", "&amp;", "&#x200b;", "‮", "\U000e0041", "<<<", "<", ">", "&",
        "<div hidden>HIDDEN_FUZZ_ATTR", "<li>", "<pre>", "</pre>", "\x00", "\r", "=",
    ]
    for _ in range(400):
        markup = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 60)))
        text = visible(markup)
        assert isinstance(text, str)
        assert "<<<" not in text
        assert not any(c in text for c in "\x00\r‮​")
        # A hidden canary may only appear if its hiding element was never opened as such, which
        # these pieces cannot do: each canary sits inside its own hiding element.
        assert "HIDDEN_FUZZ" not in text
