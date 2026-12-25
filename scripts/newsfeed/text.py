"""Feed text made safe to store and to print: plain text in, plain text out."""

import os
import re
from collections.abc import Callable
from html import unescape

MAX_SUMMARY_LENGTH = 300
MAX_BODY_LINKS = 12
# No real link is near this. With no limit one feed could make every visitor download megabytes.
MAX_LINK_LENGTH = 2048

# A tag that ends a line on the page has to end a word here, or two table cells become one word.
_BLOCK = (
    r"address|article|blockquote|br|dd|div|dl|dt|figure|h[1-6]|hr|li|ol|p|pre|section"
    r"|table|tbody|td|tfoot|th|thead|tr|ul"
)
_BLOCK_TAGS = re.compile(rf"</?(?:{_BLOCK})\b[^>]*>", re.IGNORECASE)
_PARAGRAPH_ENDS = re.compile(
    r"</(?:p|div|li|tr|table|h[1-6]|blockquote|pre)\s*>|<br\s*/?>\s*<br\s*/?>",
    re.IGNORECASE,
)
_NOT_TEXT = re.compile(r"<!--|<(script|style)\b", re.IGNORECASE)

# Headings, tables, pictures and players. In one line of plain text they turn into loose words, and
# a player leaves its clock behind ("0:00 / 0:12").
_HEADING = re.compile(r"<(h[1-6])\b", re.IGNORECASE)
_NOT_PROSE = re.compile(r"<(table|figure|video|audio)\b", re.IGNORECASE)
_PARAGRAPH_END = re.compile(r"</(?:p|div)\s*>|<br\s*/?>\s*<br\s*/?>", re.IGNORECASE)
_LIST_STEP = re.compile(r"</li\s*>\s*(?=<li\b)", re.IGNORECASE)
# A first paragraph this short with no stop after it is a label: a series, a team, "Hi everyone".
MAX_LABEL_LENGTH = 60
_ENDED = re.compile(r"[.!?:\u2026][\"')\]\u2019\u201d]*$")

# A name has to follow the bracket: "versions < 4.2 and > 3" is not a tag.
_TAG = re.compile(r"</?[a-zA-Z!?][^>]*>")
_ANCHOR = re.compile(r"<a\s[^<>]*>", re.IGNORECASE)
_HREF = re.compile(r"\shref=[\"']([^\"']+)[\"']", re.IGNORECASE)
_ANCHOR_END = re.compile(r"</a\s*>", re.IGNORECASE)

# Characters nobody sees, and characters XML 1.0 cannot carry: one of those in a title makes the
# whole of feed.xml unreadable for every feed reader.
_UNWANTED = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u200b-\u200f\u2060\ufeff\ufffe\uffff\ud800-\udfff]"
)

# What feed software wraps round a post: WordPress's closing line and its cut-off mark.
_DEBRIS = (
    re.compile(r"The post .{1,300} appeared first on .{1,100}?\.?$", re.DOTALL),
    re.compile(r"\[(?:\.\.\.|\u2026)\]$"),
)
_MARKDOWN_LINK = re.compile(r"\[([^\[\]]+)\]\(https?://[^)\s\[]+\)")

_EMOJI = re.compile(
    r"[\U0001f000-\U0001faff\U000e0020-\U000e007f\u2600-\u27bf\u2b00-\u2bff\u200d\u20e3\ufe0e\ufe0f]+"
)
# The CVE record format allows 19 digits. A longer run is not an id, and would not fit on a phone.
_CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.IGNORECASE)
# Blog software sets the hyphens of an id as typeset dashes. Nobody finds the id by searching then.
_CVE_DASHES = re.compile(r"\bCVE[-\u2010-\u2015](\d{4})[-\u2010-\u2015](\d{4,19})\b")


# A feed can hold 10 MB of anything, so each of these reads a text once. A pattern that looks for an
# end from every start takes minutes on a text of opening marks, and nothing can stop it.
def cut_elements(
    opening: re.Pattern[str], text: str, keep: Callable[[str], bool] | None = None
) -> str:
    """
    Take out each comment or element that the pattern opens, up to its end. The pattern's first
    group is the element's name, and nothing for a comment. keep is asked about each element.
    """
    kept: list[str] = []
    at = 0
    never_closed: set[str] = set()
    for start in opening.finditer(text):
        name = (start[1] or "").lower()
        if start.start() < at or name in never_closed:
            continue
        closing = re.compile(rf"</{name}\s*>" if name else "--!?>", re.IGNORECASE)
        end = closing.search(text, start.end())
        if not end:
            never_closed.add(name)
            continue
        stays = keep is not None and keep(text[start.start() : end.start()])
        kept += [text[at : end.end()]] if stays else [text[at : start.start()], " "]
        at = end.end()
    return "".join(kept) + text[at:]


def _sub_tags(tag: re.Pattern[str], by: str, text: str) -> str:
    """Replace tags. There is none after the last ">", so nothing is looked for there."""
    end = text.rfind(">") + 1
    return tag.sub(by, text[:end]) + text[end:]


def clean_html(text: str | None) -> str:
    """One line of plain text: no markup, entities decoded, single spaces."""
    if not text:
        return ""
    text = cut_elements(_NOT_TEXT, text)
    text = _sub_tags(_BLOCK_TAGS, " ", text)
    text = _sub_tags(_TAG, "", text)
    text = _UNWANTED.sub("", unescape(text))
    text = _CVE_DASHES.sub(r"CVE-\1-\2", text)
    return re.sub(r"\s+", " ", text).strip()


def clean_body(html: str | None) -> str:
    """Plain text with a blank line between paragraphs, which is what the page splits on."""
    parts = (clean_html(part) for part in _PARAGRAPH_ENDS.split(html or ""))
    return "\n\n".join(part for part in parts if part)


def _is_sentence(html: str) -> bool:
    # Some authors set their first sentences as a heading, to make them large.
    return clean_html(html).endswith(".")


def _without_label(html: str) -> str:
    """The text less a first paragraph that only names a series, a team or the author."""
    at = 0
    for end in _PARAGRAPH_END.finditer(html):
        first = html[at : end.start()]
        at = end.end()
        if not (words := clean_html(first)):
            continue  # a picture, or an empty paragraph
        is_label = len(words) < MAX_LABEL_LENGTH and not _ENDED.search(words)
        if is_label and "<li" not in first.lower() and clean_html(html[at:]):
            return html[at:]
        break
    return html


def _one_line(html: str) -> str:
    """Plain text, with a mark between two list items that would read as one sentence."""
    line: list[str] = []
    for item in filter(None, map(clean_html, _LIST_STEP.split(html))):
        if line:
            end = line[-1][-9:]
            line.append(" " if _ENDED.search(end) or end[-1] in ",;" else "; ")
        line.append(item)
    return "".join(line)


def opening(html: str) -> str:
    """
    A post as one line of plain text that starts at its first sentence. A post that is all headings
    and tables is given whole.
    """
    prose = cut_elements(_NOT_PROSE, cut_elements(_NOT_TEXT, html))
    prose = cut_elements(_HEADING, prose, keep=_is_sentence)
    return strip_debris(_one_line(_without_label(prose))) or strip_debris(
        clean_html(html)
    )


def strip_debris(text: str) -> str:
    """Take out what the publisher's feed software added, and Markdown links' addresses."""
    for pattern in _DEBRIS:
        text = pattern.sub("", text).rstrip()
    return _MARKDOWN_LINK.sub(r"\1", text).strip()


def strip_emoji(text: str) -> str:
    """The text with no emoji or other pictures, and no double space where one was."""
    return re.sub(r" {2,}", " ", _EMOJI.sub(" ", text)).strip()


def truncate(text: str, max_length: int = MAX_SUMMARY_LENGTH) -> str:
    """Cut a text at a word and mark the cut. The result, dots included, fits max_length."""
    if len(text) <= max_length:
        return text
    room = max_length - 3
    # One character more than fits, to see whether a word ends exactly there.
    whole_words = re.match(r"(.*\S)\s", text[: room + 1], re.DOTALL)
    cut = whole_words.group(1) if whole_words else text[:room]
    return cut.rstrip(" \n,;:-(") + "..."


def extract_links(html: str | None) -> list[dict[str, str]]:
    """
    The web links in a post, which would be lost when it is cut to plain text. The label has no
    markup and the address is http or https, so the page can make an anchor of it.
    """
    links: list[dict[str, str]] = []
    seen = set()
    html, at = html or "", 0
    for anchor in _ANCHOR.finditer(html):
        href = _HREF.search(anchor[0])
        if anchor.start() < at or not href:
            continue
        end = _ANCHOR_END.search(html, anchor.end())
        if not end:
            break
        label, at = html[anchor.end() : end.start()], end.end()
        url = unescape(href[1]).strip()
        if not url.lower().startswith(("http://", "https://")) or url in seen:
            continue
        if len(url) > MAX_LINK_LENGTH:
            continue
        seen.add(url)
        links.append({"label": truncate(clean_html(label) or url, 120), "url": url})
        if len(links) >= MAX_BODY_LINKS:
            break
    return links


def cve_ids(*texts: str) -> list[str]:
    """Every CVE id the texts name, upper case, once each, sorted."""
    return sorted(
        {found.upper() for text in texts for found in _CVE_ID.findall(text or "")}
    )


def log_text(value: object, limit: int = 160) -> str:
    """
    Text from a feed, fit for the Actions log and the step summary. One line, no control
    characters, and none of the marks that start a workflow command (:: at the start of a line,
    ##[ anywhere in it) or that close the code fence the summary puts round the log.
    """
    text = re.sub(r"\s+", " ", _UNWANTED.sub("", str(value))).strip()
    text = re.sub(r":(?=:)", ": ", text)
    text = re.sub(r"#(?=#|\[)", "# ", text)
    text = re.sub(r"([`~])(?=\1)", r"\1 ", text)
    return truncate(text, limit)


def actions_warning(title: str, text: str) -> None:
    """A warning on the page of the run, in GitHub Actions. Anywhere else the log is enough."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::warning title={title}::{log_text(text)}")
