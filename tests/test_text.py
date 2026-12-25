"""The text helpers: what they take out, and what they never let through."""

import time
import unittest

import support  # noqa: F401  (puts scripts/ on the path)
from newsfeed.text import (
    MAX_LINK_LENGTH,
    clean_body,
    clean_html,
    cve_ids,
    extract_links,
    log_text,
    opening,
    strip_debris,
    strip_emoji,
    truncate,
)


class CleanHtml(unittest.TestCase):
    def test_words_on_each_side_of_a_block_tag_stay_two_words(self):
        for html in (
            "<p>One.</p><p>Two.</p>",
            "One.<br>Two.",
            "<td>One.</td><td>Two.</td>",
        ):
            with self.subTest(html=html):
                self.assertEqual(clean_html(html), "One. Two.")

    def test_a_comment_may_end_with_an_exclamation_mark(self):
        text = "Before <!-- hidden --!> between <!-- hidden --> after"
        self.assertEqual(clean_html(text), "Before between after")

    def test_scripts_styles_and_comments_go_with_their_contents(self):
        html = "<style>p { color: red }</style>One<!-- <b>not</b> this --><script>two()</script>"
        self.assertEqual(clean_html(html), "One")

    def test_characters_that_break_xml_or_cannot_be_seen_are_dropped(self):
        self.assertEqual(
            clean_html("a\x00b\x1b[31mc\u200bd\ufeffe\ud800f\u00adg"), "ab[31mcdefg"
        )

    def test_a_version_range_is_not_a_tag(self):
        for text in (
            "Versions < 4.2 and > 3 affected",
            "Versions <4.2 and >3 affected",
            "a <= b, c >= d",
            "a <- b -> c",
        ):
            with self.subTest(text=text):
                self.assertEqual(clean_html(text), text)

    def test_every_real_tag_goes(self):
        html = '<!DOCTYPE html><?xml version="1.0"?>One<IMG src="x"/><b>two</b ><o:p></o:p>'
        self.assertEqual(clean_html(html), "Onetwo")

    def test_an_element_that_never_ends_hides_nothing_after_it(self):
        self.assertEqual(
            clean_html("<script>one <style>two</style> <!-- three"),
            "one <!-- three",
        )

    def test_a_non_breaking_space_becomes_a_space(self):
        self.assertEqual(clean_html("one&nbsp;two"), "one two")


class CleanBody(unittest.TestCase):
    def test_paragraphs_are_a_blank_line_apart(self):
        html = "<h2>One</h2><p>Two <b>three</b></p><ul><li>Four</li><li>Five</li></ul>"
        self.assertEqual(clean_body(html), "One\n\nTwo three\n\nFour\n\nFive")

    def test_nothing_in_gives_nothing_out(self):
        self.assertEqual(clean_body(None), "")


class Truncate(unittest.TestCase):
    def test_the_dots_fit_inside_the_length(self):
        for length in range(5, 60):
            with self.subTest(length=length):
                self.assertLessEqual(
                    len(truncate("one two, three four (five) " * 4, length)), length
                )

    def test_a_word_that_ends_at_the_cut_is_kept(self):
        self.assertEqual(truncate("alpha beta gamma", 13), "alpha beta...")

    def test_one_long_word_is_cut_inside_the_word(self):
        self.assertEqual(truncate("x" * 50, 10), "x" * 7 + "...")

    def test_no_comma_or_colon_is_left_before_the_dots(self):
        self.assertEqual(truncate("alpha, beta gamma", 12), "alpha...")


class Debris(unittest.TestCase):
    def test_the_closing_line_wordpress_adds_is_removed(self):
        text = (
            "A summary. The post A title: with a colon appeared first on Example Blog."
        )
        self.assertEqual(strip_debris(text), "A summary.")

    def test_the_cut_off_mark_is_removed(self):
        self.assertEqual(
            strip_debris("A summary that stops [...]"), "A summary that stops"
        )

    def test_both_are_removed_together(self):
        text = "A summary [...] The post A title appeared first on Example Blog."
        self.assertEqual(strip_debris(text), "A summary")

    def test_a_markdown_link_keeps_its_label(self):
        self.assertEqual(
            strip_debris("See [CVE-2026-100001](https://example.com/x), now"),
            "See CVE-2026-100001, now",
        )

    def test_a_sentence_about_a_post_is_left_alone(self):
        text = "The post office was closed."
        self.assertEqual(strip_debris(text), text)


class Emoji(unittest.TestCase):
    def test_pictures_go_and_words_stay(self):
        self.assertEqual(
            strip_emoji("\U0001f680 New \u2728 analytics \u26a0\ufe0f"), "New analytics"
        )

    def test_ordinary_symbols_stay(self):
        self.assertEqual(
            strip_emoji("C++ & 5\u20ac, caf\u00e9"), "C++ & 5\u20ac, caf\u00e9"
        )


class Opening(unittest.TestCase):
    def test_headings_tables_and_pictures_are_left_out(self):
        html = (
            "<h1>Before you start</h1><table><tr><td>Need</td><td>Role</td></tr></table>"
            "<figure>0:00 / 0:12</figure><p>Export the workbook.</p><h2>Then</h2><p>Open it.</p>"
        )
        self.assertEqual(opening(html), "Export the workbook. Open it.")

    def test_a_post_with_nothing_else_keeps_them(self):
        self.assertEqual(
            opening("<h1>One</h1><table><tr><td>Two</td></tr></table>"), "One Two"
        )

    def test_plain_text_is_unchanged(self):
        self.assertEqual(opening("Versions < 4.2 fail."), "Versions < 4.2 fail.")

    def test_a_heading_that_is_a_sentence_stays(self):
        html = (
            "<h1>Needs</h1><h5>Register the <b>kettle</b> first.</h5><p>Then boil.</p>"
        )
        self.assertEqual(opening(html), "Register the kettle first. Then boil.")

    def test_a_label_above_the_first_sentence_goes(self):
        for label in ("Kettle Track | Example Digital", "By Ada Example", "Hi all,"):
            for html in (
                f"<p><em>{label}</em></p><p>It boils over.</p>",
                f"<p></p><div><p>{label}</p><h2>Why</h2><p>It boils over.</p></div>",
                f"{label}<br><br>It boils over.",
            ):
                with self.subTest(html=html):
                    self.assertEqual(opening(html), "It boils over.")

    def test_a_first_paragraph_that_says_something_stays(self):
        for html, text in {
            "<p>It boils.</p><p>Run.</p>": "It boils. Run.",
            "<p>It boils when:</p><p>You leave.</p>": "It boils when: You leave.",
            "<p>Kettle Track</p>": "Kettle Track",
            "<ul><li>Fix a leak</li></ul><p>Then rest</p><p>All of it.</p>": (
                "Fix a leak Then rest All of it."
            ),
            f"<p>{'word ' * 14}</p><p>More.</p>": f"{'word ' * 14}More.",
        }.items():
            with self.subTest(html=html):
                self.assertEqual(opening(html), text)

    def test_list_items_are_held_apart(self):
        html = (
            "<p>It helps by:</p><ul><li>Boiling water</li>\n<li><p>Making tea.</p></li>"
            "<li>Serving it,</li><li>And washing up</li></ul>"
        )
        self.assertEqual(
            opening(html),
            "It helps by: Boiling water; Making tea. Serving it, And washing up",
        )


class Links(unittest.TestCase):
    def test_an_address_of_no_sensible_length_is_left_out(self):
        long = f"https://example.com/{'a' * MAX_LINK_LENGTH}"
        html = f'<a href="{long}">One</a><a href="https://example.com/2">Two</a>'
        self.assertEqual(
            extract_links(html), [{"label": "Two", "url": "https://example.com/2"}]
        )

    def test_attributes_in_any_order_and_a_link_that_never_ends(self):
        html = (
            "<a data-href=\"https://example.com/no\" class='x' href='https://example.com/1'"
            ' rel="nofollow">One</a><a name="here"></a><A HREF="https://example.com/2">'
            '<img src="x"></A><a href="https://example.com/3">Three'
        )
        self.assertEqual(
            [link["url"] for link in extract_links(html)],
            ["https://example.com/1", "https://example.com/2"],
        )


class Speed(unittest.TestCase):
    """
    A feed can hold ten megabytes of anything, and a pattern that starts again at every mark takes
    minutes over it, with every other source waiting. Each of these took from ten seconds to hours.
    """

    MARKS = (
        *("<", "</", "<p", "<p>", "<h1>", "<h5>x.", "<script>", "<!--", "<aside "),
        *("<a ", "<a href='", '<a href="https://example.com/">', "</li><li>", "<br> "),
        *("[", "[a](https://x", "&nbsp;", " ", "\n", "The post ", "."),
    )

    def test_no_text_takes_long(self):
        for mark in self.MARKS:
            text = mark * (200_000 // len(mark))
            for reader in (
                clean_html,
                clean_body,
                opening,
                strip_debris,
                extract_links,
            ):
                with self.subTest(mark=mark, reader=reader.__name__):
                    started = time.monotonic()
                    reader(text)
                    self.assertLess(time.monotonic() - started, 5)


class CveIds(unittest.TestCase):
    def test_typeset_dashes_become_hyphens(self):
        self.assertEqual(
            clean_html("CVE\u20112026\u2011100004, CVE-2026\u2013100005"),
            "CVE-2026-100004, CVE-2026-100005",
        )

    def test_ids_are_upper_case_unique_and_sorted(self):
        self.assertEqual(
            cve_ids("cve-2026-145930 and CVE-2025-0001", "CVE-2025-0001 again", ""),
            ["CVE-2025-0001", "CVE-2026-145930"],
        )

    def test_a_number_that_is_too_short_is_not_an_id(self):
        self.assertEqual(cve_ids("CVE-2026-123", "XCVE-2026-1234"), [])
        longest = "CVE-2026-" + "1" * 19
        self.assertEqual(cve_ids(longest, longest + "1"), [longest])


class LogText(unittest.TestCase):
    """The workflow prints this to the Actions log, then puts the log in a fenced block."""

    HOSTILE = (
        "::error::made up",
        " ::set-output name=x::y",
        "Patch Tuesday ##[error]made up",
        "one\n::warning::two",
        "one\r\n::add-mask::two",
        "one\u2028::notice::two",
        ":::: ####[ ```` ~~~~",
        "```\n# A heading in the summary\n```",
        "\x1b]0;title\x07::debug::x",
    )

    def test_nothing_can_start_a_command_or_close_the_fence(self):
        for text in self.HOSTILE:
            with self.subTest(text=text):
                safe = log_text(text)
                self.assertEqual(len(safe.splitlines()), 1)
                for mark in ("::", "##[", "```", "~~~", "\x1b"):
                    self.assertNotIn(mark, safe)

    def test_an_ordinary_title_is_unchanged(self):
        title = "SVD-2026-1201: Vulnerability in `ruby` (CVE-2026-100001) #1 - December 2026"
        self.assertEqual(log_text(title), title)

    def test_the_length_is_limited(self):
        self.assertLessEqual(len(log_text("word " * 100, 100)), 100)


if __name__ == "__main__":
    unittest.main()
