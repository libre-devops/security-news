"""first_seen across two runs: what makes an article new, and what does not."""

import unittest
from datetime import timedelta

import support
from newsfeed.enrich import add_first_seen

EARLIER = "2026-12-24T18:00:00+00:00"


def article(link="https://example.com/1", **fields):
    return {
        "title": "One",
        "link": link,
        "published": "2026-12-20T09:00:00+00:00",
    } | fields


class FirstSeen(unittest.TestCase):
    def seen(self, now_there, previous):
        ctx = support.make_ctx({}, previous={"articles": previous})
        add_first_seen([now_there], ctx)
        return now_there["first_seen"]

    def test_the_first_run_of_all_marks_nothing_as_new(self):
        published = "2026-12-20T09:00:00+00:00"
        self.assertEqual(self.seen(article(), []), published)
        self.assertEqual(
            self.seen(article("https://example.com/new"), [article()]), published
        )

    def test_a_new_link_takes_the_time_of_the_run(self):
        previous = [article(first_seen=EARLIER)]
        self.assertEqual(
            self.seen(article("https://example.com/new"), previous),
            support.NOW.isoformat(),
        )

    def test_a_known_link_keeps_its_time_whatever_else_changes(self):
        changed = article(title="One, revised", published="2026-12-24T23:00:00+00:00")
        self.assertEqual(self.seen(changed, [article(first_seen=EARLIER)]), EARLIER)

    def test_a_grouped_item_is_new_again_when_it_has_a_new_child(self):
        one = {"title": "One", "link": "https://example.com/a"}
        two = {"title": "Two", "link": "https://example.com/b"}
        previous = [article(first_seen=EARLIER, children=[one, two])]
        for children, new in (
            ([one, two], False),
            ([two], False),
            ([one, two, {**one, "link": "https://example.com/c"}], True),
        ):
            with self.subTest(children=len(children)):
                expected = support.NOW.isoformat() if new else EARLIER
                self.assertEqual(
                    self.seen(article(children=children), previous), expected
                )

    def test_a_count_that_grows_is_news_and_one_that_shrinks_is_not(self):
        previous = [article(first_seen=EARLIER, counts={"entries": 5})]
        now = support.NOW.isoformat()
        for entries, expected in ((5, EARLIER), (4, EARLIER), (6, now)):
            with self.subTest(entries=entries):
                self.assertEqual(
                    self.seen(article(counts={"entries": entries}), previous), expected
                )

    def test_two_runs_in_a_row(self):
        first = [article(), article("https://example.com/2")]
        add_first_seen(first, support.make_ctx({}))
        second = [
            article(),
            article("https://example.com/2"),
            article("https://example.com/3"),
        ]
        later = support.NOW + timedelta(hours=6)
        add_first_seen(
            second, support.make_ctx({}, now=later, previous={"articles": first})
        )
        self.assertEqual(
            [item["first_seen"] for item in second],
            [first[0]["published"], first[1]["published"], later.isoformat()],
        )


if __name__ == "__main__":
    unittest.main()
