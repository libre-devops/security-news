"""What's new pages and advanced hunting schema changes."""

import json
import unittest
from datetime import UTC, date, datetime, timedelta

import support
from newsfeed.http import Fetched
from newsfeed.sources import changes

XDR = next(s for s in changes.SOURCES if s.id == "learn_whats_new_defender_xdr")
SCHEMA = next(s for s in changes.SOURCES if s.id == "xdr_schema_changes")
DECEMBER = f"{XDR.home}#december-2026"
NOVEMBER = f"{XDR.home}#november-2026"


def page(*months, updated="2026-12-22T23:37:00.0000000Z"):
    """A what's new page. Each month is (heading, number of bullets)."""
    front = f"---\nupdated_at: {updated}\n---\n\n" if updated else ""
    return (
        front
        + "# What's new\n\n"
        + "\n\n".join(
            f"## {heading}\n\n" + "- An entry.\n" * bullets
            for heading, bullets in months
        )
    )


def before(link, published, entries, **more):
    """The last file, holding one what's new item."""
    item = {
        "link": link,
        "source_id": XDR.id,
        "published": published,
        "counts": {"entries": entries},
    }
    return {"articles": [item | more]}


class Counting(unittest.TestCase):
    def counts(self, name):
        months = changes.month_sections(support.fixture(name).decode())
        return {
            first.isoformat()[:7]: changes.count_entries(text)
            for first, (_, text) in months.items()
        }

    def test_a_page_with_a_bullet_for_each_entry(self):
        # The indented bullet and table belong to an entry, and the fenced text is not a page.
        self.assertEqual(
            self.counts("changes_bullets.md"),
            {"2026-12": 1, "2026-11": 3, "2026-09": 1},
        )

    def test_a_page_with_a_heading_for_each_entry(self):
        # The list and the table above the headings name the same two entries.
        self.assertEqual(
            self.counts("changes_headings.md"), {"2026-12": 2, "2026-11": 1}
        )

    def test_a_page_with_a_table_row_for_each_entry(self):
        self.assertEqual(self.counts("changes_table.md"), {"2026-12": 3, "2026-11": 1})

    def test_windows_line_endings(self):
        text = support.fixture("changes_table.md").decode().replace("\n", "\r\n")
        sections = changes.month_sections(text)
        self.assertEqual(changes.count_entries(sections[date(2026, 12, 1)][1]), 3)

    def test_a_short_month_name_keeps_its_own_anchor(self):
        months = changes.month_sections(support.fixture("changes_headings.md").decode())
        self.assertEqual(
            [anchor for anchor, _ in months.values()], ["december-2026", "nov-2026"]
        )

    def test_months_are_put_newest_first(self):
        months = changes.month_sections(
            page(("November 2026", 1), ("January 2027", 1), ("December 2026", 1))
        )
        self.assertEqual(
            [f"{first:%Y-%m}" for first in months], ["2027-01", "2026-12", "2026-11"]
        )


class WhatsNew(unittest.TestCase):
    def test_the_newest_two_months(self):
        articles, result = support.read(XDR, support.fixture("changes_bullets.md"))
        self.assertEqual([a["link"] for a in articles], [DECEMBER, NOVEMBER])
        december, november = articles
        self.assertEqual(december["title"], "Defender XDR: what's new, December 2026")
        self.assertEqual(december["summary"], "1 entry.")
        self.assertEqual(november["summary"], "3 entries.")
        self.assertEqual(november["counts"], {"entries": 3})
        self.assertEqual(december["kind"], "change")
        self.assertEqual(december["tags"], ["Microsoft Defender XDR"])
        self.assertEqual((result.status, result.read), ("ok", 2))

    def test_no_text_from_the_page_is_kept(self):
        for name in ("bullets", "headings", "table"):
            articles, _ = support.read(XDR, support.fixture(f"changes_{name}.md"))
            self.assertTrue(articles)
            self.assertNotIn("made-up", json.dumps(articles).lower())

    def test_first_dates(self):
        # December is what the page last changed for. November was over by then.
        articles, _ = support.read(XDR, support.fixture("changes_bullets.md"))
        self.assertEqual(
            [a["published"][:10] for a in articles], ["2026-12-22", "2026-11-30"]
        )
        self.assertTrue(all(a["date_only"] for a in articles))
        self.assertFalse(any("updated" in a for a in articles))

    def test_a_month_that_comes_out_late_has_the_day_it_came_out(self):
        body = page(("December 2026", 5), updated="2027-01-04T10:00:00.0000000Z")
        now = datetime(2027, 1, 4, 18, tzinfo=UTC)
        articles, _ = support.read(XDR, body, now=now)
        self.assertEqual(articles[0]["published"], "2027-01-04T00:00:00+00:00")

    def test_the_first_date_is_carried(self):
        previous = before(DECEMBER, "2026-12-03T00:00:00+00:00", 2)
        articles, _ = support.read(XDR, page(("December 2026", 2)), previous=previous)
        self.assertEqual(articles[0]["published"], "2026-12-03T00:00:00+00:00")
        self.assertTrue(articles[0]["date_only"])
        self.assertNotIn("updated", articles[0])

    def test_a_month_that_grew_is_updated(self):
        previous = before(DECEMBER, "2026-12-03T00:00:00+00:00", 2)
        articles, _ = support.read(XDR, page(("December 2026", 3)), previous=previous)
        self.assertEqual(articles[0]["published"], "2026-12-03T00:00:00+00:00")
        self.assertEqual(articles[0]["updated"], "2026-12-22T23:37:00+00:00")

    def test_updated_is_carried_when_nothing_was_added(self):
        when = "2026-12-10T08:00:00+00:00"
        previous = before(DECEMBER, "2026-12-03T00:00:00+00:00", 3, updated=when)
        articles, _ = support.read(XDR, page(("December 2026", 3)), previous=previous)
        self.assertEqual(articles[0]["updated"], when)

    def test_an_old_month_does_not_come_back_when_the_page_is_touched(self):
        body = page(("April 2026", 1), ("November 2025", 1))
        articles, result = support.read(XDR, body)
        self.assertEqual(articles, [])
        self.assertEqual((result.status, result.dropped["window"]), ("ok", 2))

    def test_a_month_leaves_once_and_for_good(self):
        # Through every run from the day it was first seen, a month and a half past its window.
        body = page(("December 2026", 3), ("November 2026", 2))
        start = datetime(2026, 11, 1, tzinfo=UTC)
        last, there = {"articles": []}, []
        for run in range(4 * 100):
            now = start + timedelta(hours=6 * run)
            newest = body if now.month != 11 else page(("November 2026", 2))
            changed = f"{now:%Y-%m-%dT%H:%M:%SZ}"
            text = newest.replace("2026-12-22T23:37:00.0000000Z", changed)
            articles, _ = support.read(XDR, text, now=now, previous=last)
            last = {"articles": articles}
            if NOVEMBER in [article["link"] for article in articles]:
                there.append(now)
        self.assertEqual(there[0], start)
        self.assertEqual(there[-1], datetime(2026, 12, 31, 18, tzinfo=UTC))
        self.assertEqual(len(there), 4 * 61)

    def test_a_newest_month_written_another_way_is_a_fault(self):
        # The older months still read, so without this the new one would be missed in silence.
        for heading in (
            "December, 2026",
            "December 2026 updates",
            "2026-12",
            "**Dec 2026**",
        ):
            for ending in ("\n", "\r\n"):
                with self.subTest(heading=heading, ending=ending):
                    body = page((heading, 3), ("November 2026", 2))
                    articles, result = support.read(XDR, body.replace("\n", ending))
                    self.assertEqual((articles, result.status), ([], "error"))

    def test_a_section_with_no_year_may_stand_above_the_months(self):
        body = page(("Get notified", 1), ("December 2026", 3), ("Before 2026", 2))
        articles, _ = support.read(XDR, body)
        self.assertEqual([a["link"] for a in articles], [DECEMBER])

    def test_no_date_is_invented(self):
        articles, result = support.read(XDR, page(("December 2026", 1), updated=""))
        self.assertEqual(articles, [])
        self.assertEqual(result.status, "error")

    def test_a_page_without_months_is_empty(self):
        for body in (page(), "<!DOCTYPE html><html><body>Moved</body></html>"):
            _, result = support.read(XDR, body)
            self.assertEqual(result.status, "empty")

    def test_a_month_without_entries_is_never_an_item(self):
        articles, result = support.read(
            XDR, page(("December 2026", 0), ("November 2026", 2))
        )
        self.assertEqual([a["link"] for a in articles], [NOVEMBER])
        self.assertEqual(result.dropped["invalid"], 1)
        _, result = support.read(XDR, page(("December 2026", 0)))
        self.assertEqual(result.status, "empty")

    def test_the_ten_pages(self):
        pages = [s for s in changes.SOURCES if s.id.startswith("learn_whats_new_")]
        self.assertEqual(len(pages), 10)
        self.assertEqual(len({s.product for s in pages}), 10)
        for source in pages:
            self.assertEqual(source.url, f"{source.home}?accept=text/markdown")
            self.assertFalse(source.body)


def row(day, table, action):
    return {"Date": day, "Table": table, "Action": action}


ROWS = [
    row("2026-06-01", "OldEvents", "Table added to tracking"),
    row("2026-06-02", "OldEvents", "Table removed from tracking"),
    row("2026-12-17", "NewInfo", "Table added to tracking"),
    row("2026-12-17", "KeyEvents", "Column StartTime added"),
    row("2026-12-17", "KeyEvents", "Column EndTime added"),
    row("2026-12-17", "KeyEvents", "Column Count_ removed"),
    row("2026-12-17", "AppEvents", "Column TenantId added"),
    row("2026-12-17", "AppEvents", "Column _ResourceId removed"),
    row("2026-12-10", "OtherInfo", "Table added to tracking"),
    row("2026-12-01", "KeyEvents", "Column Type added"),
]
SITEMAP = """<?xml version="1.0" encoding="utf-8"?><urlset>
<url><loc>https://xdrinternals.com/docs/examples/</loc></url>
<url><loc>https://xdrinternals.com/docs/examples/keyevents/</loc></url>
</urlset>"""


class SchemaChanges(unittest.TestCase):
    def read(self, rows, *, sitemap=SITEMAP, previous=None):
        pages = {SCHEMA.url: json.dumps(rows), changes.XDR_SITEMAP: sitemap}
        return support.read(SCHEMA, pages, previous=previous)

    def test_one_item_for_each_day(self):
        articles, result = self.read(ROWS)
        self.assertEqual(
            [a["title"] for a in articles],
            [
                "Advanced hunting schema: 2 tables changed on 17 December 2026",
                "Advanced hunting schema: 1 table first recorded on 10 December 2026",
            ],
        )
        self.assertEqual(result.read, len(ROWS))
        self.assertEqual(result.dropped["filter"], 3)
        day = articles[0]
        self.assertEqual(day["link"], f"{changes.XDR_CHANGES_PAGE}#2026-12-17")
        self.assertEqual(day["published"], "2026-12-17T00:00:00+00:00")
        self.assertTrue(day["date_only"])
        self.assertEqual(
            day["summary"],
            "Columns changed in KeyEvents. First recorded (may be older): NewInfo.",
        )

    def test_the_lines_name_the_table_and_its_columns(self):
        articles, _ = self.read(ROWS)
        self.assertEqual(
            [child["title"] for child in articles[0]["children"]],
            [
                "KeyEvents: columns added: StartTime, EndTime; column removed: Count_",
                "NewInfo: table first recorded",
            ],
        )

    def test_a_table_links_to_its_own_page_when_there_is_one(self):
        articles, _ = self.read(ROWS)
        self.assertEqual(
            [child["link"] for child in articles[0]["children"]],
            [
                "https://xdrinternals.com/docs/examples/keyevents/",
                changes.XDR_CHANGES_PAGE,
            ],
        )

    def test_the_links_stay_when_the_sitemap_does_not_answer(self):
        articles, _ = self.read(ROWS)
        failed = Fetched(changes.XDR_SITEMAP, status=503, error="HTTP 503")
        again, result = self.read(ROWS, sitemap=failed, previous={"articles": articles})
        self.assertEqual(again[0]["children"], articles[0]["children"])
        self.assertEqual(result.status, "ok")

    def test_system_columns_never_show(self):
        names = [
            "TenantId",
            "Type",
            "SourceSystem",
            "TimeGenerated",
            "MachineGroup",
            "_IsBillable",
            "_BilledSize",
            "_ResourceId",
            "_SubscriptionId",
        ]
        rows = [row("2026-12-17", "AppEvents", f"Column {n} added") for n in names]
        articles, result = self.read(rows)
        self.assertEqual(articles, [])
        self.assertEqual((result.status, result.dropped["filter"]), ("ok", 9))

    def test_a_table_that_comes_back_or_goes(self):
        rows = [
            *ROWS[:2],
            row("2026-12-18", "OldEvents", "Table added to tracking"),
            row("2026-12-18", "GoneEvents", "Table removed from tracking"),
        ]
        articles, _ = self.read(rows[::-1])
        self.assertEqual(
            [child["title"] for child in articles[0]["children"]],
            [
                "OldEvents: table recorded again",
                "GoneEvents: table no longer recorded",
            ],
        )
        self.assertIn("2 tables changed", articles[0]["title"])

    def test_action_types(self):
        rows = [
            row("2026-12-18", "AppEvents", "Action type added: Add a made-up role."),
            row("2026-12-18", "AppEvents", "Action type removed: MadeUpThing"),
        ]
        articles, _ = self.read(rows)
        self.assertEqual(
            articles[0]["children"][0]["title"],
            "AppEvents: action type added: Add a made-up role.; "
            "action type removed: MadeUpThing",
        )

    def test_a_day_with_very_many_tables(self):
        rows = [
            row("2026-12-18", f"MadeUpTableNumber{n:03}", "Table added to tracking")
            for n in range(150)
        ]
        rows += [
            row("2026-12-18", "Wide", f"Column MadeUp{n} added") for n in range(90)
        ]
        articles, _ = self.read(rows)
        day = articles[0]
        self.assertIn("151 tables changed", day["title"])
        self.assertRegex(day["summary"], r" and \d+ more\.$")
        # The changed table comes first, so the cut never takes it.
        self.assertEqual(len(day["children"]), 40)
        self.assertRegex(day["children"][0]["title"], r"^Wide: .+ and \d+ more$")

    def test_rows_that_cannot_be_read_are_counted(self):
        rows = [
            "text",
            row("soon", "AppEvents", "Column One added"),
            row("2026-12-18", "AppEvents", "Table renamed"),
            row("2026-12-18", "<b>x</b>", "Column One added"),
            row("2026-12-18", "AppEvents", "Column One added"),
        ]
        articles, result = self.read(rows)
        self.assertEqual(len(articles), 1)
        self.assertEqual((result.dropped["no_date"], result.dropped["invalid"]), (2, 2))

    def test_an_answer_that_is_not_the_list(self):
        for body, status in (({"a": 1}, "error"), ([], "empty")):
            _, result = self.read(body)
            self.assertEqual(result.status, status)


if __name__ == "__main__":
    unittest.main()
