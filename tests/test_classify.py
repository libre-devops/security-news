"""Product tags that the old script gave by mistake, and the ones it could not give."""

import unittest

import support
from newsfeed.classify import (
    PRODUCTS,
    add_product,
    classify_products,
    names_a_product,
    product_tag,
)
from newsfeed.outputs import FEED_PRODUCTS


def ids(title, text="", **options):
    return [product["id"] for product in classify_products(title, text, **options)]


class FromWords(unittest.TestCase):
    def test_a_vendor_is_never_named_by_the_words(self):
        text = (
            "AWS, Amazon Web Services, Google Cloud, GCP, Splunk, HashiCorp, CISA, the KEV "
            "catalogue, NCSC, National Cyber Security Centre, Message Center"
        )
        self.assertEqual(ids(text, text), ["general-security"])

    def test_defender_for_cloud_apps_is_not_defender_for_cloud(self):
        self.assertEqual(
            ids("Microsoft Defender for Cloud Apps"), ["defender-cloud-apps"]
        )
        self.assertEqual(ids("Microsoft Defender for Cloud"), ["defender-cloud"])
        self.assertCountEqual(
            ids("Defender for Cloud and Defender for Cloud Apps"),
            ["defender-cloud", "defender-cloud-apps"],
        )

    def test_the_products_that_had_no_tag(self):
        self.assertEqual(ids("Conditional access in Microsoft Entra"), ["entra"])
        self.assertEqual(ids("A new Intune policy"), ["intune"])
        self.assertEqual(
            ids("Microsoft Security Exposure Management"), ["exposure-management"]
        )
        self.assertEqual(ids("Why exposure management matters"), ["general-security"])

    def test_apt_needs_its_number(self):
        self.assertEqual(
            ids("Patch the server with sudo apt update"), ["general-security"]
        )
        self.assertEqual(ids("APT29 changes its loader"), ["threat-intelligence"])

    def test_attacks_that_use_ai_are_ai_security(self):
        for title in (
            "A made-up kit, the agentic AI framework crews abuse",
            "Hunting for agentic offensive frameworks",
            "Tradecraft from an agentic swarm",
            "Agentic threat activity doubles",
            "An AI-assisted flaw in a kettle",
            "How AI powered crews work",
            "The price of LLMjacking",
            "Running Microsoft Perception",
        ):
            with self.subTest(title=title):
                self.assertIn("ai-security", ids(title))
        for title in ("An agentic future", "Perception of risk", "Said, assisted by"):
            with self.subTest(title=title):
                self.assertEqual(ids(title), ["general-security"])

    def test_the_fallback_is_used_when_nothing_matches(self):
        self.assertEqual(ids("A quiet week", fallback="defender-xdr"), ["defender-xdr"])


class OnArticles(unittest.TestCase):
    def test_names_a_product(self):
        self.assertTrue(names_a_product({"products": [product_tag("purview")]}))
        self.assertFalse(
            names_a_product({"products": [product_tag("general-security")]})
        )

    def test_add_product_goes_first_and_replaces_the_general_tag(self):
        article = {
            "products": [product_tag("general-security", 1)],
            "tags": ["General Security"],
        }
        add_product(article, "threat-intelligence")
        self.assertEqual(article["tags"], ["Threat Intelligence"])
        add_product(article, "ai-security")
        add_product(article, "ai-security")
        self.assertEqual(article["tags"], ["AI Security", "Threat Intelligence"])


class Products(unittest.TestCase):
    def test_the_page_knows_every_microsoft_product(self):
        # The page drops a tag whose id is not in its script.
        script = (support.ROOT / "js" / "app.js").read_text(encoding="utf-8")
        for product_id in FEED_PRODUCTS:
            with self.subTest(product=product_id):
                self.assertRegex(script, rf"""["']?\b{product_id}\b["']?\s*:""")

    def test_splunk_has_its_new_id_and_name(self):
        self.assertEqual(PRODUCTS["splunk"]["name"], "Splunk")
        self.assertNotIn("splunk-security", PRODUCTS)


if __name__ == "__main__":
    unittest.main()
