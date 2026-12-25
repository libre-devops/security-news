"""Product tags: from the source when it has one, else from Microsoft product names in the text."""

import re
from typing import Any

GENERAL = "general-security"

# A tag given by the source outranks any score the text can earn.
SOURCE_SCORE = 10

# Every tag an article can carry. The page drops an id it does not know, so a new one also goes
# in js/app.js. A product with no patterns is only ever given by a source: a post that mentions
# AWS or CISA in passing is not an AWS or CISA item.
PRODUCTS: dict[str, dict[str, Any]] = {
    "defender-xdr": {
        "name": "Microsoft Defender XDR",
        "weight_threshold": 4,
        "patterns": [
            (r"\bmicrosoft defender xdr\b", 6),
            (r"\bdefender xdr\b", 5),
        ],
    },
    "defender-endpoint": {
        "name": "Microsoft Defender for Endpoint",
        "weight_threshold": 4,
        "patterns": [
            (r"\bmicrosoft defender for endpoint\b", 6),
            (r"\bdefender for endpoint\b", 5),
            (r"\bmde\b", 3),
        ],
    },
    "defender-identity": {
        "name": "Microsoft Defender for Identity",
        "weight_threshold": 4,
        "patterns": [
            (r"\bmicrosoft defender for identity\b", 6),
            (r"\bdefender for identity\b", 5),
            (r"\bmdi\b", 3),
        ],
    },
    "defender-cloud-apps": {
        "name": "Microsoft Defender for Cloud Apps",
        "weight_threshold": 4,
        "patterns": [
            (r"\bmicrosoft defender for cloud apps\b", 6),
            (r"\bdefender for cloud apps\b", 5),
            (r"\bmdca\b", 3),
        ],
    },
    "defender-office": {
        "name": "Microsoft Defender for Office 365",
        "weight_threshold": 4,
        "patterns": [
            (r"\bmicrosoft defender for office 365\b", 6),
            (r"\bdefender for office 365\b", 5),
        ],
    },
    "defender-cloud": {
        "name": "Microsoft Defender for Cloud",
        "weight_threshold": 4,
        "patterns": [
            # Defender for Cloud Apps is another product whose name starts the same way.
            (r"\bmicrosoft defender for cloud\b(?! apps)", 6),
            (r"\bdefender for cloud\b(?! apps)", 5),
        ],
    },
    "sentinel": {
        "name": "Microsoft Sentinel",
        "weight_threshold": 4,
        "patterns": [
            (r"\bmicrosoft sentinel\b", 6),
            (r"\bsentinel\b", 4),
        ],
    },
    "security-copilot": {
        "name": "Microsoft Security Copilot",
        "weight_threshold": 4,
        "patterns": [
            (r"\bmicrosoft security copilot\b", 6),
            (r"\bsecurity copilot\b", 5),
        ],
    },
    "purview": {
        "name": "Microsoft Purview",
        "weight_threshold": 3,
        "patterns": [
            (r"\bmicrosoft purview\b", 6),
            (r"\bpurview\b", 5),
        ],
    },
    "entra": {
        "name": "Microsoft Entra",
        "weight_threshold": 4,
        "patterns": [
            (r"\bmicrosoft entra\b", 6),
            (r"\bentra\b", 4),
        ],
    },
    "intune": {
        "name": "Microsoft Intune",
        "weight_threshold": 4,
        "patterns": [
            (r"\bmicrosoft intune\b", 6),
            (r"\bintune\b", 5),
        ],
    },
    "exposure-management": {
        "name": "Microsoft Security Exposure Management",
        "weight_threshold": 4,
        # Never the last two words alone: every vendor sells exposure management.
        "patterns": [
            (r"\bmicrosoft security exposure management\b", 6),
            (r"\bsecurity exposure management\b", 5),
        ],
    },
    "threat-intelligence": {
        "name": "Threat Intelligence",
        "weight_threshold": 3,
        "patterns": [
            (r"\bthreat intelligence\b", 5),
            (r"\bmalware\b", 3),
            (r"\bransomware\b", 3),
            # With its number, or "sudo apt update" counts as an espionage group.
            (r"\bapt[- ]?\d{1,3}\b", 3),
            (r"\bthreat actors?\b", 3),
            (r"\bcampaign\b", 2),
        ],
    },
    "ai-security": {
        "name": "AI Security",
        "weight_threshold": 3,
        "patterns": [
            (r"\bai security\b", 5),
            (r"\bllm security\b", 4),
            (r"\bprompt injection\b", 4),
            (r"\bmodel poisoning\b", 4),
            (r"\bagentic (?:ai|offensive|attacks?|swarm|threat activity)\b", 4),
            (r"\bai[- ](?:powered|assisted|enabled|driven)\b", 4),
            (r"\bllmjacking\b", 4),
            (r"\bmicrosoft perception\b", 4),
            (r"\bagentic\b", 2),
        ],
    },
    "azure-network-security": {
        "name": "Azure Network Security",
        "weight_threshold": 0,
        "patterns": [],
    },
    "splunk": {"name": "Splunk", "weight_threshold": 0, "patterns": []},
    "aws-security": {"name": "AWS Security", "weight_threshold": 0, "patterns": []},
    "gcp-security": {
        "name": "Google Cloud Security",
        "weight_threshold": 0,
        "patterns": [],
    },
    "hashicorp": {"name": "HashiCorp", "weight_threshold": 0, "patterns": []},
    "cisa-advisories": {
        "name": "CISA Advisories",
        "weight_threshold": 0,
        "patterns": [],
    },
    "ncsc-guidance": {"name": "NCSC Guidance", "weight_threshold": 0, "patterns": []},
    "message-center": {
        "name": "Microsoft Message Center",
        "weight_threshold": 0,
        "patterns": [],
    },
    GENERAL: {"name": "General Security", "weight_threshold": 0, "patterns": []},
}


def product_tag(product_id: str, score: int = SOURCE_SCORE) -> dict[str, Any]:
    """One entry of an article's products list."""
    return {"id": product_id, "name": PRODUCTS[product_id]["name"], "score": score}


def weighted_match(text: str, patterns: list[tuple[str, int]]) -> int:
    """The weights of every pattern the text matches, added up."""
    return sum(
        weight
        for pattern, weight in patterns
        if re.search(pattern, text, re.IGNORECASE)
    )


def classify_products(
    title: str, text: str, fallback: str = GENERAL
) -> list[dict[str, Any]]:
    """The products a title and its text name, strongest first, or the fallback when none."""
    words = f"{title} {text}"
    matches = []
    for product_id, product in PRODUCTS.items():
        score = weighted_match(words, product["patterns"])
        if score and score >= product["weight_threshold"]:
            matches.append(product_tag(product_id, score))
    matches.sort(key=lambda match: (-match["score"], match["name"]))
    return matches or [product_tag(fallback, 1)]


def names_a_product(article: dict[str, Any]) -> bool:
    """False for an article that only carries the general tag."""
    return any(product["id"] != GENERAL for product in article["products"])


def add_product(article: dict[str, Any], product_id: str) -> None:
    """Put a product first on an article that is already built, and drop the general tag."""
    others = [p for p in article["products"] if p["id"] not in (product_id, GENERAL)]
    article["products"] = [product_tag(product_id), *others]
    article["tags"] = [product["name"] for product in article["products"]]
