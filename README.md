# 🛡️ Security News

A vendor-agnostic public cybersecurity intelligence aggregator that collects security advisories, threat intelligence, research, and product security updates into a single fast, searchable feed.

Built for security engineers, defenders, cloud architects, SOC analysts, incident responders, and anyone tired of manually checking a dozen vendor security portals every day.

**🌐 Live site:** https://security.libredevops.org
**📡 RSS feed:** https://security.libredevops.org/data/feed.xml

---

## The page

* **Filters:** kind, publisher, product and a range of 24 hours to 90 days. Each choice shows how many items it gives. The address holds the view, so you can bookmark it or send it to someone.
* **Search:** titles, sources, the stored text and CVE ids.
* **New:** items that arrived since your last visit are marked, and counted in the tab's title.
* **Exploited and EPSS:** an item is marked when a CVE it names is in the CISA Known Exploited Vulnerabilities (KEV) catalogue, or has an EPSS score of 0.1 or more.
* **Details:** the text, the links and a table of the CVEs, with CISA's due dates and the other items that name them. **Copy hunting query** gives a Defender XDR advanced hunting query for those CVEs.
* **Known exploited:** what CISA added to the catalogue, by day.
* **Digest:** the items in view grouped by kind, to print or to copy as Markdown.
* **Feeds:** an RSS feed for everything, and one for each kind, publisher and product.
* **Saved items:** kept in your browser, also after they have left the list.
* **Keys:** press `?` for the list. They can be switched off.
* **Offline:** after one visit the page opens without a connection and gives the date of its copy.

It is plain HTML, CSS and JavaScript on GitHub Pages: no framework, no build step, no backend, no accounts, no cookies and no tracking. The feed job runs every six hours.

---

## Current Source Coverage

### Microsoft

#### Core Security

* Microsoft Security Blog
* Microsoft Security Response Center (MSRC)
* Microsoft Threat Intelligence

#### Defender Ecosystem

* Microsoft Defender XDR
* Microsoft Defender for Endpoint
* Microsoft Defender for Identity
* Microsoft Defender for Office 365
* Microsoft Defender for Cloud

#### Security Operations

* Microsoft Sentinel
* Azure Network Security
* Core Infrastructure & Security

#### AI / Governance

* Microsoft Security Copilot
* Microsoft Purview
* Microsoft AI Blog

---

### Cloud Vendors

* AWS Security Bulletins
* Google Cloud Security Bulletins

---

### Security Vendors

* Splunk Security Advisories

---

### Public Security Authorities

* CISA Advisories / KEV / Alerts
* UK NCSC Guidance / Alerts

---

## Architecture

```text
Public RSS / Atom / XML Feeds
            │
            ▼
Python Feed Aggregator
            │
            ▼
Validation / Parsing
            │
            ├── Normalisation
            ├── Categorisation
            ├── Deduplication
            ├── Retention Filtering
            ├── Feed Diff Analysis
            └── RSS Regeneration
            │
            ▼
Generated Outputs
    ├── data/feeds.json
    └── data/feed.xml
            │
            ▼
GitHub Actions CI/CD
            │
            ▼
GitHub Pages Deployment
            │
            ▼
Security-Hardened Static Frontend
(Vanilla JS + CSS + HTML + PWA)
```

---

## Security Design

Although this is a static public website, it has been deliberately hardened.

### Frontend protections

Implemented protections include:

* Strict Content Security Policy
* Referrer Policy
* safe DOM rendering (`createElement`, `textContent`)
* URL protocol allowlisting (`http` / `https`)
* bookmark validation
* defensive localStorage parsing
* product/category allowlisting
* service worker cache validation
* same-origin request enforcement
* safe offline fallback behaviour

### Feed protections

Feed ingestion includes:

* external feed validation
* malformed entry rejection
* feed sanitisation
* article truncation guards
* deduplication logic
* stale content expiry
* defensive XML generation

### Privacy

This project:

* does not require accounts
* does not use cookies
* does not track visitors
* does not store personal data
* does not require authentication

---

## Local Development

### Install dependencies

```bash
pip install -r scripts/requirements.txt
```

### Generate feed data

```bash
python scripts/fetch_feeds.py
```

This generates:

```text
data/feeds.json
data/feed.xml
```

### Run locally

```bash
python -m http.server 8000
```

Browse to:

```text
http://localhost:8000
```

### House style

[AI.md](AI.md) has the rules for wording, sources, the page's security and pull requests, for people as much as for assistants. `just prose` lists every break of the wording rules and `just test` fails on the hard ones (an em or en dash, a curly quote, an attribution such as `Microsoft says`). Without `just`: `node scripts/check-prose.mjs` and `node --test "scripts/tests/*.test.mjs"`. Both need Node and nothing else.

---

## Deployment

Deployment is automated through GitHub Actions.

### Schedule

Runs every 6 hours:

```cron
0 */6 * * *
```

### Pipeline flow

Each run:

1. Fetch public feeds
2. Validate and parse content
3. Categorise articles
4. Deduplicate overlapping entries
5. Remove stale content
6. Compare against previous state
7. Generate JSON + RSS output
8. Publish pipeline summary
9. Commit updated feed data
10. Deploy static site

---

## Technology Stack

### Backend

* Python 3.14
* feedparser
* defusedxml

### Frontend

* Vanilla JavaScript
* HTML5
* CSS3
* Progressive Web App (PWA)
* Service Workers

### Platform

* GitHub Actions
* GitHub Pages
* Custom domain + HTTPS

---

## Security Tooling

Recommended scanning:

### Python

```bash
bandit -r scripts
pip-audit
```

### Frontend

```bash
semgrep --config=auto .
```

---

## Roadmap

Potential future expansion:

### Vendors

* CrowdStrike
* Palo Alto Networks
* Cisco Talos
* Mandiant
* Elastic Security
* Tenable
* Qualys
* Rapid7

### Intelligence

* CVE enrichment
* CVSS scoring
* EPSS scoring
* exploit intelligence overlays
* vendor severity normalisation

### Features

* advanced filtering
* JSON API
* daily digest mode
* saved views
* notifications
* alert subscriptions

### Private Mode

Potential future support for authenticated feeds:

* Microsoft Message Center
* Microsoft Service Health
* tenant-specific advisory ingestion
* enterprise private feeds

---

## Inspiration / Attribution

Inspired by Ricardo Martins' excellent Azure feed aggregator:

https://azurefeed.news

The original concept evolved into a broader public cybersecurity intelligence platform.

---

## License

MIT
