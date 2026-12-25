# Security News

Security advisories, threat research, detections and product changes from Microsoft, Splunk, AWS, Google Cloud, CISA, the NCSC and nine research blogs, on one page, rebuilt every six hours. It is for anyone tired of checking a dozen vendor sites every day.

* **Page:** https://security.libredevops.org
* **RSS:** https://security.libredevops.org/data/feed.xml
* **RSS for one kind, publisher or product:** the files are listed in https://security.libredevops.org/data/feeds/index.json, for example `kind-advisory.xml`, `from-splunk.xml` and `product-sentinel.xml`

It is a static page on GitHub Pages. There is no backend, no account, no cookie and no tracking. What you save stays in your own browser.

## What is on it

| Kind | What it holds |
|---|---|
| Advisories | Vendor and government advisories, NCSC news that names a CVE, and the days CISA adds to its catalogue of known exploited vulnerabilities (KEV) |
| Threat research | Write-ups from Microsoft Threat Intelligence, Cisco Talos, Unit 42 and the other blogs in the table |
| Detections | Splunk analytic stories and security content releases |
| Product changes | What's new pages, advanced hunting schema changes, the Microsoft 365 roadmap, Message Center posts, Azure updates and Splunk Enterprise releases |
| Posts | Product team blogs, and the rest of the NCSC's news, blogs and guidance |

Every CVE id an item names is looked up in the KEV catalogue and in that day's EPSS scores.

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

## Sources

`At most` is how many items a source can have on the page, and `Days` is how long one stays.

<!-- sources:start -->
| Source | Id | Filter | Kind | Days | At most | Terms |
|---|---|---|---|---|---|---|
| [Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/) | `mssecurity` | Microsoft | Posts | 30 | 60 | [Microsoft Terms of Use: personal, non-commercial use](https://www.microsoft.com/en-us/legal/terms-of-use) |
| [Microsoft Security Response Center](https://msrc.microsoft.com/update-guide) | `msrc` | Microsoft | Advisories | 30 | 20 | [Microsoft Terms of Use: personal, non-commercial use](https://www.microsoft.com/en-us/legal/terms-of-use) |
| [Microsoft Sentinel](https://techcommunity.microsoft.com/category/microsoft-security/blog/microsoftsentinelblog) | `sentinel` | Microsoft | Posts | 30 | 25 | [Microsoft Terms of Use: personal, non-commercial use](https://www.microsoft.com/en-us/legal/terms-of-use) |
| [Microsoft Defender Blog](https://techcommunity.microsoft.com/category/microsoft-security/blog/microsoftthreatprotectionblog) | `defender_xdr` | Microsoft | Posts | 30 | 25 | [Microsoft Terms of Use: personal, non-commercial use](https://www.microsoft.com/en-us/legal/terms-of-use) |
| [Microsoft Defender for Cloud](https://techcommunity.microsoft.com/category/microsoft-security/blog/microsoftdefendercloudblog) | `defender_cloud` | Microsoft | Posts | 30 | 25 | [Microsoft Terms of Use: personal, non-commercial use](https://www.microsoft.com/en-us/legal/terms-of-use) |
| [Microsoft Entra Blog](https://techcommunity.microsoft.com/category/microsoft-security/blog/microsoft-entra-blog) | `entra_blog` | Microsoft | Posts | 30 | 25 | [Microsoft Terms of Use: personal, non-commercial use](https://www.microsoft.com/en-us/legal/terms-of-use) |
| [Microsoft Security Exposure Management Blog](https://techcommunity.microsoft.com/category/microsoft-security/blog/SecurityExposureManagement) | `exposure_management` | Microsoft | Posts | 30 | 25 | [Microsoft Terms of Use: personal, non-commercial use](https://www.microsoft.com/en-us/legal/terms-of-use) |
| [Microsoft Security Copilot](https://techcommunity.microsoft.com/category/microsoft-security/blog/SecurityCopilotBlog) | `security_copilot` | Microsoft | Posts | 30 | 25 | [Microsoft Terms of Use: personal, non-commercial use](https://www.microsoft.com/en-us/legal/terms-of-use) |
| [Microsoft Purview](https://techcommunity.microsoft.com/category/microsoft-security/blog/microsoft-purview-blog) | `purview` | Microsoft | Posts | 30 | 25 | [Microsoft Terms of Use: personal, non-commercial use](https://www.microsoft.com/en-us/legal/terms-of-use) |
| [Microsoft Security Community Blog](https://techcommunity.microsoft.com/category/microsoft-security/blog/microsoft-security-blog) | `security_community` | Microsoft | Posts | 30 | 25 | [Microsoft Terms of Use: personal, non-commercial use](https://www.microsoft.com/en-us/legal/terms-of-use) |
| [Core Infrastructure & Security](https://techcommunity.microsoft.com/category/microsoft-security/blog/coreinfrastructureandsecurityblog) | `core_infra_security` | Microsoft | Posts | 30 | 25 | [Microsoft Terms of Use: personal, non-commercial use](https://www.microsoft.com/en-us/legal/terms-of-use) |
| [Azure Network Security](https://techcommunity.microsoft.com/category/microsoft-security/blog/azurenetworksecurityblog) | `network_security` | Microsoft | Posts | 30 | 25 | [Microsoft Terms of Use: personal, non-commercial use](https://www.microsoft.com/en-us/legal/terms-of-use) |
| [Microsoft 365 Roadmap](https://www.microsoft.com/en-us/microsoft-365/roadmap) | `m365_roadmap` | Microsoft | Product changes | 30 | 30 | [Microsoft Terms of Use: personal, non-commercial use](https://www.microsoft.com/en-us/legal/terms-of-use) |
| [Azure Service Updates](https://azure.microsoft.com/en-us/updates) | `azure_updates` | Microsoft | Product changes | 30 | 25 | [Microsoft Terms of Use: personal, non-commercial use](https://www.microsoft.com/en-us/legal/terms-of-use) |
| [Microsoft 365 Message Center](https://admin.microsoft.com/#/MessageCenter) | `message_center` | Microsoft | Product changes | 30 | 40 | [Microsoft Terms of Use: personal, non-commercial use](https://www.microsoft.com/en-us/legal/terms-of-use) |
| [Defender XDR what's new](https://learn.microsoft.com/en-us/defender-xdr/whats-new) | `learn_whats_new_defender_xdr` | Microsoft | Product changes | 60 | 2 | [Microsoft Learn terms of use: a count and a link, no text](https://learn.microsoft.com/en-us/legal/termsofuse) |
| [Sentinel what's new](https://learn.microsoft.com/en-us/azure/sentinel/whats-new) | `learn_whats_new_sentinel` | Microsoft | Product changes | 60 | 2 | [Microsoft Learn terms of use: a count and a link, no text](https://learn.microsoft.com/en-us/legal/termsofuse) |
| [Defender for Endpoint what's new](https://learn.microsoft.com/en-us/defender-endpoint/whats-new-in-microsoft-defender-endpoint) | `learn_whats_new_defender_endpoint` | Microsoft | Product changes | 60 | 2 | [Microsoft Learn terms of use: a count and a link, no text](https://learn.microsoft.com/en-us/legal/termsofuse) |
| [Defender for Office 365 what's new](https://learn.microsoft.com/en-us/defender-office-365/defender-for-office-365-whats-new) | `learn_whats_new_defender_office` | Microsoft | Product changes | 60 | 2 | [Microsoft Learn terms of use: a count and a link, no text](https://learn.microsoft.com/en-us/legal/termsofuse) |
| [Defender for Identity what's new](https://learn.microsoft.com/en-us/defender-for-identity/whats-new) | `learn_whats_new_defender_identity` | Microsoft | Product changes | 60 | 2 | [Microsoft Learn terms of use: a count and a link, no text](https://learn.microsoft.com/en-us/legal/termsofuse) |
| [Defender for Cloud Apps what's new](https://learn.microsoft.com/en-us/defender-cloud-apps/release-notes) | `learn_whats_new_defender_cloud_apps` | Microsoft | Product changes | 60 | 2 | [Microsoft Learn terms of use: a count and a link, no text](https://learn.microsoft.com/en-us/legal/termsofuse) |
| [Defender for Cloud what's new](https://learn.microsoft.com/en-us/azure/defender-for-cloud/release-notes) | `learn_whats_new_defender_cloud` | Microsoft | Product changes | 60 | 2 | [Microsoft Learn terms of use: a count and a link, no text](https://learn.microsoft.com/en-us/legal/termsofuse) |
| [Entra what's new](https://learn.microsoft.com/en-us/entra/fundamentals/whats-new) | `learn_whats_new_entra` | Microsoft | Product changes | 60 | 2 | [Microsoft Learn terms of use: a count and a link, no text](https://learn.microsoft.com/en-us/legal/termsofuse) |
| [Exposure Management what's new](https://learn.microsoft.com/en-us/security-exposure-management/whats-new) | `learn_whats_new_exposure_management` | Microsoft | Product changes | 60 | 2 | [Microsoft Learn terms of use: a count and a link, no text](https://learn.microsoft.com/en-us/legal/termsofuse) |
| [Security Copilot what's new](https://learn.microsoft.com/en-us/copilot/security/whats-new-copilot-security) | `learn_whats_new_security_copilot` | Microsoft | Product changes | 60 | 2 | [Microsoft Learn terms of use: a count and a link, no text](https://learn.microsoft.com/en-us/legal/termsofuse) |
| [XDRInternals schema changes](https://xdrinternals.com/schema/changes/) | `xdr_schema_changes` | Microsoft | Product changes | 30 | 25 | [Offered for download by the site, no licence given](https://xdrinternals.com/sources/) |
| [Splunk security advisories](https://advisory.splunk.com/) | `splunk_security` | Splunk | Advisories | 90 | 30 | [Splunk website terms: no robots. Its FAQ invites RSS readers](https://www.splunk.com/en_us/legal/terms/terms-of-use.html) |
| [Splunk analytic stories](https://research.splunk.com/stories/) | `splunk_stories` | Splunk | Detections | 90 | 20 | [Apache 2.0](https://github.com/splunk/security_content/blob/develop/LICENSE) |
| [Splunk security content releases](https://github.com/splunk/security_content/releases) | `splunk_escu` | Splunk | Detections | 90 | 5 | [Apache 2.0](https://github.com/splunk/security_content/blob/develop/LICENSE) |
| [Splunk Enterprise releases (endoflife.date)](https://endoflife.date/splunk) | `splunk_enterprise` | Splunk | Product changes | 30 | 25 | [MIT](https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE) |
| [CISA KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | `cisa_kev` | CISA | Advisories | 30 | 30 | [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt) |
| [CISA Cybersecurity Advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) | `cisa_security` | CISA | Advisories | 30 | 20 | [TLP:CLEAR, subject to copyright](https://www.cisa.gov/notification) |
| [NCSC Security Feed](https://www.ncsc.gov.uk/) | `ncsc_security` | NCSC | Posts | 30 | 15 | [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/) |
| [AWS Security Bulletins](https://aws.amazon.com/security/security-bulletins/) | `aws_security` | AWS | Advisories | 30 | 10 | [AWS Site Terms: personal use, no robots. AWS links this feed](https://aws.amazon.com/terms/) |
| [Google Cloud Security Bulletins](https://docs.cloud.google.com/support/bulletins) | `gcp_security` | Google Cloud | Advisories | 30 | 10 | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| [Cisco Talos](https://blog.talosintelligence.com/) | `cisco_talos` | Research blogs | Threat research | 90 | 10 | [Copyright Cisco, no terms for the feed](https://blog.talosintelligence.com/) |
| [Unit 42](https://unit42.paloaltonetworks.com/) | `unit42` | Research blogs | Threat research | 90 | 5 | [Palo Alto Networks Terms of Use: personal use, no republishing, feeds not mentioned](https://www.paloaltonetworks.com/legal-notices/terms-of-use) |
| [Google Threat Intelligence](https://cloud.google.com/blog/topics/threat-intelligence) | `google_threat_intel` | Research blogs | Threat research | 90 | 5 | [Google Terms of Service, automated reading as robots.txt allows](https://policies.google.com/terms) |
| [The DFIR Report](https://thedfirreport.com/) | `dfir_report` | Research blogs | Threat research | 90 | 5 | [Copyright The DFIR Report, no terms for the feed](https://thedfirreport.com/) |
| [Volexity](https://www.volexity.com/blog/) | `volexity` | Research blogs | Threat research | 90 | 5 | [Copyright Volexity, no terms for the feed](https://www.volexity.com/) |
| [watchTowr Labs](https://labs.watchtowr.com/) | `watchtowr_labs` | Research blogs | Threat research | 90 | 5 | [Copyright watchTowr, open to automated reading and published to be cited](https://labs.watchtowr.com/robots.txt) |
| [dirkjanm.io](https://dirkjanm.io/) | `dirkjanm` | Research blogs | Threat research | 90 | 5 | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| [Cloudbrothers](https://cloudbrothers.info/en/) | `cloudbrothers` | Research blogs | Threat research | 90 | 5 | [Copyright Fabian Bader, copies for private use only, feeds not mentioned](https://cloudbrothers.info/en/impressum/) |
| [DoublePulsar](https://doublepulsar.com/) | `doublepulsar` | Research blogs | Threat research | 90 | 5 | [Hosted on Medium: robots.txt leaves the feed open, Medium's licence not read](https://doublepulsar.com/robots.txt) |
<!-- sources:end -->

The Message Center is the only source that needs a sign-in. It holds the service announcements of one tenant, and [terraform/](terraform/README.md) sets up the identity that reads them.

HashiCorp's bulletins and SpecterOps are not on the list. HashiCorp's forum tells automated readers to stay off that feed, and SpecterOps does not allow them on its site.

## How it works

`.github/workflows/fetch-feeds.yml` runs at 00:00, 06:00, 12:00 and 18:00 UTC. It tests the pipeline, runs it, commits `data/feeds.json` and `data/feed.xml` to `master` and deploys the site. Nothing deploys on a push.

The pipeline is Python 3.14, and feedparser is the only package it imports. The code is in `scripts/newsfeed/`.

* A source that fails keeps the items it had, and the run carries a warning with the reason.
* When fewer than half the sources answer, nothing is written and the site stays as it was.
* An entry with no date is dropped. The page never makes one up. An entry dated more than a day ahead is dropped too, or it would sit at the top until that day.
* `feeds.json` has a budget of 90,000 bytes compressed, because every visit downloads it. Over that, the stored texts are cut shorter.

Everything from a feed is stored as plain text and shown as plain text, and every link has to be `https`. [SECURITY.md](SECURITY.md) says how to report a hole in that.

## Run it yourself

You need [uv](https://docs.astral.sh/uv/), and Node for the page's own tests. From the root of the repository:

```bash
# The tests. They use no network.
uv run --no-project --python 3.14 --with-requirements scripts/requirements.txt python -m unittest discover -s tests
node --test "scripts/tests/*.test.mjs"

# The pipeline, into a scratch folder.
export AZURE_CONFIG_DIR="$(mktemp -d)"
unset MESSAGE_CENTER_ACCESS_TOKEN
uv run --no-project --python 3.14 --with-requirements scripts/requirements.txt python scripts/fetch_feeds.py --out /tmp/security-news

# The page, at http://localhost:8000
python3 -m http.server 8000
```

Do not skip the two `AZURE_CONFIG_DIR` and `MESSAGE_CENTER_ACCESS_TOKEN` lines. Without them the Message Center source borrows your Azure CLI login and reads your tenant's announcements.

Splunk's content releases come from GitHub's API, which allows 60 requests an hour from one address. When `splunk_escu` answers `HTTP 403`, wait, or set `GITHUB_TOKEN`. The pipeline sends that token to `api.github.com` and nowhere else.

These options help while you work on a source:

* `--only splunk_stories,msrc` reads those sources and no others.
* `--dry-run` prints every item and writes nothing.
* `--previous FILE` names the `feeds.json` of the last run, which decides what counts as new.
* `--list-sources` prints the table above.

With [just](https://just.systems) and PowerShell it is `just test`, `just test-py`, `just feeds-local` and `just serve`.

## Add a source

1. Fetch the feed today and check that items come back. A Tech Community board that no longer exists still answers HTTP 200, with a channel called "Resource Not Found".
2. Read the site's terms and its `robots.txt`. If they forbid automated reading, stop there.
3. Add one `Source(...)` entry to the right file in `scripts/newsfeed/sources/`. A plain RSS or Atom feed needs nothing else. Leave `body` off unless the licence lets the page store the text.
4. Add a test with a feed you wrote yourself. Never commit a copy of theirs.
5. Run `--list-sources` and paste the table in here. A test fails when the two differ.

[AI.md](AI.md) has the rest of the house rules, for people as much as for assistants.

## Credits

* **Exploited marks:** the [CISA Known Exploited Vulnerabilities catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt). CISA does not endorse this site.
* **EPSS scores:** the [Exploit Prediction Scoring System](https://www.first.org/epss/), maintained by the EPSS Special Interest Group at FIRST. The scores are generated by Empirical Security.
* **NCSC:** contains public sector information licensed under the [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/).
* **Google Cloud bulletins:** portions of the page are modifications based on work [created and shared by Google](https://docs.cloud.google.com/support/bulletins) and used according to terms described in the [Creative Commons 4.0 Attribution License](https://creativecommons.org/licenses/by/4.0/). The titles and texts are shortened.
* **Splunk analytic stories and content releases:** [splunk/security_content](https://github.com/splunk/security_content), [Apache 2.0](https://github.com/splunk/security_content/blob/develop/LICENSE), shortened.
* **dirkjanm.io:** Dirk-jan Mollema, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), shortened.
* **Schema changes:** [XDRInternals](https://xdrinternals.com/sources/), a community site by Fabian Bader.
* **Splunk Enterprise dates:** [endoflife.date](https://endoflife.date/splunk), copyright 2020 endoflife.date contributors, [MIT](https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE).

The page was inspired by Ricardo Martins' Azure feed page, https://azurefeed.news.

## Licence

The code is [MIT](LICENSE). The news belongs to the people who wrote it, on the terms in the table.
