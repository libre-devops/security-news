# Instructions for AI coding assistants

This file is for Claude Code, GitHub Copilot, OpenAI Codex and any other assistant working in
this repository. `CLAUDE.md` imports it.

## What this is

The source of [security.libredevops.org](https://security.libredevops.org): Craig Thacker's
security news page, published as Libre DevOps. One static page (`index.html`, `js/app.js`,
`css/styles.css`, a service worker in `sw.js`) over `data/feeds.json`, which a Python pipeline
builds from public vendor and government feeds and, for the Microsoft 365 Message Center, from
Microsoft Graph. No framework, no build step, no npm packages.

The pipeline is `scripts/newsfeed/`, started by `scripts/fetch_feeds.py`. A module does one job:
`sources/` has the source list and any code one family of sources needs, `feeds.py` reads RSS and
Atom, `classify.py` gives product tags, `enrich.py` adds CVE ids, the KEV and EPSS tables and
`first_seen`, `outputs.py` writes the files, and `pipeline.py` runs it all.

`.github/workflows/fetch-feeds.yml` runs every six hours and on manual dispatch. It rebuilds
the data, commits it to `master` and deploys to GitHub Pages. Nothing deploys on push: a
merged change goes live at the next run of that workflow.

## Working here

- `just test` runs the page's tests (`node --test "scripts/tests/*.test.mjs"`). `just prose`
  prints every break of the wording rules below (`node scripts/check-prose.mjs`). Both need Node
  and nothing else. `just test-py` runs the pipeline's tests. CI runs both sets on every pull
  request, and the feed job runs the pipeline's before each run.
- The justfile needs PowerShell (`pwsh`), and `uv` for the Python. `just py-fmt` formats the
  Python, `just py-check` checks that it is formatted, `just serve` serves the page at
  `http://localhost:8000`. The README has the commands without `just`.
- To run the pipeline, use `just feeds-local`: it reads the public feeds, prints every item and
  writes nothing. It takes the script's options, such as `--only msrc --dry-run` or
  `--out <folder>`. It cannot reach a tenant.
- `just feeds` and `just feeds-dry` can. The script takes a Graph token from
  `MESSAGE_CENTER_ACCESS_TOKEN`, then from GitHub's OIDC token in Actions, then from the Azure
  CLI, and reads the Message Center of whatever tenant it gets. Do not run them unless the person
  asks. To run the script by hand, unset that variable and set `AZURE_CONFIG_DIR` to an empty
  folder: the Message Center is then skipped.
- `just feeds` rewrites `data/` in place. Leave `data/feeds.json` and `data/feed.xml` out of a
  pull request, the workflow commits them. `data/feeds/` has a feed for each kind, publisher and
  product: it is made and deployed by every run, and never committed.

## Adding or changing a source

- A source is one `Source(...)` entry in a file in `scripts/newsfeed/sources/`. `model.py` says
  what each field means. Then put the output of `scripts/fetch_feeds.py --list-sources` in the
  README's table: a test fails when they differ.
- Add one only after you have fetched its feed today and seen items come back, and read its
  terms and its `robots.txt`: the page republishes titles and summaries. Link them in the pull
  request. `body=True` stores the text of a post, so it needs a licence that allows that.
- An id is never used again for another feed. Saved data still holds items under it.
- A feed that needs more than the default gets a handler,
  `handler(source, fetched, ctx) -> list[Article]`, in the same file. Download only with
  `ctx.fetch`. Never invent a date: drop the entry and count it with `ctx.drop`.
- Test it on a feed you wrote yourself, in `tests/fixtures/`. Never commit a copy of a vendor's.
- Every run prints a table of the sources. `empty` and `error` are faults to look into. `empty` is
  how a retired Tech Community board shows: it answers HTTP 200 with a channel named "Resource
  Not Found". A source that is `ok` with 0 items is only quiet.
- `feeds.json` is what every visit downloads. `MAX_WIRE_BYTES` in `outputs.py` is its budget,
  and the stored texts are cut until it fits. The run prints the size.
- Product tags come from `PRODUCTS` in `classify.py`. A new product id also needs a place in
  `js/app.js`: the page drops an id it does not know.
- The Message Center is the only source that needs credentials. Its identity is the Terraform
  in `terraform/`, and that folder's README explains it. `splunk_escu` reads GitHub's API, and
  `GITHUB_TOKEN` only raises its limit.
- A feed is text from a stranger, up to 10 MB of it, and Python cannot stop a regular expression
  once it runs. Never write one that looks for an end from every start: use `cut_elements`, or
  search a part of fixed length, and time it on 200,000 characters of its opening mark, as
  the `Speed` tests do. A run that is stuck stops itself after ten minutes and prints where.

## The page's security rules

The page shows text that other people wrote. These rules keep that text from running as code.

- The pipeline stores feed text as plain text (`clean_html` strips the markup), and the page
  writes it only through `textContent`. Never put HTML in `feeds.json`.
- Every URL from the feed goes through `isSafeUrl` (http and https only) before it becomes a
  link, and an article whose link fails is dropped. A kind, a publisher or a product counts only
  when it is in `LABELS` in `js/app.js`, because it reaches an attribute and the address.
- The Content Security Policy is a `<meta>` tag in `index.html`, because GitHub Pages sends
  no custom headers. It allows same-origin requests only (`default-src 'self'`,
  `connect-src 'self'`): no CDN, no remote script, font, image or analytics. With
  `style-src 'self'` there is no `style` attribute and no `<style>` block in the HTML.
- The policy also turns on trusted types, so the browser refuses any string given to
  `innerHTML`, an empty one included. `replaceChildren()` clears a container.
- One inline script is allowed by its sha256 hash. It sets the theme before the first paint and
  starts the download of the data. `js/app.js` loads with subresource integrity. The deploy step
  "Patch sw.js cache version, index.html SRI and CSP hashes" rewrites every `integrity`
  attribute with the hash of `js/app.js`, and every `'sha256-...'` with the hash of the first
  inline `<script>`. A second inline script, or a second script with SRI, gets the wrong hash
  and breaks the deployed page unless that step changes in the same pull request. The inline
  script stays on one line: the step reads it with a line-based `grep`.
- A new static file goes in `STATIC_ASSETS` in `sw.js` (the worker's precache list) and in
  the "Stage site for deploy" step of the workflow. That step copies the files it names and
  the `css`, `js`, `data` and `icons` folders. Anything else is not published.

## Words

Craig's voice is direct, plain and practical. The page has few words of its own, so most of
this applies to the README, comments, messages and pull requests.

- UK English: colour, organisation, behaviour, centre, analyse, catalogue, licence as a noun
  and license as a verb, -ise. Dates as 25 December 2026. A vendor's own spelling of its
  product, feature, command or API stays as the vendor writes it (Message Center, Defender
  for Office 365, `Authorization`).
- Never an em dash or an en dash, in any file: prose, code comments, commit messages. Use a
  comma, a colon, brackets or a plain hyphen. Straight quotes. Three full stops, not the
  single character.
- Never an attribution: no "Learn says", "According to Microsoft", "Microsoft says" or "the
  docs say". State the fact and link the source.
- Say one true thing per sentence, in the words an engineer would use to a colleague. Shorter
  wins. No sales words: robust, seamless, comprehensive, powerful, production-grade,
  battle-tested, cutting-edge, leverage, streamline, empower, ecosystem.
- No contrast for rhythm ("X rather than Y", "not just X but Y") unless the reader is
  choosing between X and Y. No lists of three for the sound of it. No closing aphorism.
- Never invent anything about Craig: no experience, employer, opinion, date or number he has
  not given. Ask.

`scripts/check-prose.mjs` holds the lists the check uses. A vendor term it flags goes in
`VENDOR_TERMS` there, in the same pull request.

## Words on screen

Buttons, labels, filters, empty states and messages are written as an engineering team writes
them. A label is a short noun in sentence case (Kind, Range, Publisher). A button is a verb
(Print, Close, Copy link). Use the vendor's own terms. A message says what happened and then
what to do. No conversational filler, and no explaining the obvious.

## Facts

- A source, a product name or a feed address is checked at the vendor's own site on the day
  it is written. Your training data is older than the product: it is not a source. Link what
  you checked.
- What the README says about the site is read from the code: `--list-sources`, the `cron` line,
  the budget in `outputs.py`.
- The Message Center source publishes one tenant's service announcements. Nothing else from a
  tenant, a subscription or an employer goes in a page, a test, a log or a picture, and test
  data is made up.

## Commits and pull requests

- Do not commit, push or merge until the person asks. Use their own git identity and signing
  key, and a plain message.
- No AI attribution anywhere: no `Co-Authored-By`, no "Generated with" line, no session link,
  in a commit, a pull request, a comment or a page.
- Every change is a branch and a pull request to `master`, squash-merged. The title is a
  conventional commit (`feat: ...`, `fix: ...`, `docs: ...`, `ci: ...`): it becomes the commit.
  The body says what changed and how it was checked, with screenshots for anything visible.
- Do not merge with a red build. Never force-push `master`: the feed job pushes to it every
  six hours.

## Pitfalls already met

- The `integrity` hash in `index.html` goes stale with any edit to `js/app.js`. The browser then
  refuses the script and the page stays on its grey rows. A test fails until the new hash is in:
  `openssl dgst -sha384 -binary js/app.js | openssl base64 -A`.
- `node --test scripts/tests/` fails on Node 24 with "Cannot find module": it takes a folder
  for a file. Pass the glob, in quotes.
- `python -m unittest tests.test_feeds` fails with "No module named 'support'". To run one file
  of tests, add `-p`: `python -m unittest discover -s tests -p "test_feeds.py"`.
- `sw.js` has two caches. The name of the page's cache keeps the form `securitynews-v...`: the
  deploy replaces it with the commit hash and stops if it cannot find it. `securitynews-data`
  holds the last list and stays through a deploy, or a reader offline would lose it.
- `frame-ancestors` does nothing in a `<meta>` policy. Browsers ignore it there and log an
  error.
