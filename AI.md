# Instructions for AI coding assistants

This file is for Claude Code, GitHub Copilot, OpenAI Codex and any other assistant working in
this repository. `CLAUDE.md` imports it.

## What this is

The source of [security.libredevops.org](https://security.libredevops.org): Craig Thacker's
security news page, published as Libre DevOps. One static page (`index.html`, `js/app.js`,
`css/styles.css`, a service worker in `sw.js`) over `data/feeds.json`, which
`scripts/fetch_feeds.py` builds from public vendor and government feeds and, for the Microsoft
365 Message Center, from Microsoft Graph. No framework, no build step, no npm packages.

`.github/workflows/fetch-feeds.yml` runs every six hours and on manual dispatch. It rebuilds
the data, commits it to `master` and deploys to GitHub Pages. Nothing deploys on push: a
merged change goes live at the next run of that workflow.

## Working here

- `just test` runs the tests (`node --test "scripts/tests/*.test.mjs"`). `just prose` prints
  every break of the wording rules below (`node scripts/check-prose.mjs`). Both need Node and
  nothing else. CI runs the tests on every pull request.
- The justfile needs PowerShell (`pwsh`), and `uv` for the Python. `just py-check` checks
  the feed script, `just serve` serves the page at `http://localhost:8000`.
- To run the feed script, use `just feeds-dry`: it writes into a scratch folder and deletes
  it. `just feeds` rewrites `data/` in place. Leave `data/feeds.json` and `data/feed.xml` out
  of a pull request, the workflow commits them.
- The script takes a Graph token from `MESSAGE_CENTER_ACCESS_TOKEN`, then from GitHub's OIDC
  token in Actions, then from the Azure CLI. To run it without touching a tenant, leave that
  variable unset and set `AZURE_CONFIG_DIR` to an empty folder
  (`AZURE_CONFIG_DIR="$(mktemp -d)" just feeds-dry`). The Azure CLI then finds no login, and
  the script skips the Message Center and builds from the public feeds.

## Adding or changing a source

- A source is a `Source(...)` entry in `SOURCES` in `scripts/fetch_feeds.py`. List it under
  "Current Source Coverage" in the README in the same pull request.
- Add one only after you have fetched its feed today and seen items come back, and read its
  licence or terms of use: the page republishes titles, summaries and post bodies. Link both
  in the pull request.
- A dead feed does not fail the run. A retired Tech Community board answers HTTP 200 with a
  channel named "Resource Not Found" and no items. So a source that prints
  `Feed contains 0 raw entries` in the run summary is a fault to look into.
- The category buttons come from `PRODUCTS` in the script. A new product id also needs a
  colour in `productColors` in `js/app.js`: the page drops an id it does not know.
- The Message Center is the only source that needs credentials. Its identity is the Terraform
  in `terraform/`, and that folder's README explains it.

## The page's security rules

The page shows text that other people wrote. These rules keep that text from running as code.

- The script stores feed text as plain text (`clean_html` strips the markup), and the page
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
- What the README says about the site is read from the code: `SOURCES`, the `cron` line,
  `MAX_ARTICLE_AGE_DAYS`.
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
- `sw.js` has two caches. The name of the page's cache keeps the form `securitynews-v...`: the
  deploy replaces it with the commit hash and stops if it cannot find it. `securitynews-data`
  holds the last list and stays through a deploy, or a reader offline would lose it.
- `frame-ancestors` does nothing in a `<meta>` policy. Browsers ignore it there and log an
  error.
