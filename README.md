# AI Search Visibility Auditor

**Find out whether a website can be found on Google and in AI assistants like ChatGPT, Perplexity and Claude, and exactly what to fix if it can't.**

![Results for five example websites, each with a search score, an AI-search score and its top issues](docs/overview.png)

## What it does, in plain words

- **Paste in a list of websites.** Each one gets two scores out of 100: one for Google, one for AI search.
- **Every problem comes with a "what to do"**, written so a marketer can pass it straight to a developer.
- **It finds hidden blocks.** A website's security settings can quietly stop ChatGPT or Perplexity from reading it, even when everything else looks fine. This tool checks by knocking on the door as each AI crawler.
- **It ranks websites by how much help they need** and drafts a ready-to-send pitch email for each one.
- **It is designed to check your client websites every morning** and alert you only when something breaks or gets worse (the schedule is not switched on yet).

### Who it's for

Marketing agencies and freelancers who look after several websites and want to spot problems before clients do, or find new clients who need help.

### Real results

- Re-running it on 16 client websites six days after a clean check, it caught two sites whose firewall had started turning away Perplexity's crawler, a change nobody had noticed. (The daily schedule is built but not switched on yet.)
- 26 scored checks per site; 54 automated tests.
- How it was scoped, prioritised and reviewed: [product case study](https://github.com/kunal-martech/product-case-study).

![The full checklist for one website, with pass, warn and fail results and what to do](docs/checklist.png)

## Quick start

1. Install Python 3 (already on most Macs).
2. Download this project and open a terminal in its folder.
3. Run `python3 app.py`, then open http://127.0.0.1:8765 in your browser.

Python 3 standard library only, so there is nothing else to install. Works on macOS and Linux.

---

## How it works

Most audits read `robots.txt` and stop. This tool also sends a live request as each AI crawler, so it catches the case where `robots.txt` allows a crawler but the firewall turns it away. Cloudflare began blocking AI crawlers by default for new sites in July 2025, so a site owner can be blocked without knowing.

It also separates crawlers by what they do, following each vendor's own documentation:

| Role | Crawlers | Effect if blocked | How the tool treats it |
|---|---|---|---|
| AI search | OAI-SearchBot, Claude-SearchBot, PerplexityBot | Site cannot appear in that AI search | Scored, fail |
| User fetch | ChatGPT-User, Claude-User, Perplexity-User | An assistant may not open the page when asked (some of these do not always follow robots.txt) | Scored, small warning |
| Model training | GPTBot, ClaudeBot, CCBot, Google-Extended and others | None on search visibility | Shown, not scored |

## Use

| Task | Command |
|---|---|
| Web app | `python3 app.py`, then open http://127.0.0.1:8765 and keep the Terminal window open |
| Another port | `PORT=8770 python3 app.py` |
| One automated run | `python3 app.py --monitor` |
| Run every day at 09:00 (macOS) | `./install_schedule.sh` |
| Stop the daily run | `./install_schedule.sh remove` |
| Run the tests | `python3 -m unittest discover -s tests` |

## Scheduled monitoring

1. Copy `watchlist.example.txt` to `watchlist.txt` and list your sites, one per line.
2. Each run re-checks every site and writes two files to `reports/`:
   - `audit-DATE-TIME.csv`: every site with scores, change since the last monitor run, and top issues. Opens in Excel.
   - `changes-DATE-TIME.txt`: what needs attention, in plain text.
3. You get an alert (and a macOS notification) when a site cannot be reached, a check gets worse, or the overall score falls 5 points or more.

Response time varies from run to run, so it is left out of the comparison and never triggers an alert on its own.

Exit codes: 0 no alerts, 1 empty watchlist, 2 a site could not be checked, 3 something got worse, 4 another monitor run is already in progress. Code 5 (the run stopped unexpectedly) is only returned by the `/api/monitor` request below.

The same run is available to other tools on this computer: `POST http://127.0.0.1:8765/api/monitor` with the header `X-Auditor: 1` returns the summary as JSON (`code`, `checked`, `alerts`, `unreachable`, `worse`, `report`, `csv_path`). Only one run can happen at a time; a second request gets HTTP 409.

## Real speed data from Google (optional, free)

The tool can add Core Web Vitals measured from real Chrome users, through Google's PageSpeed Insights API. Without a key Google's shared quota is usually exhausted, so add your own free key:

1. In Google Cloud Console, enable "PageSpeed Insights API" and create an API key.
2. Save it as `data/config.json`:
   ```json
   {"pagespeed_api_key": "YOUR_KEY"}
   ```

## What is checked

**Search basics (14 scored checks):** crawl access for Googlebot and Bingbot, indexability (all `robots` and `googlebot` meta tags and `X-Robots-Tag`), HTTPS and redirect, title, description, main heading, canonical, mobile viewport, image alt text, social sharing tags, validated XML sitemap, robots.txt, server response time, language.

**AI search readiness (12 scored checks):** AI search crawlers in robots.txt, live reachability for AI search crawlers, user-fetch crawlers, snippet permissions, text present in the raw HTML (with JavaScript-rendering detection), structured data (JSON-LD, Microdata, RDFa), organization details, heading structure, question headings, lists and tables, author and date signals, official profile links.

**Shown but not scored:** AI training crawler policy, llms.txt, FAQ markup, Core Web Vitals. Google states llms.txt is not used for Search ([AI optimization guide](https://developers.google.com/search/docs/fundamentals/ai-optimization-guide)), and FAQ rich results are no longer shown in Google Search ([announced May 2026](https://developers.google.com/search/updates#removing-faq-rich-result)), so neither affects the score.

A page that search engines cannot list (blocked or `noindex`) has its search score capped at 35.

## Limits

- One page per site is audited (the address you give), plus robots.txt, sitemap and llms.txt. It is not a full crawl.
- Scores are weighted estimates, not measurements by Google or any AI engine.
- The live crawler test is sent from your computer with the crawler's name, not from the crawler's real network. A firewall may treat genuine crawler traffic differently, and the result says so.
- Sites behind bot protection that challenges the tool are reported as "could not be read" and are never scored.
- Response time is measured from your location and includes connection setup.
- Text hidden with CSS is counted as page text, and a canonical tag pointing to a different page on the same site is not flagged.
- The check that refuses private network addresses resolves a name before fetching it; a hostile DNS server that changes its answer between the two lookups could get past it. Do not run the tool against addresses you do not trust on a sensitive network.

## Safety

The app listens on this computer only. It refuses requests from other websites, and it will not fetch private or local network addresses.

## Files

| File | Purpose |
|---|---|
| `app.py` | Audit engine, local server and monitor |
| `index.html` | Interface |
| `tests/test_auditor.py` | 54 regression tests that run against local fixture sites |
| `install_schedule.sh` | Daily schedule for macOS |
| `data/` | Saved results, score history, optional config (not committed) |
| `reports/` | Monitor output (not committed) |

## Licence

MIT. See [LICENSE](LICENSE).
