# secfeed: daily cybersecurity RSS feed

Merges 22 security sources plus the CISA Known Exploited Vulnerabilities catalog
into one rolling RSS 2.0 feed (`feed.xml`). Standard library only, Python 3.8+.

- Breaking news & breaches: Krebs, BleepingComputer, The Hacker News, The Record, SecurityWeek, Dark Reading, Schneier
- Vulnerabilities & advisories: CISA advisories, CISA KEV, ZDI, Project Zero, Microsoft Security
- Threat intel & research: SANS ISC, Talos, Unit 42, Securelist, Sophos, The DFIR Report, Huntress
- Red team & offensive: PortSwigger Research, SpecterOps, Rapid7, Exploit-DB

Stories mentioning zero-days, active exploitation, ransomware attacks, RCE or breaches get a `[!]` title prefix,
and every CISA KEV addition is flagged.

## Run it

    python3 secfeed.py

It ingests items from the last 36 hours (overlap is deliberate, so a missed day doesn't lose stories),
dedupes against `state.json`, keeps 7 days of history, and writes `feed.xml`. A source that is down is
logged to stderr and skipped. The exit code is non-zero only if every source fails.

Options: `--hours`, `--keep-days`, `--per-source`, `--max-items`, `--title`, `--link`, `--sources`.

## Make it daily, pick one

**A. Subscribable URL via GitHub (no server, free).**
1. Create a repo and push these files, including `.github/workflows/daily.yml`.
2. Repo Settings > Pages > deploy from branch `main`, folder `/ (root)`.
3. Actions tab > "Daily cybersecurity feed" > Run workflow once.
4. Subscribe your reader to `https://<you>.github.io/<repo>/feed.xml`.
GitHub Pages is public, so anyone with the URL can read the feed. It only contains public news links.

**B. Local cron (Linux/macOS).**

    17 7 * * * cd /path/to/secfeed && /usr/bin/python3 secfeed.py >> run.log 2>&1

Readers that accept local files (Thunderbird, Newsboat, Liferea) can subscribe to the `file://` path.
Cloud readers (Feedly, Inoreader) need a public URL, so use option A.

**C. Windows Task Scheduler.** Create a daily task running `python.exe C:\path\secfeed.py`.

## Customize

Edit `sources.json`: add `{"name": ..., "url": ..., "category": ...}`. Use `"type": "kev"` only for the CISA JSON.
Regenerate the import list for your reader with `python3 secfeed.py --opml sources.opml`.
`sources.opml` is already included if you'd rather subscribe to each source directly.
