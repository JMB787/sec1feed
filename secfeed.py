#!/usr/bin/env python3
"""secfeed - merge top cybersecurity sources into one rolling RSS 2.0 feed.

Standard library only (Python 3.8+). Run it once a day (cron, Task Scheduler,
GitHub Actions) and point your RSS reader at the generated feed.xml.

    python3 secfeed.py                      # writes ./feed.xml and ./state.json
    python3 secfeed.py --opml sources.opml  # export the source list for your reader
    python3 secfeed.py --hours 36 --keep-days 7 --per-source 8
"""
import argparse
import datetime as dt
import email.utils
import hashlib
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from html import unescape
from pathlib import Path
from xml.sax.saxutils import escape

HERE = Path(__file__).resolve().parent
UA = "secfeed/1.0 (personal RSS aggregator)"
ATOM = "{http://www.w3.org/2005/Atom}"
CONTENT = "{http://purl.org/rss/1.0/modules/content/}"
DC = "{http://purl.org/dc/elements/1.1/}"

# Words that mark a story as time-critical. Matching items get a "[!]" prefix.
HOT = re.compile(
    r"zero[- ]day|actively exploited|exploited in the wild|known exploited|"
    r"emergency (patch|update)|critical (flaw|vulnerabilit)|ransomware attack|"
    r"supply[- ]chain attack|remote code execution|\bRCE\b|data breach",
    re.I,
)


# ----------------------------------------------------------------- helpers
def fetch(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def clean(text, limit=500):
    text = re.sub(r"<[^>]+>", " ", text or "")
    text = re.sub(r"\s+", " ", unescape(text)).strip()
    return text if len(text) <= limit else text[: limit - 1].rsplit(" ", 1)[0] + "…"


def parse_date(s):
    """Parse RFC 822 or ISO 8601 into an aware UTC datetime, or None."""
    if not s:
        return None
    s = s.strip()
    try:
        d = email.utils.parsedate_to_datetime(s)
    except (TypeError, ValueError):
        d = None
    if d is None:
        try:
            d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.astimezone(dt.timezone.utc)


def text_of(el, *tags):
    for t in tags:
        found = el.find(t)
        if found is not None and (found.text or "").strip():
            return found.text.strip()
    return ""


# ----------------------------------------------------------------- parsers
def parse_xml_feed(data, src):
    """Handles RSS 2.0, RSS 1.0 (RDF) and Atom."""
    root = ET.fromstring(data)
    items = []
    if root.tag == ATOM + "feed":
        for e in root.findall(ATOM + "entry"):
            link = ""
            for l in e.findall(ATOM + "link"):
                if l.get("rel", "alternate") == "alternate":
                    link = l.get("href", "")
                    break
            summary = text_of(e, ATOM + "summary", ATOM + "content")
            items.append(
                dict(
                    title=text_of(e, ATOM + "title"),
                    link=link,
                    guid=text_of(e, ATOM + "id") or link,
                    date=parse_date(text_of(e, ATOM + "published", ATOM + "updated")),
                    summary=clean(summary),
                )
            )
    else:  # RSS 2.0 / RDF
        for e in root.iter():
            if e.tag.split("}")[-1] != "item":
                continue
            link = text_of(e, "link", "{http://purl.org/rss/1.0/}link")
            summary = text_of(e, "description", CONTENT + "encoded")
            date = text_of(e, "pubDate", DC + "date")
            items.append(
                dict(
                    title=text_of(e, "title", "{http://purl.org/rss/1.0/}title"),
                    link=link,
                    guid=text_of(e, "guid") or link,
                    date=parse_date(date),
                    summary=clean(summary),
                )
            )
    return items


def parse_kev(data, src):
    """CISA Known Exploited Vulnerabilities catalog (JSON)."""
    out = []
    for v in json.loads(data).get("vulnerabilities", []):
        cve = v.get("cveID", "")
        added = parse_date(v.get("dateAdded", "") + "T00:00:00+00:00")
        summary = (
            f"{v.get('vendorProject', '')} {v.get('product', '')}: "
            f"{v.get('vulnerabilityName', '')}. {v.get('shortDescription', '')} "
            f"Required action: {v.get('requiredAction', '')} "
            f"Federal due date: {v.get('dueDate', 'n/a')}."
        )
        out.append(
            dict(
                title=f"CISA KEV adds {cve}: {v.get('vendorProject', '')} {v.get('product', '')}",
                link=f"https://nvd.nist.gov/vuln/detail/{cve}",
                guid=f"kev-{cve}",
                date=added,
                summary=clean(summary, 600),
                force_hot=True,
            )
        )
    return out


PARSERS = {"rss": parse_xml_feed, "atom": parse_xml_feed, "kev": parse_kev}


# ----------------------------------------------------------------- pipeline
def collect(src, cutoff, per_source):
    try:
        data = fetch(src["url"])
        items = PARSERS[src.get("type", "rss")](data, src)
    except Exception as exc:  # one bad source must never break the run
        return src, [], f"{type(exc).__name__}: {exc}"
    fresh = [i for i in items if i["date"] and i["date"] >= cutoff and i["title"]]
    fresh.sort(key=lambda i: i["date"], reverse=True)
    for i in fresh:
        i["source"] = src["name"]
        i["category"] = src.get("category", "News")
    return src, fresh[:per_source], None


def item_id(i):
    return hashlib.sha1((i["guid"] or i["link"] or i["title"]).encode()).hexdigest()


def load_state(path):
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    for v in raw.values():
        v["date"] = parse_date(v["date"])
    return raw


def save_state(path, state):
    out = {k: {**v, "date": v["date"].isoformat()} for k, v in state.items()}
    path.write_text(json.dumps(out, indent=1))


def render_rss(items, title, link, desc, now):
    rfc = lambda d: email.utils.format_datetime(d)
    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">',
        "<channel>",
        f"<title>{escape(title)}</title>",
        f"<link>{escape(link)}</link>",
        f"<description>{escape(desc)}</description>",
        "<language>en</language>",
        f"<lastBuildDate>{rfc(now)}</lastBuildDate>",
        "<ttl>720</ttl>",
    ]
    if link.startswith("http"):
        parts.append(f'<atom:link href="{escape(link)}" rel="self" type="application/rss+xml"/>')
    for i in items:
        hot = i.get("force_hot") or HOT.search(i["title"] + " " + i["summary"])
        prefix = "[!] " if hot else ""
        parts += [
            "<item>",
            f"<title>{escape(prefix + i['title'])}</title>",
            f"<link>{escape(i['link'])}</link>",
            f'<guid isPermaLink="false">{item_id(i)}</guid>',
            f"<pubDate>{rfc(i['date'])}</pubDate>",
            f"<category>{escape(i['category'])}</category>",
            f"<source url=\"{escape(i['link'])}\">{escape(i['source'])}</source>",
            f"<description>{escape('[' + i['source'] + '] ' + i['summary'])}</description>",
            "</item>",
        ]
    parts += ["</channel>", "</rss>"]
    return "\n".join(parts) + "\n"


def render_opml(sources):
    cats = {}
    for s in sources:
        if s.get("type", "rss") != "kev":  # KEV is JSON, not subscribable in a reader
            cats.setdefault(s.get("category", "News"), []).append(s)
    lines = ['<?xml version="1.0" encoding="UTF-8"?>', '<opml version="2.0">',
             "<head><title>Cybersecurity sources</title></head>", "<body>"]
    for cat, srcs in cats.items():
        lines.append(f'<outline text="{escape(cat)}" title="{escape(cat)}">')
        for s in srcs:
            n, u = escape(s["name"], {'"': "&quot;"}), escape(s["url"], {'"': "&quot;"})
            lines.append(f'  <outline type="rss" text="{n}" title="{n}" xmlUrl="{u}"/>')
        lines.append("</outline>")
    lines += ["</body>", "</opml>"]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sources", default=str(HERE / "sources.json"))
    ap.add_argument("--out", default=str(HERE / "feed.xml"))
    ap.add_argument("--state", default=str(HERE / "state.json"))
    ap.add_argument("--hours", type=int, default=36, help="only ingest items newer than this (default 36)")
    ap.add_argument("--keep-days", type=int, default=7, help="how long items stay in the feed (default 7)")
    ap.add_argument("--per-source", type=int, default=8, help="max new items per source per run")
    ap.add_argument("--max-items", type=int, default=150)
    ap.add_argument("--title", default="Daily Cybersecurity Feed")
    ap.add_argument("--link", default="https://example.com/feed.xml",
                    help="public URL where feed.xml will live (used as rel=self)")
    ap.add_argument("--opml", metavar="FILE", help="write an OPML of the sources and exit")
    a = ap.parse_args()

    sources = json.loads(Path(a.sources).read_text())
    if a.opml:
        Path(a.opml).write_text(render_opml(sources))
        print(f"wrote {a.opml} ({len(sources)} sources)")
        return 0

    now = dt.datetime.now(dt.timezone.utc)
    cutoff = now - dt.timedelta(hours=a.hours)
    state_path, state = Path(a.state), None
    state = load_state(state_path)

    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(lambda s: collect(s, cutoff, a.per_source), sources))

    added, failed = 0, []
    for src, items, err in results:
        if err:
            failed.append((src["name"], err))
        for i in items:
            k = item_id(i)
            if k not in state:
                state[k] = i
                added += 1

    keep_after = now - dt.timedelta(days=a.keep_days)
    state = {k: v for k, v in state.items() if v["date"] >= keep_after}
    ordered = sorted(state.values(), key=lambda i: i["date"], reverse=True)[: a.max_items]

    desc = f"Daily merged cybersecurity news, advisories, threat intel and offensive research. Updated {now:%Y-%m-%d %H:%M} UTC."
    Path(a.out).write_text(render_rss(ordered, a.title, a.link, desc, now), encoding="utf-8")
    save_state(state_path, state)

    ok = len(sources) - len(failed)
    print(f"{now:%Y-%m-%d %H:%M}Z  sources ok {ok}/{len(sources)}  new {added}  in feed {len(ordered)}  -> {a.out}")
    for name, err in failed:
        print(f"  ! {name}: {err}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
