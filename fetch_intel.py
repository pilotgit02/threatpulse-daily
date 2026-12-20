#!/usr/bin/env python3
"""
ThreatPulse Daily — Automated Threat Intel Aggregator
Fetches public RSS feeds (headlines + short excerpts + outbound links only)
and the public-domain CISA KEV JSON catalog, then writes data.json for index.html.

Copyright-safe: Never scrapes or republishes full article text.
Requirements: pip install feedparser requests
"""

import json
import re
from datetime import datetime, timezone
import feedparser
import requests

# Official public RSS feeds offered by publishers for syndication
RSS_FEEDS = [
    {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/"},
    {"name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews"},
    {"name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/"},
    {"name": "Dark Reading", "url": "https://www.darkreading.com/rss.xml"},
    {"name": "SANS ISC", "url": "https://isc.sans.edu/rssfeed.xml"},
]

# Public-domain U.S. government vulnerability feed
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def strip_html(text: str) -> str:
    """Remove HTML tags and collapse whitespace to create a clean short excerpt."""
    clean = re.sub(r"<[^>]+>", " ", text or "")
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean[:240] + ("..." if len(clean) > 240 else "")


def classify_article(title: str, summary: str) -> tuple[str, str]:
    """Simple keyword-based category and severity classifier."""
    text = f"{title} {summary}".lower()
    if "zero-day" in text or "0-day" in text or "actively exploited" in text:
        return "Zero-Day", "Critical"
    if "ransomware" in text or "lockbit" in text or "extortion" in text:
        return "Ransomware", "Critical"
    if "cve-" in text or "vulnerability" in text or "flaw" in text or "patch" in text:
        return "Vulnerabilities", "High"
    if "breach" in text or "leaked" in text or "exposed" in text:
        return "Data Breaches", "High"
    if "apt" in text or "threat actor" in text or "nation-state" in text:
        return "Threat Actors", "High"
    return "Malware", "Medium"


def extract_cve(text: str) -> str:
    """Extract the first CVE identifier found in the headline or summary."""
    match = re.search(r"CVE-\d{4}-\d{4,7}", text, re.IGNORECASE)
    return match.group(0).upper() if match else "N/A"


def fetch_cisa_kev(limit: int = 5) -> list[dict]:
    """Fetch the latest actively exploited CVEs from CISA's public-domain KEV JSON."""
    try:
        resp = requests.get(CISA_KEV_URL, timeout=15)
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
        # Sort newest first by dateAdded
        vulns.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
        result = []
        for v in vulns[:limit]:
            result.append({
                "id": v.get("cveID", "CVE-UNKNOWN"),
                "product": f"{v.get('vendorProject', '')} {v.get('product', '')}".strip(),
                "cvss": 9.0,  # KEV entries are actively exploited; override with NVD API if desired
                "status": "Active Exploit",
                "color": "rose",
            })
        return result
    except Exception as exc:
        print(f"[WARN] Failed to fetch CISA KEV: {exc}")
        return []


def fetch_rss_articles(per_feed_limit: int = 4) -> list[dict]:
    """Fetch headlines and short excerpts from official RSS feeds."""
    articles = []
    idx = 1
    for feed_info in RSS_FEEDS:
        try:
            parsed = feedparser.parse(feed_info["url"])
            for entry in parsed.entries[:per_feed_limit]:
                title = (entry.get("title") or "").strip()
                link = (entry.get("link") or feed_info["url"]).strip()
                excerpt = strip_html(entry.get("summary") or entry.get("description") or "")
                published = entry.get("published") or datetime.now(timezone.utc).strftime("%b %d, %Y • %H:%M UTC")
                category, severity = classify_article(title, excerpt)
                cve = extract_cve(f"{title} {excerpt}")

                articles.append({
                    "id": f"live-{idx}",
                    "featured": idx == 1,
                    "trendingRank": idx if idx <= 5 else None,
                    "title": title,
                    "category": category,
                    "severity": severity,
                    "cve": cve,
                    "sourceName": feed_info["name"],
                    "sourceUrl": link,
                    "excerpt": excerpt or f"Read the latest security report from {feed_info['name']}.",
                    "timestamp": published,
                    "affected": [f"See original advisory at {feed_info['name']}"],
                    "iocs": [],
                    "mitigations": [
                        f"Review the full technical details and patch guidance on {feed_info['name']}."
                    ],
                })
                idx += 1
        except Exception as exc:
            print(f"[WARN] Failed to parse {feed_info['name']}: {exc}")
    return articles


def main():
    payload = {
        "updatedAt": datetime.now(timezone.utc).strftime("%b %d, %Y • %H:%M UTC"),
        "activeCves": fetch_cisa_kev(limit=5),
        "articles": fetch_rss_articles(per_feed_limit=4),
    }
    with open("data.json", "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    print(f"[OK] Wrote {len(payload['articles'])} articles and {len(payload['activeCves'])} CVEs to data.json")


if __name__ == "__main__":
    main()
