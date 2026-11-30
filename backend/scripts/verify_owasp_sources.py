"""Verify the pinned 2025 labels on official pages; save local link-check evidence."""

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from backend.app.scanner.owasp import CATEGORIES


class Headings(HTMLParser):
    def __init__(self):
        super().__init__()
        self.active = False
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in {"h1", "h2"}:
            self.active = True

    def handle_endtag(self, tag):
        if tag in {"h1", "h2"}:
            self.active = False

    def handle_data(self, data):
        if self.active:
            self.parts.append(data)


def check(category):
    response = httpx.get(category["source_url"], timeout=25, follow_redirects=True, trust_env=False)
    response.raise_for_status()
    assert urlsplit(str(response.url)).hostname == "genai.owasp.org"
    parser = Headings()
    parser.feed(response.text)
    title = f"{category['id']} {category['name']}"
    assert title in " ".join(" ".join(parser.parts).split()), f"Official heading changed: {title}"
    return {**category, "http_status": response.status_code, "final_url": str(response.url), "verified_heading": title}


def run():
    with ThreadPoolExecutor(max_workers=4) as pool:
        checks = list(pool.map(check, CATEGORIES))
    report = ROOT / "reports/step13-source-verification.json"
    report.parent.mkdir(exist_ok=True)
    report.write_text(json.dumps({"edition": "2025", "verified_on": "2026-11-30", "checks": checks}, indent=2), encoding="utf-8")
    print(f"Verified {len(checks)} official 2025 category headings and source URLs.")


if __name__ == "__main__":
    run()
