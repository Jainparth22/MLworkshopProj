"""
Download random blocks of the Common Crawl URL index and keep successful HTML pages.
Run with: python experiments/sample_commoncrawl.py <folder holding cluster.idx>
cluster.idx comes from https://data.commoncrawl.org/cc-index/collections/CC-MAIN-2026-47/indexes/cluster.idx
"""
import gzip
import json
import random
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CRAWL = "CC-MAIN-2026-47"
BASE = f"https://data.commoncrawl.org/cc-index/collections/{CRAWL}/indexes/"
BLOCKS, SEED = 140, 42

folder = Path(sys.argv[1])
lines = (folder / "cluster.idx").read_text(encoding="utf-8", errors="replace").splitlines()
chosen = random.Random(SEED).sample(lines, BLOCKS)


def fetch(line):
    _, name, offset, length, _ = line.split("\t")
    assert name.startswith("cdx-") and name.endswith(".gz")
    start, size = int(offset), int(length)
    request = urllib.request.Request(BASE + name, headers={
        "Range": f"bytes={start}-{start + size - 1}", "User-Agent": "research-sampler/1.0"})
    for attempt in range(5):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                assert response.status == 206
                data = response.read(size + 1)
            break
        except Exception:
            if attempt == 4:
                return [], 0
            time.sleep(3 * (attempt + 1))
    urls = []
    for row in gzip.decompress(data).decode("utf-8", "replace").splitlines():
        try:
            record = json.loads(row[row.index("{"):])
        except ValueError:
            continue
        if record.get("status") == "200" and record.get("mime") == "text/html":
            url = record.get("url", "")
            if url.startswith(("http://", "https://")) and len(url) <= 2048:
                urls.append(url)
    return urls, len(data)


with ThreadPoolExecutor(max_workers=3) as pool:
    results = list(pool.map(fetch, chosen))
urls = [u for found, _ in results for u in found]
(folder / "urls.txt").write_text("\n".join(urls) + "\n", encoding="utf-8")
print("blocks fetched", sum(1 for _, n in results if n), "of", BLOCKS,
      "| downloaded MB", round(sum(n for _, n in results) / 1e6, 1), "| html urls", len(urls))
