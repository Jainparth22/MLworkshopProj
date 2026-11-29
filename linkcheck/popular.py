"""
The most popular sites, from the Tranco ranking.

    python -m linkcheck.popular      # downloads the ranking and keeps the top 10,000

The list is not committed to the repository: Tranco combines sources under
different licences, some non-commercial. Without the file the app still works,
using only the short list of brands' own domains.
"""
import csv
import io
import os
import urllib.request
import zipfile
from functools import lru_cache
from pathlib import Path

from .urls import InvalidURL, parse

SOURCE = "https://tranco-list.eu/top-1m.csv.zip"
TOP = 10000
DEFAULT_PATH = Path(__file__).resolve().parent.parent / "data" / "popular.txt"


def path() -> Path:
    return Path(os.environ.get("LINKCHECK_POPULAR", DEFAULT_PATH))


@lru_cache(maxsize=1)
def ranks() -> dict:
    """registrable domain -> position in the ranking (1 is the most popular)."""
    if not path().is_file():
        return {}
    found = {}
    for position, line in enumerate(path().read_text(encoding="utf-8").split(), 1):
        found.setdefault(line, position)
    return found


def top_sites(archive_bytes: bytes, top: int = TOP) -> list:
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
        with archive.open(archive.namelist()[0]) as handle:
            rows = csv.reader(io.TextIOWrapper(handle, "utf-8"))
            names = []
            for _, name in rows:
                try:
                    names.append(parse(name).domain)
                except InvalidURL:
                    continue
                if len(names) == top:
                    break
    return names


def main():
    request = urllib.request.Request(SOURCE, headers={"User-Agent": "linkcheck-setup/1.0"})
    with urllib.request.urlopen(request, timeout=120) as response:
        names = top_sites(response.read(50_000_000))
    path().parent.mkdir(parents=True, exist_ok=True)
    path().write_text("\n".join(names) + "\n", encoding="utf-8")
    print(f"wrote {len(names)} sites to {path()}")


if __name__ == "__main__":
    main()
