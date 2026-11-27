"""Open every opt_out_url in playbooks.json and print the domain it finally lands on.

Run by hand from the repo root (it uses the network, so it is NOT part of pytest):

    python scripts/check_links.py

A line marked MOVED means the link now redirects to a different host than the entry's domain;
check the page yourself and update the entry. FAILED means the page could not be opened.
"""
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

DATA = Path(__file__).resolve().parents[1] / "src" / "privacy_agent" / "data" / "playbooks.json"
HEADERS = {"User-Agent": "Mozilla/5.0 (link check)"}


def final_url(url: str, timeout: float = 15) -> str:
    """URL after redirects. Tries HEAD first, then GET for sites that refuse HEAD."""
    last = None
    for method in ("HEAD", "GET"):
        try:
            req = urllib.request.Request(url, headers=HEADERS, method=method)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.geturl()
        except urllib.error.HTTPError as e:
            if method == "GET":
                return e.geturl() or url  # a 4xx still tells us where the redirect ended
            last = e
        except Exception as e:  # noqa: BLE001
            last = e
    raise RuntimeError(str(last))


def same_site(host: str, domain: str) -> bool:
    host, domain = host.lower(), domain.lower()
    return host == domain or host.endswith("." + domain)


def main() -> int:
    entries = json.loads(DATA.read_text(encoding="utf-8"))
    moved = failed = 0
    for e in entries:
        url = e.get("opt_out_url")
        if not url:
            print(f"SKIP    {e['domain']}: no opt_out_url")
            continue
        try:
            host = urlsplit(final_url(url)).hostname or ""
        except RuntimeError as err:
            failed += 1
            print(f"FAILED  {e['domain']}: {url} ({err})")
            continue
        tag = "OK    " if same_site(host, e["domain"]) else "MOVED "
        moved += tag.startswith("MOVED")
        print(f"{tag}  {e['domain']}: final domain {host}")
    print(f"\n{len(entries)} entries, {moved} moved, {failed} failed.")
    return 1 if moved or failed else 0


if __name__ == "__main__":
    sys.exit(main())
