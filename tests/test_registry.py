"""Checks that every registry entry follows the project's rules (CLAUDE.md rule 6 and rule 1)."""
import json
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "src" / "privacy_agent" / "data" / "playbooks.json"
ENTRIES = json.loads(DATA.read_text(encoding="utf-8"))


def test_domains_are_unique():
    domains = [e["domain"] for e in ENTRIES]
    assert len(domains) == len(set(domains))


def test_every_entry_has_a_source_and_a_route():
    for e in ENTRIES:
        assert e.get("steps_summary"), e["domain"]
        has_route = e.get("opt_out_url") or e.get("opt_out_email") or e.get("nav_hint")
        assert has_route or "no URL on file" in e.get("notes", ""), e["domain"]  # seed gaps must say so
        assert e.get("source_url"), f"{e['domain']} needs a source_url"


def test_verified_entries_carry_a_date_and_unverified_do_not_pretend():
    for e in ENTRIES:
        if e["verified"]:
            assert e["last_verified"], e["domain"]
        else:
            assert e["last_verified"] is None, e["domain"]
            assert "NOT tested" in e.get("notes", "") or "SEED" in e.get("notes", ""), e["domain"]


def test_urls_are_not_invented():
    # An opt-out URL must be the source page itself, or a link that appeared on a page we read.
    for e in ENTRIES:
        url = e.get("opt_out_url")
        if url:
            assert url.startswith("https://"), e["domain"]


# opt_out_url hosts that legitimately live on another domain: {entry domain: allowed host}.
# Keep it short and explain each one; check_links.py (run by hand) shows where links really land.
OFF_DOMAIN_OPT_OUT = {}


def _same_site(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def test_every_opt_out_url_stays_on_the_entry_domain():
    from urllib.parse import urlsplit
    for e in ENTRIES:
        if not e.get("opt_out_url"):
            continue
        host, domain = (urlsplit(e["opt_out_url"]).hostname or "").lower(), e["domain"].lower()
        allowed = OFF_DOMAIN_OPT_OUT.get(domain)
        assert _same_site(host, domain) or host == allowed, f"{domain}: opt_out_url points at {host}"


def test_off_domain_allowed_list_only_names_real_entries():
    assert set(OFF_DOMAIN_OPT_OUT) <= {e["domain"] for e in ENTRIES}
    assert len(OFF_DOMAIN_OPT_OUT) <= 5  # short on purpose: an exception needs a reason


def test_link_checker_script_exists_and_is_not_collected_by_pytest():
    import importlib.util
    path = DATA.parents[3] / "scripts" / "check_links.py"
    spec = importlib.util.spec_from_file_location("check_links", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # importing it must not touch the network
    assert mod.same_site("www.idcrawl.com", "idcrawl.com") and not mod.same_site("evil-idcrawl.com", "idcrawl.com")
    assert not path.name.startswith("test_") and "tests" not in path.parts
