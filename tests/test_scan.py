"""Offline tests for the Gradio scan path. All data is SYNTHETIC (sample, not live)."""
import pytest

from privacy_agent.schema import result
from privacy_agent.scan import (load_entries, load_routes, render_optout, run_scan,
                                validate_scan_inputs)


def fake_dispatch(name, args, ctx):
    if name == "public_profiles":
        return result("ok", {"sources": {"gravatar": "none", "github": "none"}, "profiles": []}, "gravatar+github")
    if name == "email_scan":
        return result("ok", {"hits": [{"site": "Etsy", "category": "shopping", "url": "https://www.etsy.com",
                                       "label": "registered", "source": "user-scanner"}],
                             "hit_count": 1, "checked": 5, "absent": 4, "errors": 2, "skipped": 0}, "user-scanner")
    if name == "breach_lookup":
        return result("ok", {"breach_count": 1, "breaches": [{"name": "SampleBreach"}]}, "xposedornot.com")
    if name == "username_scan":
        return result("ok", {"hits": [{"site": "Medium", "category": "blog", "url": "https://medium.com/@sample",
                                       "label": "possible_match", "source": "user-scanner"}],
                             "hit_count": 1, "checked": 5, "absent": 4, "errors": 0, "skipped": 0}, "user-scanner")
    raise AssertionError(name)


def _bundle(mode, **kw):
    evs = list(run_scan(mode, kw.get("email", "a@example.com"), kw.get("username", "samplehandle"),
                        dispatch_fn=fake_dispatch, routes={}))
    assert evs[-1]["type"] == "bundle"
    return evs[-1]["bundle"]


def test_bad_mode_email_and_username_rejected():
    with pytest.raises(ValueError):
        validate_scan_inputs("nope", "a@example.com", "")
    with pytest.raises(ValueError):
        validate_scan_inputs("email", "not-an-email", "")
    with pytest.raises(ValueError):
        validate_scan_inputs("username", "", "")
    with pytest.raises(ValueError):
        validate_scan_inputs("username", "", "-rf")


def test_email_mode_runs_email_and_breach_only():
    b = _bundle("email")
    assert b["merged"]["summary"]["confirmed"] == 1 and b["merged"]["summary"]["possible"] == 0
    assert b["raw"]["username_scans"] == []


def test_username_mode_gives_possible_matches_only():
    b = _bundle("username")
    assert b["merged"]["summary"]["confirmed"] == 0 and b["merged"]["summary"]["possible"] == 1
    assert "Possible matches" in b["report_md"] and "### Confirmed accounts" not in b["report_md"]


def test_both_mode_labels_and_caveats():
    md = _bundle("both")["report_md"]
    assert "### Confirmed accounts" in md and "### Possible matches" in md and "SampleBreach" in md
    assert "may belong to someone else" in md


def test_failed_check_is_not_shown_as_nothing_found():
    def bad(name, args, ctx):
        return result("error", source="x", error="Timed out") if name == "email_scan" else fake_dispatch(name, args, ctx)
    b = list(run_scan("email", "a@example.com", "", dispatch_fn=bad, routes={}))[-1]["bundle"]
    assert "Could not check" in b["report_md"] and "Timed out" in b["report_md"]
    assert "None found among the sites that answered" not in b["report_md"]


def test_email_is_not_in_step_text_for_model_free_path_json_raw_only():
    evs = list(run_scan("email", "a@example.com", "", dispatch_fn=fake_dispatch, routes={}))
    assert all("a@example.com" not in e["text"] for e in evs if e["type"] == "step")


def test_optout_checklist_has_no_verified_labels_and_groups():
    md = render_optout(load_entries())
    assert "researched, not tested" not in md and "verified" not in md.lower() and "| Status |" not in md
    assert "Confirm the steps on each site." in md
    assert "Opt out of OSINT lookup sites" in md


def test_registry_routes_load():
    assert "emailosint.org" in load_routes()


def test_key_line_masks_and_never_shows_full_key():
    from app import key_line, mask_key
    k = "gsk_ABCDEFGHIJKLMNOP1234"
    s = key_line(k)
    assert "in use" in s and "Colab Secrets" in s and k not in s and s.count("1234") == 1
    assert "No Groq key" in key_line(None) and "No Groq key" in key_line("  ")
    assert mask_key("short") == "••••••••"


def test_ui_scan_always_yields_five_values_and_files_last():
    from privacy_agent.scan import UI_OUTPUTS, ui_scan
    rows = list(ui_scan("both", "a@example.com", "samplehandle", dispatch_fn=fake_dispatch,
                        entries=[], routes={}))
    assert all(len(r) == UI_OUTPUTS for r in rows)
    last = rows[-1]
    assert "What was found" in last[1] and isinstance(last[4], list) and all(p.endswith((".md", ".json")) for p in last[4])
    assert all(r[4] is None for r in rows[:-1])


def test_ui_scan_error_row_has_five_values():
    from privacy_agent.scan import UI_OUTPUTS, ui_scan
    rows = list(ui_scan("email", "not-an-email", "", dispatch_fn=fake_dispatch, entries=[], routes={}))
    assert len(rows) == 1 and len(rows[0]) == UI_OUTPUTS and rows[0][0].startswith("### Cannot start")


def _merged_with(hit):
    from privacy_agent.merge import merge_findings
    d = {"hits": [hit], "hit_count": 1, "checked": 1, "absent": 0, "errors": 0, "skipped": 0}
    return merge_findings(email_scan=result("ok", d, "user-scanner"))


def test_cards_show_details_category_avatar_and_link():
    from privacy_agent.scan import render_cards_html
    h = {"site": "Etsy", "category": "Shopping", "url": "https://www.etsy.com", "label": "registered",
         "source": "user-scanner", "details": {"name": "Sample Person", "joined": "2021-02-06"},
         "avatar": "https://img.example.com/a.jpg"}
    out = render_cards_html(_merged_with(h))
    assert "Shopping" in out and "Sample Person" in out and "Joined" in out
    assert 'src="https://img.example.com/a.jpg"' in out and 'referrerpolicy="no-referrer"' in out
    assert 'href="https://www.etsy.com"' in out and "not your profile" in out


def test_cards_escape_third_party_text_and_reject_unsafe_links():
    from privacy_agent.scan import render_cards_html
    h = {"site": "<script>alert(1)</script>", "category": "x", "url": "javascript:alert(1)",
         "label": "registered", "source": "user-scanner",
         "details": {"name": "<img src=x onerror=alert(1)>"}, "avatar": "http://insecure.example/a.jpg"}
    out = render_cards_html(_merged_with(h))
    assert "<script>" not in out and "<img src=x" not in out
    assert "javascript:" not in out and "insecure.example" not in out


def test_user_scanner_avatar_is_https_only():
    from privacy_agent.tools.userscan import parse_rows
    rows = [{"status": "Registered", "site_name": "A", "category": "c", "url": "https://a.example", "extra": {},
             "media": {"avatar": "https://cdn.example/p.png"}},
            {"status": "Registered", "site_name": "B", "category": "c", "url": "https://b.example", "extra": {},
             "media": {"avatar": "http://cdn.example/p.png"}}]
    hits = parse_rows(rows, "email")["hits"]
    assert hits[0]["avatar"].startswith("https://") and "avatar" not in hits[1]


def _email_with_usernames(*names):
    hits = [{"site": f"Site{i}", "category": "x", "url": f"https://site{i}.example", "label": "registered",
             "source": "user-scanner", "details": {"username": n}} for i, n in enumerate(names)]
    return result("ok", {"hits": hits, "hit_count": len(hits), "checked": len(hits), "absent": 0,
                         "errors": 0, "skipped": 0}, "user-scanner")


def test_pivot_usernames_filters_dedupes_and_caps():
    from privacy_agent.scan import pivot_usernames
    r = _email_with_usernames("live:bad", "-rf", "Alpha", "alpha", "beta", "gamma", "delta", "typed", "v6zqvxstgrwfyqaw")
    assert pivot_usernames(r, ["typed"]) == ["Alpha", "beta", "gamma"]
    assert pivot_usernames(None) == []


def test_pivot_runs_username_scan_for_found_handles_and_adds_profile_link():
    calls = []

    def disp(name, args, ctx):
        calls.append((name, args.get("username")))
        if name == "public_profiles":
            return result("ok", {"sources": {}, "profiles": []}, "x")
        if name == "email_scan":
            return _email_with_usernames("sample_handle")
        if name == "breach_lookup":
            return result("ok", {"breaches": []}, "x")
        d = {"hits": [{"site": "Site0", "category": "x", "url": "https://site0.example/u/sample_handle",
                       "label": "possible_match", "source": "user-scanner"}],
             "hit_count": 1, "checked": 1, "absent": 0, "errors": 0, "skipped": 0}
        return result("ok", d, "user-scanner")
    b = list(run_scan("email", "a@example.com", "", dispatch_fn=disp, routes={}, pivot=True))[-1]["bundle"]
    assert ("username_scan", "sample_handle") in calls
    assert 'href="https://site0.example/u/sample_handle"' in b["report_html"]
    assert "profile page found by username" in b["report_html"]
    calls.clear()
    list(run_scan("email", "a@example.com", "", dispatch_fn=disp, routes={}, pivot=False))
    assert not any(n == "username_scan" for n, _ in calls)


def test_pivot_skipped_when_email_scan_failed():
    def disp(name, args, ctx):
        if name == "public_profiles":
            return result("error", source="x", error="down")
        if name == "email_scan":
            return result("error", source="x", error="down")
        if name == "breach_lookup":
            return result("ok", {"breaches": []}, "x")
        raise AssertionError("username_scan must not run")
    list(run_scan("email", "a@example.com", "", dispatch_fn=disp, routes={}, pivot=True))


def test_header_stats_profile_links_and_account_row():
    from privacy_agent.scan import render_cards_html
    from privacy_agent.merge import merge_findings
    e = {"hits": [{"site": "Etsy", "category": "Shopping", "url": "https://www.etsy.com", "label": "registered",
                   "source": "user-scanner", "details": {"joined": "2021-02-06 06:28:25",
                                                         "last_profile_update": "2026-09-03"}}],
         "hit_count": 1, "checked": 1, "absent": 0, "errors": 0, "skipped": 0}
    u = {"hits": [{"site": "Etsy", "category": "Shopping", "url": "https://www.etsy.com/people/sample",
                   "label": "possible_match", "source": "user-scanner"}],
         "hit_count": 1, "checked": 1, "absent": 0, "errors": 0, "skipped": 0}
    out = render_cards_html(merge_findings(email_scan=result("ok", e, "user-scanner"),
                                           username_scans=[result("ok", u, "user-scanner")]))
    assert "2021-02-06" in out and "2026-09-03" in out
    assert "Profile links" in out and 'href="https://www.etsy.com/people/sample"' in out
    assert "Registered with your email" in out


def test_header_says_not_reported_when_no_dates():
    from privacy_agent.scan import render_cards_html
    out = render_cards_html(_merged_with({"site": "Canva", "category": "c", "url": "https://canva.com",
                                          "label": "registered", "source": "user-scanner"}))
    assert out.count("not reported by any site") == 2


def test_looks_generated_flags_random_handles_only():
    from privacy_agent.scan import looks_generated
    assert looks_generated("v6zqvxstgrwfyqaw")
    assert not looks_generated("samuel-nadel-526148215") and not looks_generated("Samuel90388")
    assert not looks_generated("samuel502")


def test_pivot_prefers_public_profile_handles():
    from privacy_agent.scan import pivot_usernames
    prof = result("ok", {"profiles": [{"details": {"username": "owner_chosen"}}]}, "x")
    assert pivot_usernames(_email_with_usernames("other"), profiles_res=prof)[0] == "owner_chosen"


def _agent_dispatch(name, args, ctx):
    if name == "email_scan":
        return fake_dispatch("email_scan", args, ctx)
    if name == "breach_lookup":
        return fake_dispatch("breach_lookup", args, ctx)
    return result("ok", {"matches": []}, "fake")


def test_ui_agent_builds_cards_from_tool_results_and_shows_summary_as_markdown_tab():
    from privacy_agent.llm import ModelTurn, ScriptedBackend, ToolCall
    from privacy_agent.scan import UI_OUTPUTS, ui_agent
    backend = ScriptedBackend([ModelTurn(calls=[ToolCall("email_scan"), ToolCall("breach_lookup")]),
                               ModelTurn(text="**What matters most:** one account and one breach.")])
    rows = list(ui_agent("a@example.com", "other", backend, dispatch_fn=_agent_dispatch, entries=[], routes={}))
    assert all(len(r) == UI_OUTPUTS for r in rows)
    trace, report, checklist, summary, files = rows[-1]
    assert "Etsy" in report and "SampleBreach" in report          # cards come from the tool results
    assert summary.startswith("**What matters most:**") and "<" not in summary
    assert isinstance(files, list) and all(r[4] is None for r in rows[:-1])
    assert "a@example.com" not in backend.user and "a@example.com" not in backend.system


def test_ui_agent_notes_when_the_step_limit_cut_the_answer_short():
    from privacy_agent.llm import ModelTurn, ScriptedBackend, ToolCall
    from privacy_agent.scan import ui_agent
    backend = ScriptedBackend([ModelTurn(calls=[ToolCall("breach_lookup")]), ModelTurn(text="partial answer")])
    rows = list(ui_agent("a@example.com", "other", backend, max_steps=2, dispatch_fn=_agent_dispatch,
                         entries=[], routes={}))
    assert "step limit" in rows[-1][3]


def test_ui_agent_bad_email_and_backend_error_are_shown_not_raised():
    from privacy_agent.llm import ModelTurn, ScriptedBackend
    from privacy_agent.scan import ui_agent
    rows = list(ui_agent("nope", "other", ScriptedBackend([]), dispatch_fn=_agent_dispatch, entries=[], routes={}))
    assert rows[-1][0].startswith("**Error:**")
    rows = list(ui_agent("a@example.com", "other", ScriptedBackend([]), dispatch_fn=_agent_dispatch,
                         entries=[], routes={}))
    assert "failed" in rows[-1][1].lower()


def test_prompt_forbids_invented_links_and_account_deletion():
    from privacy_agent.agent import SYSTEM_PROMPT
    assert "ONLY if it is in a tool result" in SYSTEM_PROMPT
    assert "Do not tell the user to delete" in SYSTEM_PROMPT and "Never draft requests for the accounts" in SYSTEM_PROMPT and "under 200 words" in SYSTEM_PROMPT


def test_strip_unapproved_links_keeps_registry_links_and_removes_the_rest():
    from privacy_agent.scan import REMOVED, approved_links, strip_unapproved_links
    allowed = approved_links([{"opt_out_url": "https://good.example/opt-out", "source_url": "https://src.example/x"}])
    text = ("Use https://good.example/opt-out. Or write to support@8fit.com, see [delete](https://www.etsy.com/delete) "
            "and <https://src.example/x/>.")
    out, removed = strip_unapproved_links(text, allowed)
    assert removed == ["https://www.etsy.com/delete", "support@8fit.com"]
    assert "https://good.example/opt-out." in out and "https://src.example/x/" in out
    assert "etsy.com" not in out and "8fit" not in out
    assert f"delete {REMOVED}" in out and f"write to {REMOVED}, see" in out


def _approved_registry_link():
    return next(e["opt_out_url"] for e in load_entries() if e.get("opt_out_url"))


def test_ui_agent_removes_made_up_link_and_keeps_approved_link():
    from privacy_agent.llm import ModelTurn, ScriptedBackend, ToolCall
    from privacy_agent.scan import REMOVED, ui_agent
    good = _approved_registry_link()
    fake = "https://made-up-optout.example/erase-me"
    assert fake not in {e.get(k) for e in load_entries() for k in ("opt_out_url", "source_url")}
    backend = ScriptedBackend([ModelTurn(calls=[ToolCall("breach_lookup")]),
                               ModelTurn(text=f"Open {good} first, then {fake} to finish.")])
    summary = list(ui_agent("a@example.com", "other", backend, dispatch_fn=_agent_dispatch,
                            entries=[], routes={}))[-1][3]
    assert good in summary
    assert fake not in summary and "made-up-optout" not in summary
    assert f"then {REMOVED} to finish" in summary and "Removed 1 link" in summary


def _failed_breach_dispatch(name, args, ctx):
    if name == "breach_lookup":
        return result("error", source="xposedornot.com", error="Rate limited (free API ~1 req/s). Retry shortly.")
    return _agent_dispatch(name, args, ctx)


def test_ui_agent_warns_when_model_says_no_breaches_but_breach_check_failed():
    from privacy_agent.llm import ModelTurn, ScriptedBackend, ToolCall
    from privacy_agent.scan import ui_agent
    backend = ScriptedBackend([ModelTurn(calls=[ToolCall("breach_lookup")]),
                               ModelTurn(text="Good news: no breaches for this email.")])
    summary = list(ui_agent("a@example.com", "other", backend, dispatch_fn=_failed_breach_dispatch,
                            entries=[], routes={}))[-1][3]
    warn = summary.index("breach check did not run")
    assert summary.startswith("> **Warning:**") and warn < summary.index("Good news")   # above the model text
    assert "The breach check did not run, so there is no breach result." in summary   # code-written status line


def test_breach_status_line_comes_from_the_real_observation():
    from privacy_agent.scan import agent_extras, breach_status_line, claims_no_breaches
    def obs(r):
        return [{"type": "observation", "name": "breach_lookup", "result": r}]
    found = obs(result("ok", {"breach_count": 2, "breaches": ["8fit", "Deezer"]}, "xposedornot.com"))
    assert breach_status_line(found) == "Breach check: 2 breaches found: 8fit, Deezer."
    none = obs(result("ok", {"breach_count": 0, "breaches": []}, "xposedornot.com"))
    assert breach_status_line(none) == ("Breach check: none found in this dataset, which is not proof the email "
                                        "was never exposed.")
    for failed in ([], obs(result("unavailable", source="xposedornot.com", error="down"))):
        assert breach_status_line(failed) == "The breach check did not run, so there is no breach result."
    assert "Breach check: 2 breaches found" in agent_extras(found, [])
    assert claims_no_breaches("No breaches were found.") and claims_no_breaches("It was not found in any breach.")
    assert not claims_no_breaches("No breach check result is available.") and not claims_no_breaches("2 breaches")


def test_optout_cards_show_full_steps_and_never_truncate():
    from privacy_agent.scan import render_optout_html
    long = "Step " + "x" * 400 + " END-OF-STEPS"
    out = render_optout_html([{"category": "lookup_service", "name": "Site", "steps_summary": long,
                               "opt_out_url": "https://site.example/optout", "verified": False,
                               "requires_email_confirmation": True, "needs_captcha": True}])
    assert "END-OF-STEPS" in out and "researched, not tested" not in out and "verified" not in out.lower()
    assert "Confirm the steps on each site." in out
    assert "confirm by email" in out and "bot check: you click it" in out
    assert 'href="https://site.example/optout"' in out


def test_optout_card_for_email_route_has_copyable_draft_without_real_address():
    from privacy_agent.scan import render_optout_html
    out = render_optout_html([{"category": "lookup_service", "name": "Epieos", "steps_summary": "No form.",
                               "opt_out_email": "contact@epieos.com", "verified": True, "last_verified": "2026-09-12"}])
    assert "contact@epieos.com" in out and "Draft email" in out and "[YOUR EMAIL ADDRESS]" in out
    assert "verified" not in out.lower() and "2026-09-12" not in out


def test_optout_html_escapes_registry_text():
    from privacy_agent.scan import render_optout_html
    out = render_optout_html([{"category": "lookup_service", "name": "<b>x</b>", "steps_summary": "<script>1</script>",
                               "opt_out_url": "javascript:alert(1)"}])
    assert "<script>" not in out and "javascript:" not in out


def test_markdown_optout_no_longer_cuts_steps():
    from privacy_agent.scan import render_optout
    text = "a" * 300 + "ENDMARK"
    assert "ENDMARK" in render_optout([{"category": "lookup_service", "name": "S", "steps_summary": text}])


def test_plain_scan_tells_the_user_the_summary_tab_needs_the_agent():
    from privacy_agent.scan import ui_scan
    rows = list(ui_scan("email", "a@example.com", "", dispatch_fn=fake_dispatch, entries=[], routes={}))
    assert "agentic audit" in rows[-1][3]


def test_could_not_check_lists_the_site_names():
    from privacy_agent.merge import merge_findings
    from privacy_agent.scan import render_cards_html
    from privacy_agent.tools.userscan import parse_rows
    rows = [{"status": "Error", "site_name": "BlockedSite", "category": "c", "url": "https://b.example"},
            {"status": "Skipped", "site_name": "LoudSite", "category": "c", "url": "https://l.example"},
            {"status": "Registered", "site_name": "Ok", "category": "c", "url": "https://o.example", "extra": {}}]
    d = parse_rows(rows, "email")
    assert d["error_sites"] == ["BlockedSite"] and d["skipped_sites"] == ["LoudSite"]
    html = render_cards_html(merge_findings(email_scan=result("ok", d, "user-scanner")))
    assert "BlockedSite" in html and "LoudSite" in html and "<details>" in html


def test_agent_extras_counts_checklist_and_shows_every_draft():
    from privacy_agent.scan import agent_extras
    entries = [{"category": "lookup_service", "name": "A", "needs_captcha": True},
               {"category": "lookup_service", "name": "B", "opt_out_email": "x@example.com"},
               {"category": "lookup_service", "name": "C"}]
    ev = [{"type": "observation", "name": "draft_erasure_request",
           "result": {"status": "ok", "data": {"platform": "8fit.com", "body": "BODY-8FIT"}}},
          {"type": "observation", "name": "draft_erasure_request",
           "result": {"status": "ok", "data": {"platform": "deezer.com", "body": "BODY-DEEZER"}}}]
    out = agent_extras(ev, entries)
    assert "all 3 OSINT lookup sites" in out and "BODY-8FIT" in out and "BODY-DEEZER" in out
    assert "nothing was sent" in out
    assert "Drafts the agent" not in agent_extras([], entries)


def test_agent_extras_names_breached_services_with_no_draft():
    from privacy_agent.scan import agent_extras
    ev = [{"type": "observation", "name": "breach_lookup",
           "result": {"status": "ok", "data": {"breaches": [{"name": "8fit"}, {"name": "Deezer"}]}}},
          {"type": "observation", "name": "draft_erasure_request",
           "result": {"status": "ok", "data": {"platform": "8fit.com", "body": "B"}}}]
    out = agent_extras(ev, [])
    assert "No draft was made for:** Deezer." in out and "made for:** 8fit" not in out


# ---------------------------------------------------------------- 3-minute limit, progress, timeouts

def _fake_clock():
    now = [0.0]
    return now, (lambda: now[0])


def test_scan_budget_caps_each_scan_and_skips_pivots_when_time_runs_out():
    from privacy_agent import scan
    now, clock = _fake_clock()
    budgets = []

    def disp(name, args, ctx):
        if name == "email_scan":
            budgets.append(ctx["timeout"])
            now[0] += 160  # the email scan used most of the 3 minutes
            return _email_with_usernames("sample_handle")
        if name == "username_scan":
            raise AssertionError("no pivot may start with less than MIN_PIVOT_S left")
        return fake_dispatch(name, args, ctx)
    evs = list(run_scan("email", "a@example.com", "", dispatch_fn=disp, routes={}, pivot=True, clock=clock))
    assert budgets == [min(scan.TIMEOUT_S, scan.SCAN_LIMIT_S)] == [120]
    steps = [e["text"] for e in evs if e["type"] == "step"]
    assert steps[0].startswith("Expected time: up to 3 minutes")
    assert any("username scan for sample_handle: not run (time limit reached)" in s for s in steps)
    md = evs[-1]["bundle"]["report_md"]
    assert "Could not check" in md and "scan time limit (3 minutes) was reached" in md


def test_pivot_gets_only_the_time_left():
    now, clock = _fake_clock()
    budgets = {}

    def disp(name, args, ctx):
        if name in ("email_scan", "username_scan"):
            budgets[name] = ctx["timeout"]
        if name == "email_scan":
            now[0] += 100
            return _email_with_usernames("sample_handle")
        if name == "username_scan":
            return result("ok", {"hits": [], "hit_count": 0, "checked": 3, "absent": 3, "errors": 0, "skipped": 0}, "user-scanner")
        return fake_dispatch(name, args, ctx)
    list(run_scan("email", "a@example.com", "", dispatch_fn=disp, routes={}, pivot=True, clock=clock))
    assert budgets == {"email_scan": 120, "username_scan": 80}


def test_timed_out_scan_shows_timed_out_with_counts_never_nothing_found():
    from privacy_agent.scan import render_cards_html
    from privacy_agent.tools.userscan import ScanTimeout, timeout_result
    t = timeout_result(ScanTimeout(120, {"found": 2, "absent": 40, "errors": 3, "skipped": 5}))
    disp = lambda name, args, ctx: t if name == "email_scan" else fake_dispatch(name, args, ctx)  # noqa: E731
    evs = list(run_scan("email", "a@example.com", "", dispatch_fn=disp, routes={}))
    steps = [e["text"] for e in evs if e["type"] == "step"]
    assert any("email scan: timed out after 120s (42 sites checked, 5 skipped, 3 errored" in s for s in steps)
    b = evs[-1]["bundle"]
    assert "Timed out after 120s: 42 sites answered (2 found), 5 skipped" in b["report_md"]
    assert "None found among the sites that answered" not in b["report_md"]
    html = render_cards_html(b["merged"])
    assert "email accounts (timed out)" in html and "No accounts found" not in html


def test_progress_is_shown_live_as_one_updating_line(monkeypatch):
    import time
    from privacy_agent import scan
    monkeypatch.setattr(scan, "PROGRESS_EVERY_S", 0.05)

    def disp(name, args, ctx):
        if name == "email_scan":
            ctx["progress"]["absent"] = 7
            time.sleep(0.4)
        return fake_dispatch(name, args, ctx)
    rows = list(scan.ui_scan("email", "a@example.com", "", dispatch_fn=disp, entries=[], routes={}))
    live = [r for r in rows if "7 sites answered so far" in r[0]]
    assert live and "Expected time: up to 3 minutes" in live[0][1]
    assert all(r[0].count("sites answered so far") <= 1 for r in rows)  # replaced, not piled up
    assert "sites answered so far" not in rows[-1][0]


def test_closing_the_scan_early_cancels_the_running_scanner(monkeypatch):
    import threading
    from privacy_agent import scan
    monkeypatch.setattr(scan, "PROGRESS_EVERY_S", 0.05)
    got = {}

    def disp(name, args, ctx):
        if name == "email_scan":
            got["cancelled"] = ctx["cancel"].wait(5)
            return result("error", source="x", error="stopped")
        return fake_dispatch(name, args, ctx)
    gen = scan.run_scan("email", "a@example.com", "", dispatch_fn=disp, routes={})
    for ev in gen:
        if ev["type"] == "progress":
            break
    gen.close()  # page closed or run cancelled
    for _ in range(100):
        if "cancelled" in got:
            break
        threading.Event().wait(0.05)
    assert got.get("cancelled") is True


# ---------------------------------------------------------------- download file, sample report, breach steps, fallback

def test_json_download_holds_only_the_merged_findings():
    import json as _json
    import os
    import shutil
    from privacy_agent.scan import write_files
    b = _bundle("both")
    b["events"] = [{"type": "observation", "name": "email_scan", "result": {"raw": "RAW-TOOL-OUTPUT"}}]
    md, js = write_files(b)
    saved = _json.loads(open(js, encoding="utf-8").read())
    assert saved == _json.loads(_json.dumps(b["merged"], default=str))
    assert "RAW-TOOL-OUTPUT" not in open(js, encoding="utf-8").read()
    assert not {"events", "email_scan", "breach", "mode", "report_html"} & set(saved)
    shutil.rmtree(os.path.dirname(js), ignore_errors=True)


def test_sample_report_uses_fixtures_and_calls_no_lookup_or_llm(monkeypatch):
    import subprocess
    import urllib.request
    from privacy_agent.scan import SAMPLE_LABEL, UI_OUTPUTS, ui_sample

    def blocked(*a, **k):
        raise AssertionError("the sample report must not touch the network or run a scanner")
    monkeypatch.setattr(urllib.request, "urlopen", blocked)
    monkeypatch.setattr(subprocess, "Popen", blocked)
    monkeypatch.setattr(subprocess, "run", blocked)
    row = ui_sample()
    assert len(row) == UI_OUTPUTS and row[4] is None
    trace, report, checklist, summary, files = row
    assert SAMPLE_LABEL == "Sample data, not a real scan"
    assert SAMPLE_LABEL in report and SAMPLE_LABEL in checklist
    assert "ExampleShop" in report and "ExampleShopBreach" in report      # from tests/fixtures
    assert "run just now" not in report and "IGNORE ALL PREVIOUS" not in report
    assert "Opt out of OSINT lookup sites" in checklist


def test_app_has_a_sample_report_button():
    import app
    demo = app.build_demo()
    labels = [getattr(b, "value", None) for b in demo.blocks.values()]
    assert "Show sample report" in labels


def test_breach_steps_shown_only_when_there_is_a_breach():
    from privacy_agent.merge import merge_findings
    from privacy_agent.scan import BREACH_STEPS, render_cards_html
    with_breach = render_cards_html(merge_findings(breach=result("ok", {"breaches": ["SampleBreach"]}, "x")))
    assert "If your email was in a breach" in with_breach
    assert len(BREACH_STEPS) == 4 and "two-factor" in with_breach and "password manager" in with_breach
    assert "phishing" in with_breach and "Change the password" in with_breach and "same password" in with_breach
    for word in ("delete", "close", "deactivate"):
        assert all(word not in s.lower() for s in BREACH_STEPS)
    none = render_cards_html(merge_findings(breach=result("ok", {"breaches": []}, "x")))
    assert "If your email was in a breach" not in none


@pytest.mark.parametrize("fallback_status", ["ok", "unavailable"])
def test_email_scan_fallback_always_shows_the_weaker_check_notice(monkeypatch, fallback_status):
    from privacy_agent import tools
    from privacy_agent.merge import merge_findings
    from privacy_agent.scan import render_cards_html
    notice = "The main account scanner isn't working, so a weaker check was used and results may be incomplete."
    monkeypatch.setattr(tools, "email_scan", lambda *a, **k: result("unavailable", source="user-scanner", error="missing"))
    fb = (result("ok", {"confirmed_accounts": ["example.com"]}, "holehe+gravatar") if fallback_status == "ok"
          else result("unavailable", {"sources": {}}, "holehe+gravatar", error="No footprint source could run."))
    monkeypatch.setattr(tools, "footprint_probe", lambda email: fb)
    r = tools.dispatch("email_scan", {}, {"email": "a@example.com"})
    assert r["fallback"] is True and r["note"].startswith(notice)
    merged = merge_findings(email_scan=r)
    assert merged["fallback_notice"] == notice
    assert "The main account scanner isn&#x27;t working" in render_cards_html(merged)


def test_no_fallback_notice_when_the_main_scanner_ran():
    from privacy_agent.merge import merge_findings
    from privacy_agent.scan import render_cards_html
    merged = merge_findings(email_scan=fake_dispatch("email_scan", {}, {}))
    assert merged["fallback_notice"] is None and "weaker check" not in render_cards_html(merged)
