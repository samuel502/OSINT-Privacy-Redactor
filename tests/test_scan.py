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
    rows = list(ui_agent("a@example.com", backend, dispatch_fn=_agent_dispatch, entries=[], routes={}))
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
    rows = list(ui_agent("a@example.com", backend, max_steps=2, dispatch_fn=_agent_dispatch,
                         entries=[], routes={}))
    assert "step limit" in rows[-1][3]


def test_ui_agent_bad_email_and_backend_error_are_shown_not_raised():
    from privacy_agent.llm import ModelTurn, ScriptedBackend
    from privacy_agent.scan import ui_agent
    rows = list(ui_agent("nope", ScriptedBackend([]), dispatch_fn=_agent_dispatch, entries=[], routes={}))
    assert rows[-1][0].startswith("**Error:**")
    rows = list(ui_agent("a@example.com", ScriptedBackend([]), dispatch_fn=_agent_dispatch,
                         entries=[], routes={}))
    assert "failed" in rows[-1][1].lower()


def test_prompt_forbids_invented_links_and_account_deletion():
    from privacy_agent.agent import SYSTEM_PROMPT
    assert "ONLY if it is in a tool result" in SYSTEM_PROMPT
    assert "Do not tell the user to delete" in SYSTEM_PROMPT and "Never draft requests for accounts email_scan found that were not in a breach" in SYSTEM_PROMPT and "under 200 words" in SYSTEM_PROMPT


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
    summary = list(ui_agent("a@example.com", backend, dispatch_fn=_agent_dispatch,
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
    summary = list(ui_agent("a@example.com", backend, dispatch_fn=_failed_breach_dispatch,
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


def test_agent_extras_says_how_many_breached_services_got_a_draft_in_one_line():
    from privacy_agent.scan import agent_extras
    ev = [{"type": "observation", "name": "breach_lookup",
           "result": {"status": "ok", "data": {"breaches": [{"name": "8fit"}, {"name": "Deezer"}]}}},
          {"type": "observation", "name": "draft_erasure_request",
           "result": {"status": "ok", "data": {"platform": "8fit.com", "body": "B"}}}]
    out = agent_extras(ev, [])
    assert "Drafts were made for 1 of 2 breached services." in out
    assert "No draft was made for" not in out and "Deezer" not in out.split("Drafts were made")[1]


def test_agent_extras_draft_count_uses_the_real_breach_total():
    from privacy_agent.scan import agent_extras
    ev = [{"type": "observation", "name": "breach_lookup",
           "result": {"status": "ok", "data": {"breach_count": 250,
                                                "breaches": [f"Breach{i}" for i in range(100)]}}}]
    out = agent_extras(ev, [])
    assert "Drafts were made for 0 of 250 breached services." in out
    assert "showing the first 100 of 250" in out
    assert "Drafts were made" not in agent_extras([], [])  # no breach check: no line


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


# ---------------------------------------------------------------- jurisdiction, breach totals, not-run labels

def test_written_request_cites_all_three_laws():
    from privacy_agent.scan import written_request
    txt = written_request("Epieos")
    assert "General Data Protection Regulation" in txt and "UK GDPR" in txt and "1798.105" in txt
    assert "whichever applies to me" in txt and "[YOUR EMAIL ADDRESS]" in txt


def test_no_jurisdiction_parameter_anywhere():
    import inspect
    from privacy_agent.agent import run_agent
    from privacy_agent.scan import ui_agent
    for fn in (run_agent, ui_agent):
        assert "jurisdiction" not in inspect.signature(fn).parameters, fn.__name__
    src = (__import__("pathlib").Path(__file__).resolve().parents[1] / "app.py").read_text(encoding="utf-8")
    assert "JURISDICTIONS" not in src and "Jurisdiction" not in src


def test_approved_links_include_registry_opt_out_emails():
    from privacy_agent.scan import approved_links, strip_unapproved_links
    allowed = approved_links([{"opt_out_url": "https://good.example/opt-out", "opt_out_email": "privacy@good.example"}])
    out, removed = strip_unapproved_links("Write to privacy@good.example or support@made-up.example.", allowed)
    assert "privacy@good.example" in out and removed == ["support@made-up.example"]


def test_ui_agent_keeps_an_opt_out_email_from_playbooks_json():
    from privacy_agent.llm import ModelTurn, ScriptedBackend, ToolCall
    from privacy_agent.scan import ui_agent
    addr = next(e["opt_out_email"] for e in load_entries() if e.get("opt_out_email"))
    backend = ScriptedBackend([ModelTurn(calls=[ToolCall("breach_lookup")]),
                               ModelTurn(text=f"Email {addr} to opt out.")])
    summary = list(ui_agent("a@example.com", backend, dispatch_fn=_agent_dispatch, entries=[], routes={}))[-1][3]
    assert f"Email {addr} to opt out." in summary and "Removed" not in summary


def _breach_merged(total=250, listed=100):
    from privacy_agent.merge import merge_findings
    return merge_findings(breach=result("ok", {"breach_count": total,
                                               "breaches": [f"Breach{i}" for i in range(listed)]}, "x"))


def test_report_counts_show_the_real_breach_total_and_the_cut():
    from privacy_agent.scan import render_cards_html, render_exposure
    m = _breach_merged()
    assert m["summary"]["breaches"] == 250 and len(m["breaches"]) == 100
    html, md = render_cards_html(m), render_exposure(m)
    assert "<b>250</b> breaches" in html and "showing the first 100 of 250" in html
    assert "Breaches: **250**" in md and "showing the first 100 of 250" in md
    small = _breach_merged(total=2, listed=2)
    assert "showing the first" not in render_cards_html(small) + render_exposure(small)


def test_breach_status_line_uses_breach_count_and_says_showing_first_100():
    from privacy_agent.scan import breach_status_line
    ev = [{"type": "observation", "name": "breach_lookup",
           "result": result("ok", {"breach_count": 250, "breaches": [f"B{i}" for i in range(100)]}, "x")}]
    line = breach_status_line(ev)
    assert line.startswith("Breach check: 250 breaches found") and "(showing the first 100 of 250)" in line


def test_checks_that_did_not_run_say_so_instead_of_zero():
    from privacy_agent.merge import merge_findings
    from privacy_agent.scan import BREACH_NOT_RUN, USER_NOT_RUN, render_cards_html, render_exposure
    email_only = merge_findings(email_scan=result("ok", {"hits": [], "checked": 3}, "user-scanner"))
    html, md = render_cards_html(email_only), render_exposure(email_only)
    for out in (html, md):
        assert USER_NOT_RUN in out and BREACH_NOT_RUN in out
    assert "<b>0</b> possible" not in html and "<b>0</b> breaches" not in html
    assert "Possible matches: **0**" not in md and "Breaches: **0**" not in md
    ran = merge_findings(username_scans=[result("ok", {"hits": []}, "u")], breach=result("ok", {"breaches": []}, "x"))
    html, md = render_cards_html(ran), render_exposure(ran)
    assert "<b>0</b> possible matches" in html and "<b>0</b> breaches" in html
    assert USER_NOT_RUN not in html + md and BREACH_NOT_RUN not in html + md
    failed = merge_findings(breach=result("error", source="x", error="HTTP 500"))
    assert BREACH_NOT_RUN in render_cards_html(failed)


def _box(html: str, title: str) -> str:
    start = html.index(f"<b>{title}</b>")
    return html[start:html.index('<div class="box">', start) if '<div class="box">' in html[start:] else None]


def test_summary_boxes_use_confirmed_accounts_only():
    from privacy_agent.merge import merge_findings
    from privacy_agent.scan import ONLY_POSSIBLE, render_cards_html
    email = result("ok", {"hits": [{"site": "Etsy", "url": "https://www.etsy.com", "source": "user-scanner",
                                    "details": {"name": "Sample Owner", "username": "sampleowner"},
                                    "avatar": "https://img.example/owner.png"}]}, "user-scanner")
    user = result("ok", {"hits": [{"site": "Medium", "url": "https://medium.com/@stranger", "source": "user-scanner",
                                   "details": {"name": "Some Stranger", "username": "stranger"},
                                   "avatar": "https://img.example/stranger.png"}]}, "user-scanner")
    html = render_cards_html(merge_findings(email_scan=email, username_scans=[user]))
    for title in ("Names shown by sites", "Usernames", "Profile pictures"):
        box = _box(html, title)
        assert "Stranger" not in box and "stranger" not in box, title
    assert "Sample Owner" in _box(html, "Names shown by sites") and "sampleowner" in _box(html, "Usernames")
    assert "owner.png" in _box(html, "Profile pictures")
    assert "stranger" in html  # the possible match still has its own card


def test_summary_boxes_say_only_possible_matches_when_no_confirmed_values():
    from privacy_agent.merge import merge_findings
    from privacy_agent.scan import ONLY_POSSIBLE, render_cards_html
    user = result("ok", {"hits": [{"site": "Medium", "url": "https://medium.com/@stranger", "source": "user-scanner",
                                   "details": {"name": "Some Stranger", "username": "stranger"},
                                   "avatar": "https://img.example/stranger.png"}]}, "user-scanner")
    html = render_cards_html(merge_findings(username_scans=[user]))
    for title in ("Names shown by sites", "Usernames", "Profile pictures"):
        box = _box(html, title)
        assert ONLY_POSSIBLE in box and "stranger.png" not in box and "Some Stranger" not in box, title
    nothing = render_cards_html(merge_findings(email_scan=result("ok", {"hits": []}, "user-scanner")))
    assert ONLY_POSSIBLE not in nothing and "none reported" in _box(nothing, "Usernames")


def test_ui_agent_shows_starting_notice_before_the_first_model_call():
    from privacy_agent.llm import ModelTurn, ScriptedBackend
    from privacy_agent.scan import ui_agent

    class Watch(ScriptedBackend):
        def generate(self, allow_tools=True):
            seen.append(len(rows))
            return super().generate(allow_tools)

    seen, rows = [], []
    for r in ui_agent("a@example.com", Watch([ModelTurn(text="done")]), dispatch_fn=_agent_dispatch,
                      entries=[], routes={}):
        rows.append(r)
    assert seen and seen[0] == 1  # one row was already on the page when the model was first called
    assert "Agent starting..." in rows[0][1] and "notebook open" in rows[0][1]


def test_user_facing_text_mentions_the_notebook_not_a_terminal():
    import pathlib
    from privacy_agent import banner
    from privacy_agent import scan
    root = pathlib.Path(__file__).resolve().parents[1]
    assert "terminal" not in (" ".join(scan.AGENT_RUNNING + scan.AGENT_STARTING)).lower()
    assert "notebook open" in scan.AGENT_RUNNING[1]
    assert "local-first" not in banner.banner_html()
    assert "terminal" not in (root / "app.py").read_text(encoding="utf-8").lower()


def test_gradio_report_lists_errored_and_skipped_sites_as_not_checked():
    """Replaces the old report.py test: both Gradio renderers count errored and skipped sites as NOT checked."""
    from privacy_agent.merge import merge_findings
    from privacy_agent.scan import render_cards_html, render_exposure
    d = {"hits": [], "hit_count": 0, "checked": 7, "absent": 7, "errors": 2, "skipped": 1,
         "error_sites": ["BlockedA", "BlockedB"], "skipped_sites": ["LoudSite"]}
    merged = merge_findings(email_scan=result("ok", d, "user-scanner"))
    html, md = render_cards_html(merged), render_exposure(merged)
    for out in (html, md):
        assert "Could not check" in out
        assert "2 sites errored or were blocked during the email scan and were not checked." in out
        assert "1 site was skipped in the email scan because checking it" in out
    assert "BlockedA" in html and "BlockedB" in html and "LoudSite" in html
    assert "Sites that errored or blocked the check (2)" in html
    assert "Sites skipped to avoid sending a password-reset email (1)" in html


def test_holehe_fallback_errored_and_rate_limited_sites_are_not_checked():
    from privacy_agent.merge import merge_findings
    from privacy_agent.scan import render_cards_html, render_exposure
    fb = result("ok", {"confirmed_accounts": ["sample.example"], "rate_limited_or_unchecked": ["a.example"],
                       "errored": ["b.example", "c.example"],
                       "holehe_counts": {"registered": 1, "not_registered": 7, "rate_limited": 1}}, "holehe")
    fb["fallback"] = True
    merged = merge_findings(email_scan=fb)
    assert merged["not_checked"]["email_errors"] == ["b.example", "c.example", "a.example"]
    html, md = render_cards_html(merged), render_exposure(merged)
    for out in (html, md):
        assert "2 sites errored during the fallback email check and were not checked." in out
        assert "1 site rate-limited or did not answer the fallback email check and was not checked." in out
    assert "Sites that errored or blocked the check (3)" in html
    assert all(d in html for d in ("a.example", "b.example", "c.example"))
    assert merged["summary"]["confirmed"] == 1  # the confirmed account is still shown
    clean = merge_findings(email_scan=result("ok", {"confirmed_accounts": [], "errored": [],
                                                    "rate_limited_or_unchecked": []}, "holehe"))
    assert clean["could_not_check"] == [] and clean["not_checked"]["email_errors"] == []


# ---------------------------------------------------------------- pivot checkbox, counts, singular wording

@pytest.mark.parametrize("mode,email_vis,user_vis,pivot_vis", [
    ("email", True, False, True), ("both", True, True, True), ("username", False, True, False)])
def test_pivot_checkbox_shown_only_when_an_email_is_scanned(mode, email_vis, user_vis, pivot_vis):
    from app import show_fields
    e, u, p = show_fields(mode)
    assert (e["visible"], u["visible"], p["visible"]) == (email_vis, user_vis, pivot_vis)


def test_pivot_checkbox_is_wired_to_the_mode_radio():
    import app
    demo = app.build_demo()
    pivot = next(b for b in demo.blocks.values() if str(getattr(b, "label", "")).startswith("Also search the usernames"))
    outputs = [o for dep in demo.config["dependencies"] for o in dep["outputs"]]
    assert pivot._id in outputs


def _many_email_hits(n, dup_every=0):
    """n synthetic email hits; every dup_every-th one reuses the previous hit's domain."""
    hits = []
    for i in range(n):
        dom = f"site{i - 1}.example" if dup_every and i and i % dup_every == 0 else f"site{i}.example"
        hits.append({"site": f"Site{i}", "category": "x", "url": f"https://{dom}/login",
                     "label": "registered", "source": "user-scanner"})
    return result("ok", {"hits": hits, "hit_count": n, "checked": 124, "absent": 124 - n,
                         "errors": 0, "skipped": 0}, "user-scanner")


def test_trace_found_count_equals_report_confirmed_when_there_are_more_than_60_hits():
    """Regression: 88 hits in the trace but 60 cards, because parse_rows kept only the first 60 hits."""
    from privacy_agent.merge import merge_findings
    from privacy_agent.scan import render_cards_html, status_text
    from privacy_agent.tools.userscan import parse_rows
    rows = [{"site_name": f"Site{i}", "category": "x", "url": f"https://site{i}.example/login", "status": "Registered"}
            for i in range(88)] + [{"site_name": f"Gone{i}", "status": "Not Registered"} for i in range(36)]
    data = parse_rows(rows, "email")
    assert len(data["hits"]) == data["hit_count"] == 88
    res = result("ok", data, "user-scanner")
    assert "124 sites checked, 88 found" in status_text(res)
    merged = merge_findings(email_scan=res)
    assert merged["summary"]["confirmed"] == 88
    assert "<b>88</b> confirmed accounts" in render_cards_html(merged)


def test_report_explains_when_two_hits_are_the_same_service():
    from privacy_agent.merge import merge_findings
    from privacy_agent.scan import duplicates_line, render_cards_html, render_exposure
    merged = merge_findings(email_scan=_many_email_hits(10, dup_every=5))  # hit 5 reuses site4's domain
    s = merged["summary"]
    assert (s["email_hits"], s["email_duplicates"], s["confirmed"]) == (10, 1, 9)
    line = duplicates_line(s)
    assert "found 10 sites; 1 of them was the same service" in line and "gives 9 accounts" in line
    assert line in render_exposure(merged) and "same service as another hit" in render_cards_html(merged)
    assert duplicates_line(merge_findings(email_scan=_many_email_hits(3))["summary"]) == ""


def test_singular_wording_when_a_count_is_one():
    from privacy_agent.merge import merge_findings
    from privacy_agent.scan import render_cards_html, render_exposure, status_text
    d = {"hits": [{"site": "A", "url": "https://a.example", "label": "registered", "source": "s"}],
         "hit_count": 1, "checked": 1, "absent": 0, "errors": 1, "skipped": 1,
         "error_sites": ["B"], "skipped_sites": ["C"]}
    res = result("ok", d, "user-scanner")
    assert "done (1 site checked, 1 found" in status_text(res)
    merged = merge_findings(email_scan=res, breach=result("ok", {"breach_count": 1, "breaches": ["X"]}, "x"),
                            username_scans=[result("ok", {"hits": [{"site": "U", "url": "https://u.example"}],
                                                          "errors": 1}, "user-scanner")])
    html, md = render_cards_html(merged), render_exposure(merged)
    for out in (html, md):
        assert "1 site errored or was blocked during the email scan and was not checked." in out
        assert "1 site was skipped in the email scan because checking it" in out
        assert "1 site errored or was blocked during a username search and was not checked." in out
        assert "1 sites" not in out
    assert "<b>1</b> confirmed account," in html and "<b>1</b> possible match," in html and "<b>1</b> breach." in html


def test_userscan_notes_use_singular_for_one(monkeypatch):
    from privacy_agent.tools import userscan
    monkeypatch.setattr(userscan, "_installed", lambda: True)
    monkeypatch.setattr(userscan, "_run", lambda *a, **k: [{"site_name": "A", "status": "Registered"},
                                                           {"site_name": "B", "status": "Error"},
                                                           {"site_name": "C", "status": "Skipped"}])
    note = userscan.email_scan("someone@example.com")["note"]
    assert "1 site errored or was blocked and is NOT counted" in note
    assert "1 site skipped because checking it can" in note and "1 sites" not in note
    t = userscan.timeout_result(userscan.ScanTimeout(5, {"found": 1, "absent": 0, "errors": 0, "skipped": 0}))
    assert "1 site answered" in t["error"]


def test_agent_summary_draft_count_is_singular_for_one_breach():
    from privacy_agent.scan import agent_extras
    events = [{"type": "observation", "name": "breach_lookup",
               "result": result("ok", {"breach_count": 1, "breaches": ["X"]}, "x")}]
    assert "Drafts were made for 0 of 1 breached service." in agent_extras(events, [])


# ---- warning when the answer claims a draft that was not made ----

def _draft_claim_run(final_text):
    """SYNTHETIC: Canva and Adobe are breached, Canva is a confirmed account; only Canva gets a draft."""
    from privacy_agent.llm import ModelTurn, ScriptedBackend, ToolCall
    from privacy_agent.scan import ui_agent
    from privacy_agent.tools.erasure import draft_erasure_request

    def dispatch_fn(name, args, ctx):
        if name == "email_scan":
            hits = [{"site": "Canva", "category": "c", "url": "https://www.canva.com/login",
                     "label": "registered", "source": "user-scanner"}]
            return result("ok", {"hits": hits, "hit_count": 1, "checked": 5, "absent": 4,
                                 "errors": 0, "skipped": 0}, "user-scanner")
        if name == "breach_lookup":
            return result("ok", {"breach_count": 2, "breaches": ["Canva", "Adobe"]}, "fake")
        if name == "draft_erasure_request":
            return draft_erasure_request(ctx["email"], args["platform_domain"])
        return result("ok", {}, "fake")

    backend = ScriptedBackend([
        ModelTurn(calls=[ToolCall("email_scan"), ToolCall("breach_lookup")]),
        ModelTurn(calls=[ToolCall("draft_erasure_request", {"platform_domain": "canva.com"})]),
        ModelTurn(text=final_text),
    ])
    return list(ui_agent("a@example.com", backend, dispatch_fn=dispatch_fn, entries=[], routes={}))[-1][3]


def test_ui_agent_warns_when_the_answer_claims_a_draft_that_was_not_made():
    summary = _draft_claim_run("Two breaches. I drafted erasure requests for Canva and Adobe.")
    assert summary.startswith("> **Warning:** the agent's answer says a draft was made for Adobe, "
                              "but no draft was produced for it.")
    assert summary.index("draft was made for Adobe") < summary.index("Two breaches")  # above the answer
    assert "Canva, " not in summary.split("\n\n")[0]  # Canva really has a draft


def test_ui_agent_no_draft_warning_for_true_or_negated_claims():
    for text in ("I drafted an erasure request for Canva.",
                 "A draft was made for Canva. No draft was made for Adobe.",
                 "Adobe was in a breach. Canva has a draft below."):
        assert "no draft was produced" not in _draft_claim_run(text), text


def test_unbacked_draft_claims_counts_a_failed_draft_as_not_made():
    from privacy_agent.scan import unbacked_draft_claims
    events = [{"type": "observation", "name": "draft_erasure_request",
               "result": result("error", source="template", error="failed")}]
    merged = {"breaches": ["Canva"], "accounts": [{"site": "Spotify"}]}
    assert unbacked_draft_claims("Drafts are ready for Canva and Spotify.", events, merged) == ["Canva", "Spotify"]
    assert unbacked_draft_claims("Canva was breached.", events, merged) == []
