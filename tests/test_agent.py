import json

from privacy_agent.agent import format_event, run_agent
from privacy_agent.llm import ModelTurn, ScriptedBackend, ToolCall
from privacy_agent.schema import result


def fake_dispatch_factory(log):
    def fake(name, args, ctx):
        log.append((name, args, ctx["email"]))
        return result("ok", {"echo": name}, "fake")
    return fake


def test_loop_runs_tools_then_finishes_and_feeds_observations_back():
    log = []
    backend = ScriptedBackend([
        ModelTurn(calls=[ToolCall("email_scan"), ToolCall("breach_lookup")]),
        ModelTurn(calls=[ToolCall("search_playbooks", {"query": "github.com"})]),
        ModelTurn(text="Plan: delete GitHub."),
    ])
    events = list(run_agent("me@example.com", backend, dispatch_fn=fake_dispatch_factory(log)))
    assert [e["type"] for e in events].count("tool_call") == 3
    assert events[-1] == {"type": "final", "step": 3, "text": "Plan: delete GitHub."}
    first = backend.seen[0][0][1]  # marked string: header line, JSON body, end marker
    assert len(backend.seen) == 2 and json.loads(first.splitlines()[1])["data"]["echo"] == "email_scan"


def test_email_is_pinned_and_not_sent_to_the_model():
    log = []
    backend = ScriptedBackend([
        ModelTurn(calls=[ToolCall("email_scan", {"email": "victim@other.com"})]),
        ModelTurn(text="done"),
    ])
    list(run_agent("me@example.com", backend, dispatch_fn=fake_dispatch_factory(log)))
    assert log[0][2] == "me@example.com"
    assert "me@example.com" not in backend.user and "me@example.com" not in backend.system


def test_repeated_identical_call_is_cached():
    log = []
    backend = ScriptedBackend([
        ModelTurn(calls=[ToolCall("breach_lookup")]),
        ModelTurn(calls=[ToolCall("breach_lookup")]),
        ModelTurn(text="ok"),
    ])
    list(run_agent("me@example.com", backend, dispatch_fn=fake_dispatch_factory(log)))
    assert len(log) == 1


def test_step_limit_stops_runaway_model():
    backend = ScriptedBackend([ModelTurn(calls=[ToolCall("search_playbooks", {"query": str(i)})]) for i in range(20)])
    events = list(run_agent("me@example.com", backend, max_steps=3,
                            dispatch_fn=fake_dispatch_factory([])))
    assert events[-1]["type"] == "final" and events[-1]["truncated"] is True


def test_backend_failure_becomes_error_event():
    events = list(run_agent("me@example.com", ScriptedBackend([])))
    assert events[-1]["type"] == "error"


def test_invalid_email_rejected_before_anything_runs():
    import pytest
    with pytest.raises(ValueError):
        list(run_agent("--help", ScriptedBackend([])))


def test_format_event_truncates_long_observations():
    big = result("ok", {"x": "y" * 5000})
    out = format_event({"type": "observation", "name": "t", "result": big})
    assert "truncated" in out and len(out) < 2000


# ---- Groq backend, tested with a fake client (no network) ----
import copy
from types import SimpleNamespace as NS

from privacy_agent.llm import GroqBackend, LLMError, make_backend


class _FakeGroq:
    def __init__(self, messages_out):
        self.out, self.calls = list(messages_out), []
        self.chat = NS(completions=NS(create=self._create))

    def _create(self, **kw):
        self.calls.append({"messages": copy.deepcopy(kw["messages"]), "tools": kw["tools"]})  # as sent then
        return NS(choices=[NS(message=self.out.pop(0))])


def _tc(id_, name, args="{}"):
    return NS(id=id_, function=NS(name=name, arguments=args))


def test_groq_backend_roundtrips_tool_calls_and_truncates_observations():
    client = _FakeGroq([NS(content=None, tool_calls=[_tc("c1", "breach_lookup")]),
                        NS(content="All done.", tool_calls=None)])
    events = list(run_agent("me@example.com", GroqBackend(client=client),
                            dispatch_fn=lambda n, a, c: result("ok", {"big": "x" * 9000}, "fake")))
    assert events[-1]["text"] == "All done."
    second = client.calls[1]["messages"]
    tool_msgs = [m for m in second if m["role"] == "tool"]
    assert tool_msgs and tool_msgs[-1]["tool_call_id"] == "c1"
    assert any(m["role"] == "assistant" and m.get("tool_calls") and m["tool_calls"][0]["id"] == "c1" for m in second)
    assert len(tool_msgs[-1]["content"]) < 4100 and "truncated" in tool_msgs[-1]["content"]
    assert all(t["type"] == "function" and "parameters" in t["function"] for t in client.calls[0]["tools"])
    assert "me@example.com" not in str(client.calls[0]["messages"])


def test_groq_bad_tool_arguments_become_empty_args():
    client = _FakeGroq([NS(content="", tool_calls=[_tc("c1", "search_playbooks", "{not json")])])
    b = GroqBackend(client=client)
    b.start("s", "u")
    assert b.generate().calls[0].args == {}


def test_make_backend_selection(monkeypatch):
    import pytest
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with pytest.raises(LLMError, match="API key"):
        make_backend()
    with pytest.raises(LLMError, match="Groq"):
        make_backend("groq")
    with pytest.raises(LLMError, match="Unknown provider"):
        make_backend("nope")


def test_last_step_forces_a_final_answer_instead_of_stopping_silently():
    turns = [ModelTurn(calls=[ToolCall("search_playbooks", {"query": str(i)})]) for i in range(2)]
    turns.append(ModelTurn(text="Plan from what I have."))
    backend = ScriptedBackend(turns)
    events = list(run_agent("me@example.com", backend, max_steps=3,
                            dispatch_fn=fake_dispatch_factory([])))
    assert events[-1]["type"] == "final" and events[-1]["text"] == "Plan from what I have."
    assert events[-1].get("forced") is True
    assert backend.last_allow_tools is False and backend.notes


def test_forced_turn_that_still_calls_tools_ends_honestly():
    backend = ScriptedBackend([ModelTurn(calls=[ToolCall("breach_lookup")]) for _ in range(5)])
    events = list(run_agent("me@example.com", backend, max_steps=2,
                            dispatch_fn=fake_dispatch_factory([])))
    assert events[-1]["type"] == "final" and events[-1]["truncated"] is True


def test_facts_note_is_computed_in_code_and_fed_back():
    from privacy_agent.agent import facts_note
    esc = result("ok", {"hits": [{"site": "A", "category": "c", "url": "https://a.example", "label": "registered",
                                  "source": "s"}], "hit_count": 1, "checked": 3, "absent": 2, "errors": 4,
                         "skipped": 5}, "user-scanner")
    br = result("ok", {"breaches": [{"name": "SampleBreach"}]}, "x")
    cache = {("email_scan", "{}"): esc, ("breach_lookup", "{}"): br}
    f = facts_note(cache)
    assert "confirmed accounts: 1" in f and "4 errored, 5 skipped" in f and "SampleBreach" in f
    assert facts_note({}) == ""


def test_run_agent_gives_the_model_the_facts_after_tools_run():
    backend = ScriptedBackend([ModelTurn(calls=[ToolCall("breach_lookup")]), ModelTurn(text="done")])

    def disp(name, args, ctx):
        return result("ok", {"breaches": [{"name": "SampleBreach"}]}, "x")
    list(run_agent("me@example.com", backend, dispatch_fn=disp))
    assert any("SampleBreach" in n and "FACTS" in n for n in backend.notes)
    
def test_undeclared_tool_is_refused_in_code():
    log = []
    backend = ScriptedBackend([
        ModelTurn(calls=[ToolCall("footprint_probe"), ToolCall("made_up_tool")]),
        ModelTurn(text="done"),
    ])
    events = list(run_agent("me@example.com", backend, dispatch_fn=fake_dispatch_factory(log)))
    assert log == []  # the dispatcher was never reached
    obs = [e for e in events if e["type"] == "observation"]
    assert [o["result"]["status"] for o in obs] == ["error", "error"]


def test_system_prompt_has_no_verified_or_researched_labels():
    from privacy_agent.agent import SYSTEM_PROMPT
    assert "researched, not tested" not in SYSTEM_PROMPT and "verified" not in SYSTEM_PROMPT.lower()


def test_system_prompt_caps_drafts_and_prefers_confirmed_accounts():
    from privacy_agent.agent import MAX_DRAFTS, SYSTEM_PROMPT
    assert "EACH breached service" not in SYSTEM_PROMPT
    assert f"up to {MAX_DRAFTS} breached services" in SYSTEM_PROMPT
    assert "also appear among the confirmed accounts" in SYSTEM_PROMPT


def test_facts_note_uses_the_real_breach_total():
    from privacy_agent.agent import facts_note
    cache = {("breach_lookup", "{}"): result("ok", {"breach_count": 250,
                                                     "breaches": [f"B{i}" for i in range(100)]}, "x")}
    note = facts_note(cache)
    assert "breaches: 250 total" in note and "showing the first 100 of 250" in note
    small = facts_note({("breach_lookup", "{}"): result("ok", {"breach_count": 2, "breaches": ["A", "B"]}, "x")})
    assert "breaches: 2 total: A, B" in small and "showing the first" not in small


def test_user_prompt_has_no_jurisdiction():
    backend = ScriptedBackend([ModelTurn(text="done")])
    list(run_agent("me@example.com", backend))
    assert "jurisdiction" not in backend.user.lower()


def test_groq_client_gets_a_60_second_timeout(monkeypatch):
    import sys
    import types
    from privacy_agent import llm
    seen = {}

    class FakeGroq:
        def __init__(self, **kw):
            seen.update(kw)

    monkeypatch.setitem(sys.modules, "groq", types.SimpleNamespace(Groq=FakeGroq))
    llm.GroqBackend(api_key="gsk_sample_not_a_real_key")
    assert seen["timeout"] == llm.GROQ_TIMEOUT_S == 60 and seen["max_retries"] == 0


def test_groq_timeout_fails_with_a_clear_message():
    import pytest
    from types import SimpleNamespace as NS
    from privacy_agent.llm import GroqBackend, LLMError

    class APITimeoutError(Exception):
        pass

    def hang(**kw):
        raise APITimeoutError("Request timed out.")

    client = NS(chat=NS(completions=NS(create=hang)))
    b = GroqBackend(client=client)
    b.start("s", "u")
    with pytest.raises(LLMError, match="no answer within 60 seconds"):
        b.generate()


def test_search_playbooks_reaches_the_model_without_verified_fields():
    from privacy_agent.tools import dispatch
    backend = ScriptedBackend([
        ModelTurn(calls=[ToolCall("search_playbooks", {"queries": ["emailosint.org", "haveibeenpwned.com"]}),
                         ToolCall("search_playbooks", {"query": "epieos.com"})]),
        ModelTurn(text="done"),
    ])
    events = list(run_agent("me@example.com", backend, dispatch_fn=dispatch))
    seen = json.dumps([[obs for _, obs in batch] for batch in backend.seen])
    assert "emailosint" in seen and "epieos" in seen and "opt_out_url" in seen
    assert "verified" not in seen  # neither verified nor last_verified
    # The app's own copy (trace, report) still has the fields.
    obs = [e["result"] for e in events if e["type"] == "observation"]
    batch = obs[0]["data"]["results"]
    assert all("verified" in m and "last_verified" in m for ms in batch.values() for m in ms)
    assert all("verified" in m for m in obs[1]["data"]["matches"])


def _esc(*sites):
    hits = [{"site": s, "category": "c", "url": f"https://www.{s.lower()}.com/login", "label": "registered",
             "source": "user-scanner"} for s in sites]
    return result("ok", {"hits": hits, "hit_count": len(hits), "checked": 10, "absent": 10 - len(hits),
                         "errors": 0, "skipped": 0}, "user-scanner")


def test_facts_note_lists_breached_services_that_are_also_confirmed_accounts():
    from privacy_agent.agent import facts_note
    cache = {("email_scan", "{}"): _esc("Canva", "Spotify", "Duolingo"),
             ("breach_lookup", "{}"): result("ok", {"breach_count": 3,
                                                    "breaches": ["Canva", "Adobe", "duolingo.com"]}, "x")}
    f = facts_note(cache)
    assert "breached services that also match a confirmed account: Canva (canva.com), duolingo.com (duolingo.com)" in f
    assert "Adobe (" not in f and "Spotify (" not in f
    no_overlap = {("email_scan", "{}"): _esc("Spotify"),
                  ("breach_lookup", "{}"): result("ok", {"breaches": ["Adobe"]}, "x")}
    assert "also match a confirmed account" not in facts_note(no_overlap)


def test_facts_overlap_list_is_capped_at_max_drafts():
    from privacy_agent.agent import MAX_DRAFTS, facts_note
    names = [f"Svc{i}" for i in range(MAX_DRAFTS + 3)]
    cache = {("email_scan", "{}"): _esc(*names),
             ("breach_lookup", "{}"): result("ok", {"breaches": names}, "x")}
    f = facts_note(cache)
    assert f"(first {MAX_DRAFTS} of {MAX_DRAFTS + 3})" in f
    assert f"Svc{MAX_DRAFTS - 1} (" in f and f"Svc{MAX_DRAFTS} (" not in f


def test_overlap_domains_pass_the_draft_rule():
    """Each domain the FACTS note offers is one blocked_reason accepts."""
    from privacy_agent.agent import blocked_reason, breached_confirmed
    from privacy_agent.merge import merge_findings
    br = result("ok", {"breaches": ["Canva"]}, "x")
    pairs = breached_confirmed(merge_findings(email_scan=_esc("Canva"), breach=br))
    assert pairs == [("Canva", "canva.com")]
    call = ToolCall("draft_erasure_request", {"platform_domain": pairs[0][1]})
    assert blocked_reason(call, {("breach_lookup", "{}"): br}, {}) is None


def test_system_prompt_drafts_every_overlap_service_up_to_eight():
    from privacy_agent.agent import MAX_DRAFTS, SYSTEM_PROMPT
    assert MAX_DRAFTS == 8
    assert 'lists "breached services that also match a confirmed account"' in SYSTEM_PROMPT
    assert "call draft_erasure_request for EACH service on that list, up to 8" in SYSTEM_PROMPT


def test_system_prompt_forbids_telling_the_user_to_request_more_drafts():
    from privacy_agent.agent import SYSTEM_PROMPT
    assert "Never tell the user to generate, request or ask for more drafts themselves" in SYSTEM_PROMPT
    assert "the app has no way to make more drafts" in SYSTEM_PROMPT


def test_model_sees_at_most_model_max_hits_but_counts_stay_real():
    from privacy_agent.agent import MODEL_MAX_HITS, model_view
    hits = [{"site": f"S{i}", "url": f"https://s{i}.example", "avatar": "https://a"} for i in range(MODEL_MAX_HITS + 28)]
    obs = result("ok", {"hits": hits, "hit_count": len(hits)}, "user-scanner")
    v = model_view("email_scan", obs)
    assert len(v["data"]["hits"]) == MODEL_MAX_HITS and v["data"]["hit_count"] == MODEL_MAX_HITS + 28
    assert v["data"]["hits_shown"] == f"first {MODEL_MAX_HITS} of {MODEL_MAX_HITS + 28}"
    assert len(obs["data"]["hits"]) == MODEL_MAX_HITS + 28  # the tool result itself is not cut
    assert "hits_shown" not in model_view("email_scan", result("ok", {"hits": hits[:3]}, "x"))["data"]


# ---- request size stays under Groq's free-tier limit (8000 tokens, error 413) ----

def test_full_run_keeps_every_groq_request_under_the_token_budget():
    """Scripted run: email_scan, breach_lookup (215 breaches), search_playbooks, 8 drafts. SYNTHETIC data."""
    import json as _json

    from privacy_agent.llm import REQUEST_TOKEN_BUDGET, estimate_tokens
    from privacy_agent.tools import dispatch as real_dispatch

    sites = [f"Site{i}" for i in range(80)]
    breaches = [f"Site{i}" for i in range(8)] + [f"SampleLeak{i}" for i in range(207)]
    assert len(breaches) == 215

    def dispatch_fn(name, args, ctx):
        if name == "email_scan":
            return _esc(*sites)
        if name == "breach_lookup":  # the real tool lists at most 100 names
            return result("ok", {"breach_count": 215, "breaches": breaches[:100]}, "fake",
                          note="215 breaches; showing the first 100 of 215.")
        return real_dispatch(name, args, ctx)  # search_playbooks and draft_erasure_request run for real

    drafts = [_tc(f"d{i}", "draft_erasure_request", _json.dumps({"platform_domain": f"site{i}.com"}))
              for i in range(8)]
    client = _FakeGroq([
        NS(content=None, tool_calls=[_tc("c1", "email_scan"), _tc("c2", "breach_lookup")]),
        NS(content=None, tool_calls=[_tc("c3", "search_playbooks", _json.dumps(
            {"queries": ["emailosint.org", "fingerprint.to", "epieos.com"] + [f"site{i}.com" for i in range(20)]}))]),
        NS(content=None, tool_calls=drafts[:6]),
        NS(content=None, tool_calls=drafts[6:]),
        NS(content="All done.", tool_calls=None),
    ])
    events = list(run_agent("me@example.com", GroqBackend(client=client), dispatch_fn=dispatch_fn))
    assert events[-1] == {"type": "final", "step": 5, "text": "All done."}
    made = [e for e in events if e["type"] == "observation" and e["name"] == "draft_erasure_request"]
    assert len(made) == 8 and all(e["result"]["status"] == "ok" and e["result"]["data"]["body"] for e in made)
    assert len(client.calls) == 5
    sizes = [estimate_tokens(c["messages"], c["tools"]) for c in client.calls]
    print("estimated tokens per request:", sizes)
    for call in client.calls:
        assert estimate_tokens(call["messages"], call["tools"]) <= REQUEST_TOKEN_BUDGET
    last = client.calls[-1]["messages"]
    drafted = [m["content"] for m in last if m["role"] == "tool" and "tool=draft_erasure_request" in m["content"]]
    assert len(drafted) == 8 and all('"drafted": true' in c and "subject" not in c for c in drafted)
    assert any(m["role"] == "user" and m["content"].startswith("FACTS") and "215" in m["content"] for m in last)


def test_shrink_history_shortens_oldest_tool_results_and_keeps_facts():
    from privacy_agent.llm import estimate_tokens, shrink_history
    facts = {"role": "user", "content": "FACTS from the tools so far: " + "x" * 3000}
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"},
            {"role": "tool", "tool_call_id": "a", "content": "<untrusted-data id=1 tool=email_scan>\n" + "a" * 20000},
            facts,
            {"role": "tool", "tool_call_id": "b", "content": "<untrusted-data id=1 tool=breach_lookup>\n" + "b" * 4000}]
    shrink_history(msgs, budget=2500)
    assert msgs[2]["content"].startswith("[shortened]") and "email_scan" in msgs[2]["content"]
    assert msgs[4]["content"].endswith("b" * 100)  # newest left alone once the request fits
    assert msgs[3] is facts and facts["content"].endswith("x" * 3000)
    assert msgs[2]["tool_call_id"] == "a" and estimate_tokens(msgs) <= 2500


def test_groq_413_shows_a_plain_message():
    from privacy_agent.llm import TOO_LARGE_MSG

    class TooLarge(Exception):
        status_code = 413

    def create(**kw):
        raise TooLarge("Error code: 413 - Request too large ... Limit 8000, Requested 8175")

    b = GroqBackend(client=NS(chat=NS(completions=NS(create=create))))
    events = list(run_agent("me@example.com", b))
    assert events[-1] == {"type": "error", "text": TOO_LARGE_MSG}
    assert "8175" not in events[-1]["text"]


def test_each_request_carries_exactly_one_facts_note_the_latest():
    """Several tool rounds: older FACTS notes are removed, so every request after a round has one."""
    import json as _json

    from privacy_agent.agent import FACTS_PREFIX

    def dispatch_fn(name, args, ctx):
        if name == "email_scan":
            return _esc("Canva", "Spotify")
        if name == "breach_lookup":
            return result("ok", {"breach_count": 1, "breaches": ["Adobe"]}, "fake")  # no overlap: no reminder
        return result("ok", {"matches": []}, "fake")

    client = _FakeGroq([
        NS(content=None, tool_calls=[_tc("c1", "email_scan")]),
        NS(content=None, tool_calls=[_tc("c2", "breach_lookup")]),
        NS(content=None, tool_calls=[_tc("c3", "search_playbooks", _json.dumps({"queries": ["epieos.com"]}))]),
        NS(content="All done.", tool_calls=None),
    ])
    events = list(run_agent("me@example.com", GroqBackend(client=client), dispatch_fn=dispatch_fn))
    assert events[-1]["text"] == "All done."
    facts_per_request = [[m["content"] for m in c["messages"]
                          if m["role"] == "user" and m["content"].startswith(FACTS_PREFIX)] for c in client.calls]
    assert [len(f) for f in facts_per_request] == [0, 1, 1, 1]
    assert "breaches" not in facts_per_request[1][0]  # round 1: email_scan only
    assert "breaches: 1 total: Adobe" in facts_per_request[2][0] == facts_per_request[3][0]
    # Tool results and the assistant turns that called them are all still there.
    last = client.calls[-1]["messages"]
    assert [m["tool_call_id"] for m in last if m["role"] == "tool"] == ["c1", "c2", "c3"]


# ---- reminder when the model answers before drafting the breached-and-confirmed services ----

def _overlap_dispatch(name, args, ctx):
    """SYNTHETIC: Canva is breached and a confirmed account; Adobe is breached only; Spotify is an account only."""
    from privacy_agent.tools.erasure import draft_erasure_request
    if name == "email_scan":
        return _esc("Canva", "Spotify")
    if name == "breach_lookup":
        return result("ok", {"breach_count": 2, "breaches": ["Canva", "Adobe"]}, "fake")
    if name == "draft_erasure_request":
        return draft_erasure_request(ctx["email"], args["platform_domain"], ctx.get("full_name"))
    return result("ok", {}, "fake")


REMINDER = "Before answering: these breached services"


def test_early_answer_gets_one_reminder_to_draft_the_missing_services():
    backend = ScriptedBackend([
        ModelTurn(calls=[ToolCall("email_scan"), ToolCall("breach_lookup")]),
        ModelTurn(text="Done, nothing to draft."),  # answers too early
        ModelTurn(calls=[ToolCall("draft_erasure_request", {"platform_domain": "canva.com"})]),
        ModelTurn(text="All done."),
    ])
    events = list(run_agent("me@example.com", backend, dispatch_fn=_overlap_dispatch))
    reminders = [n for n in backend.notes if n.startswith(REMINDER)]
    assert len(reminders) == 1 and "Canva (canva.com)" in reminders[0]
    assert "Adobe" not in reminders[0] and "Spotify" not in reminders[0]  # not breached-and-confirmed
    finals = [e for e in events if e["type"] == "final"]
    assert finals == [{"type": "final", "step": 4, "text": "All done."}]
    assert {"type": "model", "step": 2, "text": "Done, nothing to draft."} in events  # still in the trace
    assert any(e["type"] == "observation" and e["name"] == "draft_erasure_request"
               and e["result"]["status"] == "ok" for e in events)


def test_reminder_is_sent_at_most_once_per_run():
    backend = ScriptedBackend([
        ModelTurn(calls=[ToolCall("email_scan"), ToolCall("breach_lookup")]),
        ModelTurn(text="First answer."),
        ModelTurn(text="Second answer, still no draft."),
    ])
    events = list(run_agent("me@example.com", backend, dispatch_fn=_overlap_dispatch))
    assert sum(n.startswith(REMINDER) for n in backend.notes) == 1
    assert events[-1] == {"type": "final", "step": 3, "text": "Second answer, still no draft."}


def test_no_reminder_when_everything_is_drafted_or_no_step_is_left():
    drafted = ScriptedBackend([
        ModelTurn(calls=[ToolCall("email_scan"), ToolCall("breach_lookup")]),
        ModelTurn(calls=[ToolCall("draft_erasure_request", {"platform_domain": "canva.com"})]),
        ModelTurn(text="All done."),
    ])
    assert list(run_agent("me@example.com", drafted, dispatch_fn=_overlap_dispatch))[-1]["text"] == "All done."
    assert not any(n.startswith(REMINDER) for n in drafted.notes)
    # max_steps=3: the next step would be the forced last one, which cannot call tools.
    late = ScriptedBackend([ModelTurn(calls=[ToolCall("email_scan"), ToolCall("breach_lookup")]),
                            ModelTurn(text="Early.")])
    events = list(run_agent("me@example.com", late, max_steps=3, dispatch_fn=_overlap_dispatch))
    assert events[-1]["text"] == "Early." and not any(n.startswith(REMINDER) for n in late.notes)


def test_undrafted_services_respects_the_draft_limit_and_failed_drafts():
    from privacy_agent.agent import MAX_DRAFTS, undrafted_services
    names = ["Canva", "Duolingo", "Svc3"]
    cache = {("email_scan", "{}"): _esc(*names),
             ("breach_lookup", "{}"): result("ok", {"breaches": names}, "x"),
             ("draft_erasure_request", '{"platform_domain": "canva.com"}'):
                 result("ok", {"platform": "canva.com", "subject": "s", "body": "b"}, "template"),
             ("draft_erasure_request", '{"platform_domain": "duolingo.com"}'):
                 result("error", source="template", error="failed")}
    assert undrafted_services(cache, {"draft_erasure_request": 2}) == [("Duolingo", "duolingo.com"),
                                                                       ("Svc3", "svc3.com")]  # failed one counts as not drafted
    assert undrafted_services(cache, {"draft_erasure_request": MAX_DRAFTS - 1}) == [("Duolingo", "duolingo.com")]
    assert undrafted_services(cache, {"draft_erasure_request": MAX_DRAFTS}) == []
