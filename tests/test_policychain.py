"""P2: the policy chain - every finding has a capture that triggers it, and a normal capture that does not.

Verdicts are asserted on the whole matrix (which codes, how many, on which frames), never on "it ran".
tshark is the independent oracle wherever it has an opinion: unanswered requests (`*.answer_in`,
`pfcp.response_in`) and rejection causes.
"""

from __future__ import annotations

import json
import subprocess
from functools import cache
from pathlib import Path

import pytest

from telcoladder import cli, policychain, policyreport
from telcoladder.pipeline import analyse
from telcoladder.policychain import escape, match_after_normalising
from telcoladder.tshark import find_tshark

FIXTURES = Path(__file__).parent / "fixtures"


@cache
def _report(name: str):
    result = analyse(FIXTURES / name / "capture.pcap")
    return policychain.build(result.flows, sbi_undecoded=result.sbi_undecoded)


def _codes(name: str) -> list[str]:
    return sorted(f.code for f in _report(name).findings)


def _frames(name: str, code: str) -> list[list[int]]:
    return sorted(f.frames for f in _report(name).findings if f.code == code)


# ── the matrix: what each capture must say ───────────────────────────

MATRIX = {
    # normal captures: zero findings, and nothing that is not stated
    "policy-gx-sx-normal": [],
    "policy-n7-n4-normal": [],
    "policy-sd-adc": [],
    "policy-mid-session": [],
    "policy-ambiguous-join": [],
    # one finding each
    "policy-rule-not-pushed": ["C1"],
    "policy-n7-not-pushed": ["C1"],
    "policy-cca-error": ["C2"],
    "policy-raa-error": ["C2"],
    "policy-pfcp-rejected": ["C2", "C3"],
    "policy-n7-inactive": ["C2", "C3"],
    "policy-unanswered": ["C4", "C4"],
    "policy-unanswered-decision": ["C4"],
    "policy-ledger": ["C5", "C5", "C5"],
    "policy-name-drift": ["C6"],
    "policy-n7-name-drift": ["C6"],
}


def test_every_policy_fixture_is_in_the_matrix():
    on_disk = {p.name for p in FIXTURES.glob("policy-*") if (p / "capture.pcap").is_file()}
    assert on_disk == set(MATRIX), "a policy fixture without an expected verdict (or the reverse)"


@pytest.mark.parametrize("name, expected", sorted(MATRIX.items()))
def test_the_findings_each_capture_must_produce(name, expected):
    assert _codes(name) == expected


def test_every_detection_has_a_triggering_capture_and_every_capture_set_has_a_clean_control():
    triggered = {c for codes in MATRIX.values() for c in codes}
    assert triggered == {"C1", "C2", "C3", "C4", "C5", "C6"}
    assert sum(1 for codes in MATRIX.values() if not codes) >= 3


# ── how each finding is pinned to the wire ───────────────────────────


def test_c1_names_the_decision_and_the_rule_and_only_that():
    (finding,) = [f for f in _report("policy-rule-not-pushed").findings]
    assert finding.frames == [5] and finding.detail["rules"] == ["gaming-detect"]
    assert finding.detail["joined_by"] == "UE address and APN"


def test_c1_is_not_asked_when_the_decision_was_refused_or_never_answered():
    assert "C1" not in _codes("policy-raa-error")      # RAA failure: never accepted
    assert "C1" not in _codes("policy-unanswered")     # RAR without RAA: acceptance unknown, C4 says so
    assert _codes("policy-unanswered-decision") == ["C4"]


def test_c1_is_never_raised_without_a_pfcp_session():
    for name in ("policy-cca-error", "policy-sd-adc", "policy-mid-session"):
        assert "C1" not in _codes(name)
    (s,) = _report("policy-cca-error").sessions
    assert s.join.n4 is None and "no PFCP session" in s.join.reason


def test_c2_reports_the_cause_with_its_table_entry_and_the_failed_rule():
    by_hop = {f.detail["hop"]: f for f in _report("policy-pfcp-rejected").findings if f.code == "C2"}
    assert by_hop["n4"].detail["cause"] == "Rule creation / modification Failure"
    assert by_hop["n4"].detail["failed_rule"] == "PDR 4" and by_hop["n4"].detail["offending_ie"] == 1
    cca = next(f for f in _report("policy-cca-error").findings)
    assert (cca.detail["cause_table"], cca.detail["cause_value"]) == ("diameter_3gpp", 5143)
    raa = next(f for f in _report("policy-raa-error").findings)
    assert (raa.detail["cause_table"], raa.detail["cause_value"]) == ("diameter_base", 5002)  # the base table
    n7 = next(f for f in _report("policy-n7-inactive").findings if f.code == "C2")
    assert n7.detail["status"] == 404 and n7.detail["hop"] == "n7"


def test_c3_carries_the_failure_code_name_and_the_application():
    (f,) = [f for f in _report("policy-pfcp-rejected").findings if f.code == "C3"]
    assert f.detail["failure"] == "14" and "TDF_APPLICATION_IDENTIFIER_ERROR" in f.detail["failure_name"]
    assert f.detail["application"] == "GAMING_APP_01"
    n7 = next(f for f in _report("policy-n7-inactive").findings if f.code == "C3")
    assert n7.detail["failure"] == "UNK_RULE_ID" and n7.detail["rule"] == "PccRule2"


def test_c5_has_three_distinct_checks():
    checks = sorted(f.detail["check"] for f in _report("policy-ledger").findings)
    assert checks == ["duplicate-install", "remove-never-installed", "removed-not-deactivated"]


def test_c5_never_fires_for_a_capture_that_starts_mid_session():
    assert _codes("policy-mid-session") == []
    (s,) = _report("policy-mid-session").sessions
    assert not s.start_visible and any("starts after" in line or "not visible" in line for line in s.not_visible + _report("policy-mid-session").not_visible)


def test_c6_shows_both_byte_strings_and_names_the_difference():
    (f,) = _report("policy-name-drift").findings
    assert f.detail["policy"] == "gold-pass-std" and f.detail["n4"] == "Gold-Pass-Std\\x00"
    assert f.detail["differs_by"] == ["trailing NUL removed", "case folded"]
    (f,) = _report("policy-n7-name-drift").findings
    assert f.detail["differs_by"] == ["case folded"] and f.detail["n4_ie"] == "Application ID"


# ── the join: evidence, not a key ────────────────────────────────────


def test_gx_and_sx_are_paired_by_ue_address_and_apn_and_say_so():
    (s,) = _report("policy-gx-sx-normal").sessions
    assert s.join.n4 and s.join.evidence == "UE address and APN"
    assert s.interface == "gx" and s.supi == "001010000000001"


def test_two_candidates_are_reported_as_ambiguous_and_nothing_is_paired():
    report = _report("policy-ambiguous-join")
    (s,) = report.sessions
    assert s.join.n4 is None and len(s.join.ambiguous) == 2
    assert all(r.n4_visibility == "not-joined" for r in s.rules)
    assert any("not paired" in line for line in report.not_visible)


def test_a_different_apn_is_not_paired_even_with_the_same_address():
    result = analyse(FIXTURES / "policy-gx-sx-normal" / "capture.pcap")
    report = policychain.build(result.flows)
    s = report.sessions[0]
    n4 = report.n4_sessions[0]
    n4.apn = "ims.test"
    assert policychain._join(s, [n4]).n4 is None


def test_the_ue_address_is_not_a_correlation_key():
    """Gx and PFCP stay two flows: the address pairs them in the policy chain only."""
    flows = analyse(FIXTURES / "policy-gx-sx-normal" / "capture.pcap").flows
    assert len(flows) == 2 and {m.protocol for f in flows for m in f.messages} == {"diameter", "pfcp"}
    assert all(len({m.protocol for m in f.messages}) == 1 for f in flows)


def test_a_session_in_the_same_flow_is_paired_by_the_flow():
    session = policychain.PolicySession("gx:x", "gx", [], {}, {7}, None, None, None, True)
    n4 = policychain.N4Session("n4:1", [], {7}, None, None, 0.0, 1.0)
    join = policychain._join(session, [n4])
    assert (join.n4, join.evidence) == ("n4:1", "same subscriber flow")
    other = policychain.N4Session("n4:2", [], {7}, None, None, 0.0, 1.0)
    assert policychain._join(session, [n4, other]).ambiguous == ["n4:1", "n4:2"]


# ── ledger and linking ───────────────────────────────────────────────


def test_each_rule_links_to_n4_only_by_evidence_the_wire_states():
    (s,) = _report("policy-gx-sx-normal").sessions
    links = {r.text: (r.kind, r.links, r.n4_visibility) for r in s.rules}
    assert links["video-streaming-std"] == ("pcc-rule", ["SDF Filter"], "linked")
    assert links["voip-detect"] == ("pcc-rule", ["Application ID"], "linked")
    assert links["gold-pass-std"][2] == "linked" and "Activate Predefined Rules" in links["gold-pass-std"][1]


def test_a_rule_with_no_name_in_common_is_not_linked_by_similarity():
    (s,) = _report("policy-name-drift").sessions
    rule = next(r for r in s.rules if r.text == "gold-pass-std")
    assert rule.n4_visibility == "not-visible" and rule.links == []
    assert [f.code for f in s.findings] == ["C6"]  # the near miss is named once, as C6 - not repeated as "not visible"


def test_a_rule_that_never_reaches_n4_is_not_called_not_visible_when_c1_already_says_so():
    (s,) = _report("policy-rule-not-pushed").sessions
    assert [f.code for f in s.findings] == ["C1"] and s.not_visible == []
    assert {r.text: r.n4_visibility for r in s.rules}["gaming-detect"] == "not-pushed"


def test_the_ledger_orders_the_hops_of_a_rule():
    (s,) = _report("policy-pfcp-rejected").sessions
    rule = next(r for r in s.rules if r.text == "gaming-detect")
    assert [(e.stage, e.frame, e.outcome) for e in rule.events] == [
        ("decided", 5, "accepted"), ("answered", 6, "accepted"), ("pushed", 7, None),
        ("enforced", 8, "rejected"), ("reported", 9, None)]


# ── latency ──────────────────────────────────────────────────────────


def test_latencies_are_numbers_and_not_judged_without_a_threshold():
    (s,) = _report("policy-gx-sx-normal").sessions
    hops = {h.name: h for h in s.hops}
    assert hops["ccr-cca"].seconds == pytest.approx(0.012, abs=1e-5) and hops["rar-raa"].seconds == pytest.approx(0.010, abs=1e-5)
    assert all(h.slow is None and h.threshold is None for h in s.hops)
    assert any(h.name == "decision-to-n4" and h.seconds == pytest.approx(0.018, abs=1e-5) for h in s.hops)


def test_a_threshold_marks_only_what_exceeds_it():
    result = analyse(FIXTURES / "policy-gx-sx-normal" / "capture.pcap")
    report = policychain.build(result.flows, thresholds={"ccr-cca": 0.011, "rar-raa": 0.5})
    (s,) = report.sessions
    slow = {h.name for h in s.hops if h.slow}
    assert slow == {"ccr-cca"} and next(h for h in s.hops if h.name == "rar-raa").slow is False


# ── tshark as the oracle ─────────────────────────────────────────────


def _tshark_frames(name: str, display_filter: str, *extra: str) -> set[int]:
    out = subprocess.run(
        [str(find_tshark().path), "-2", "-r", str(FIXTURES / name / "capture.pcap"), "-d", "tcp.port==7777,http2",
         *extra, "-Y", display_filter, "-T", "fields", "-e", "frame.number"],
        capture_output=True, text=True, encoding="utf-8", check=True).stdout
    return {int(x) for x in out.split()}


@pytest.mark.parametrize("name", ["policy-unanswered", "policy-gx-sx-normal", "policy-rule-not-pushed"])
def test_c4_is_exactly_the_requests_tshark_finds_no_answer_for(name):
    oracle = (_tshark_frames(name, "diameter.flags.request==1 && !diameter.answer_in")
              | _tshark_frames(name, "(pfcp.msg_type == 50 || pfcp.msg_type == 52 || pfcp.msg_type == 54) && !pfcp.response_in"))
    assert {f.frames[0] for f in _report(name).findings if f.code == "C4"} == oracle


def test_c4_agrees_with_tshark_on_a_capture_nobody_wrote_for_it():
    name = "diameter-user-dlt"
    pref = ('-o', 'uat:user_dlts:"User 0 (DLT=147)","diameter","0","","0",""')
    oracle = _tshark_frames(name, "diameter.flags.request==1 && !diameter.answer_in && diameter.applicationId==16777238", *pref)
    result = analyse(FIXTURES / name / "capture.pcap")
    mine = {f.frames[0] for f in policychain.build(result.flows).findings if f.code == "C4"}
    assert mine == oracle and len(mine) == 3


@pytest.mark.parametrize("name", ["policy-pfcp-rejected", "policy-raa-error", "policy-cca-error", "policy-n7-inactive"])
def test_c2_frames_are_the_failures_tshark_sees(name):
    oracle = (_tshark_frames(name, "pfcp.cause >= 64")
              | _tshark_frames(name, "diameter.Result-Code >= 3000 || diameter.Experimental-Result-Code >= 3000")
              | _tshark_frames(name, "http2.headers.status >= 400"))
    assert {f.frames[0] for f in _report(name).findings if f.code == "C2"} == oracle


def test_no_false_c2_on_a_capture_with_one_real_gx_rejection():
    report = policychain.build(analyse(FIXTURES / "diameter-epc-ims" / "capture.pcap").flows)
    assert [(f.code, f.detail["cause_value"]) for f in report.findings] == [("C2", 5012)]


# ── helpers ──────────────────────────────────────────────────────────


@pytest.mark.parametrize("a, b, expected", [
    (b"abc", b"abc", []),
    (b"abc", b"ABC", ["case folded"]),
    (b"abc", b"abc\x00", ["trailing NUL removed"]),
    (b"abc", b" abc ", ["surrounding whitespace trimmed"]),
    (b"abc", b"ABC\x00", ["trailing NUL removed", "case folded"]),
    (b"abc", b"abd", None),
    (b"gold pass", b"gold-pass", None),
])
def test_normalisation_names_exactly_what_made_two_names_equal(a, b, expected):
    assert match_after_normalising(a, b) == expected


def test_a_name_is_shown_with_every_unusual_byte_escaped():
    assert escape(b"a\x00b") == "a\\x00b" and escape(b"\xff") == "\\xff" and escape(b"a\\b") == "a\\\\b"
    assert escape("緯來".encode()) == "緯來"


# ── output ───────────────────────────────────────────────────────────


def test_json_is_stable_and_has_no_unescaped_name():
    report = _report("policy-name-drift")
    doc = policyreport.to_dict(report, source_name="x.pcap")
    text = json.dumps(doc, ensure_ascii=False)
    assert doc["policy_version"] == 1 and doc["totals"]["findings"] == {"C6": 1}
    assert "\\\\x00" in text and "\x00" not in text
    assert json.dumps(policyreport.to_dict(_report("policy-name-drift"), source_name="x.pcap"), ensure_ascii=False) == text


def test_cli_prints_the_chain_and_exits_zero(capsys):
    assert cli.main(["policy", str(FIXTURES / "policy-rule-not-pushed" / "capture.pcap")]) == 0
    out = capsys.readouterr().out
    assert "C1 f5:" in out and "paired by UE address and APN" in out


def test_cli_json_and_thresholds(capsys):
    assert cli.main(["policy", str(FIXTURES / "policy-gx-sx-normal" / "capture.pcap"), "--json",
                     "--threshold", "ccr-cca=0.001"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["thresholds"] == {"ccr-cca": 0.001} and doc["totals"]["findings"] == {}
    assert any(h["slow"] for s in doc["sessions"] for h in s["hops"])


def test_cli_refuses_a_bad_threshold(capsys):
    assert cli.main(["policy", str(FIXTURES / "policy-gx-sx-normal" / "capture.pcap"), "--threshold", "nope=1"]) == 2
    assert "HOP=SECONDS" in capsys.readouterr().err


def test_cli_in_chinese_translates_the_sentences(capsys):
    assert cli.main(["policy", str(FIXTURES / "policy-rule-not-pushed" / "capture.pcap"), "--lang", "zh_TW"]) == 0
    out = capsys.readouterr().out
    assert "策略鏈" in out and "C1 f5:" in out


def test_the_whole_matrix_is_deterministic():
    from telcoladder.policychain import build

    for name in ("policy-pfcp-rejected", "policy-ledger"):
        result = analyse(FIXTURES / name / "capture.pcap")
        first = json.dumps(policyreport.to_dict(build(result.flows), source_name="x"), ensure_ascii=False)
        second = json.dumps(policyreport.to_dict(build(analyse(FIXTURES / name / "capture.pcap").flows), source_name="x"),
                            ensure_ascii=False)
        assert first == second
