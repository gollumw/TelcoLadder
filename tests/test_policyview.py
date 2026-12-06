"""P4: the policy chain and the application mapping as the browser receives them.

The verdicts themselves are `policychain` / `appmap` (tests/test_policychain.py, tests/test_appmap.py); what
is guarded here is that the browser's JSON loses none of them: every finding is on a row, a stage says the
same thing the finding says, every finding frame is a frame the ladder can open, and every list is a window
with an honest total.
"""

from __future__ import annotations

import json
import threading
import urllib.parse
import urllib.request
from collections import Counter
from functools import cache
from pathlib import Path

import pytest

from telcoladder import appmap, policychain, policyview
from telcoladder.adapters import default_decode_as
from telcoladder.session import Session, _index_into
from telcoladder.tshark import TsharkNotFound, find_tshark
from telcoladder.viewer import callflow_json
from telcoladder.web import make_server

from test_policychain import MATRIX

FIXTURES = Path(__file__).parent / "fixtures"
LISTS = FIXTURES / "policy-common" / "lists"


@pytest.fixture(scope="module", autouse=True)
def _require_tshark():
    try:
        find_tshark()
    except TsharkNotFound:
        pytest.skip("no tshark on this machine")


@cache
def _session(name: str) -> Session:
    pcap = FIXTURES / name / "capture.pcap"
    session = Session(sid=name, pcap=pcap, display_name=pcap.name, owns_file=False, wire=True)
    session.decode_as = default_decode_as()
    _index_into(session)
    return session


def _fresh(name: str) -> Session:
    """The cached session without an application list left over from another test."""
    session = _session(name)
    session.app_list = None
    return session


def _rows(name: str) -> list[dict]:
    return policyview.policy_json(_session(name), limit=200)["sessions"]


def _stages(name: str) -> dict[str, str]:
    (row,) = _rows(name)
    return {s["stage"]: s["status"] for s in row["chain"]}


@pytest.mark.parametrize("name, expected", sorted(MATRIX.items()))
def test_every_finding_of_the_engine_is_on_exactly_one_row(name, expected):
    doc = policyview.policy_json(_session(name), limit=200)
    on_rows = sorted(f["code"] for r in doc["sessions"] for f in r["findings"])
    assert on_rows == expected
    assert doc["totals"]["findings"] == dict(sorted(Counter(expected).items()))
    assert doc["totals"]["with_findings"] == sum(1 for r in doc["sessions"] if r["findings"])


@pytest.mark.parametrize("name", sorted(MATRIX))
def test_every_finding_frame_is_a_frame_the_ladder_opens(name):
    for row in _rows(name):
        flow = callflow_json(_session(name), None, policy=row["id"])
        assert "error" not in flow
        frames = {e["frame"] for e in flow["events"]}
        for f in row["findings"]:
            assert set(f["frames"]) <= frames, (name, f)
        for stage in row["chain"]:
            assert set(stage["frames"]) <= frames, (name, stage)


@pytest.mark.parametrize("name", [n for n, codes in sorted(MATRIX.items()) if not codes])
def test_a_clean_capture_shows_no_problem_on_any_stage(name):
    problems = {"rejected", "unanswered", "not-pushed", "mismatch"}
    for row in _rows(name):
        assert row["findings"] == []
        assert not problems & {s["status"] for s in row["chain"]}, (name, row["chain"])


def test_each_broken_hop_is_drawn_on_its_own_stage():
    assert _stages("policy-gx-sx-normal") == {"decision": "ok", "push": "ok", "enforcement": "ok"}
    assert _stages("policy-rule-not-pushed")["push"] == "not-pushed"
    assert _stages("policy-n7-not-pushed")["push"] == "not-pushed"
    assert _stages("policy-pfcp-rejected")["enforcement"] == "rejected"      # C2 on N4 and C3 report
    by_id = {r["id"]: {c["stage"]: c["status"] for c in r["chain"]} for r in _rows("policy-n7-inactive")}
    assert by_id["n7:pol-1"]["enforcement"] == "rejected"      # the rule reported inactive
    assert by_id["n7:pol-9"]["decision"] == "rejected"         # the 404 on an unknown association
    assert _stages("policy-cca-error")["decision"] == "rejected"
    assert _stages("policy-raa-error")["decision"] == "rejected"
    assert _stages("policy-unanswered-decision")["decision"] == "unanswered"
    assert _stages("policy-name-drift")["enforcement"] == "mismatch"
    assert _stages("policy-n7-name-drift")["enforcement"] == "mismatch"


def test_what_the_capture_cannot_show_is_not_drawn_as_a_fault():
    # Sd is not programmed over N4; a capture with no PFCP, and an ambiguous join, are limits of the capture.
    assert _stages("policy-sd-adc")["enforcement"] == "not-visible"
    assert _stages("policy-cca-error")["enforcement"] == "not-visible"
    gx = next(r for r in _rows("policy-ambiguous-join") if r["interface"] == "gx")
    assert {s["stage"]: s["status"] for s in gx["chain"]}["push"] == "not-visible"
    for name in ("policy-sd-adc", "policy-cca-error"):
        assert [s["why"] for s in _rows(name)[0]["chain"] if s["status"] == "not-visible"]
    assert all(s["why"] for s in gx["chain"] if s["status"] == "not-visible")


def test_a_stage_gives_the_slowest_hop_as_a_number_and_never_judges_it():
    (row,) = _rows("policy-pfcp-rejected")
    decision, push, enforcement = row["chain"]
    assert (decision["max_seconds"], push["max_seconds"], enforcement["max_seconds"]) == (0.012, 0.03, 0.01)
    assert "slow" not in json.dumps(row)


# ── windows ──────────────────────────────────────────────────────────


def test_the_session_list_is_a_window_with_the_capture_wide_total():
    session = _session("policy-ambiguous-join")
    everything = policyview.policy_json(session, limit=200)
    assert everything["totals"]["rows"] >= 2
    first = policyview.policy_json(session, offset=0, limit=1)
    second = policyview.policy_json(session, offset=1, limit=1)
    assert len(first["sessions"]) == len(second["sessions"]) == 1
    assert first["sessions"][0]["id"] != second["sessions"][0]["id"]
    assert first["matched"] == everything["matched"] and first["totals"] == everything["totals"]
    assert policyview.policy_json(session, offset=10_000)["sessions"] == []


def test_the_code_filter_narrows_the_window_but_not_the_totals():
    session = _session("policy-pfcp-rejected")
    c3 = policyview.policy_json(session, code="C3")
    assert c3["matched"] == 1 and c3["totals"]["findings"] == {"C2": 1, "C3": 1}
    assert policyview.policy_json(session, code="C4")["matched"] == 0
    assert policyview.policy_json(session, code="none")["matched"] == 0
    assert policyview.policy_json(session, code="any")["matched"] == 1


def test_rules_are_a_window_and_the_windows_add_up():
    session = _session("policy-ledger")
    sid = _rows("policy-ledger")[0]["id"]
    whole = policyview.session_json(session, sid, rules_limit=100)
    assert whole["rules_total"] == len(whole["rules"]) >= 3
    names: list[str] = []
    for offset in range(whole["rules_total"]):
        part = policyview.session_json(session, sid, rules_offset=offset, rules_limit=1)
        assert part["rules_total"] == whole["rules_total"] and len(part["rules"]) == 1
        names.append(part["rules"][0]["name"])
    assert names == [r["name"] for r in whole["rules"]]


def test_ladder_rows_carry_the_first_chips_and_the_rest_come_by_window():
    session = _session("policy-gx-sx-normal")
    sid = _rows("policy-gx-sx-normal")[0]["id"]
    flow = callflow_json(session, None, policy=sid)
    marked = [e for e in flow["events"] if "policy" in e]
    assert marked, "no ladder row says which rules it carries"
    cca = max(marked, key=lambda e: e["policy"]["total"])
    assert cca["policy"]["total"] >= 3 and len(cca["policy"]["chips"]) == min(cca["policy"]["total"], policyview.CHIPS_ON_EVENT)
    got: list[dict] = []
    for offset in range(cca["policy"]["total"]):
        page = policyview.rules_page(session, cca["frame"], offset=offset, limit=1)
        assert page["total"] == cca["policy"]["total"]
        got += page["chips"]
    assert got[: len(cca["policy"]["chips"])] == cca["policy"]["chips"]
    assert {c["name"] for c in got} >= {"video-streaming-std", "gold-pass-std"}
    assert [e for e in flow["events"] if "policy" not in e], "a message with no policy facts must not carry chips"


# ── the application list ─────────────────────────────────────────────


def _text(name: str) -> str:
    return (LISTS / name).read_text(encoding="utf-8")


def test_the_browser_result_is_the_cli_result_for_the_same_list():
    session = _fresh("policy-gx-sx-normal")
    doc = policyview.set_app_list(session, "apps-missing.yaml", _text("apps-missing.yaml"))
    entries = appmap.load_list(LISTS / "apps-missing.yaml")
    report = policychain.build(session.analysis.flows, sbi_undecoded=session.analysis.sbi_undecoded)
    cli = appmap.compare(entries, report, source="apps-missing.yaml").to_dict()
    assert doc["list"] == cli["list"]
    assert [(f["code"], f["identifier"]) for f in doc["findings"]] == [(f["code"], f["identifier"]) for f in cli["findings"]]
    assert doc["counts"] == {"A1": 1} and doc["findings_total"] == 1
    assert [i["name"] for i in doc["identifiers"] if i["verdict"] == "A1"] == ["VOIP_APP_01"]


@pytest.mark.parametrize("list_name, capture, codes", [
    ("apps-complete.yaml", "policy-gx-sx-normal", {}),
    ("apps-complete.csv", "policy-gx-sx-normal", {}),
    ("apps-case.yaml", "policy-gx-sx-normal", {"A2": 2}),
    ("apps-kind.yaml", "policy-gx-sx-normal", {"A3": 1}),
    ("apps-extra.yaml", "policy-gx-sx-normal", {"A4": 2}),
    ("apps-missing.yaml", "policy-pfcp-rejected", {"A1": 2, "A5": 1}),
    ("apps-complete.yaml", "policy-name-drift", {"A2": 1, "A6": 1}),
])
def test_every_application_finding_reaches_the_browser(list_name, capture, codes):
    doc = policyview.set_app_list(_fresh(capture), list_name, _text(list_name))
    assert doc["counts"] == codes


def test_an_application_finding_can_be_opened_on_the_ladder():
    session = _fresh("policy-pfcp-rejected")
    doc = policyview.set_app_list(session, "apps-missing.yaml", _text("apps-missing.yaml"))
    for f in doc["findings"]:
        assert f["session_ids"] and f["first_frame"]
        flow = callflow_json(session, None, policy=f["session_ids"][0])
        assert f["first_frame"] in {e["frame"] for e in flow["events"]}


def test_an_application_name_is_shown_escaped_not_raw():
    doc = policyview.set_app_list(_fresh("policy-name-drift"), "apps-complete.yaml", _text("apps-complete.yaml"))
    shown = [i["name"] for i in doc["identifiers"]]
    assert "Gold-Pass-Std\\x00" in shown and not any("\x00" in n for n in shown)
    a2 = next(i for i in doc["identifiers"] if i["verdict"] == "A2")
    assert a2["normalised_by"] == ["trailing NUL removed", "case folded"]


def test_a_bad_list_is_refused_with_its_line_numbers_and_replaces_nothing():
    session = _fresh("policy-gx-sx-normal")
    policyview.set_app_list(session, "apps-complete.yaml", _text("apps-complete.yaml"))
    bad = policyview.set_app_list(session, "apps-invalid.yaml", _text("apps-invalid.yaml"))
    assert "error" in bad
    assert all(f"line {n}" in bad["error"] for n in (6, 8, 10))
    assert policyview.appmap_json(session)["list"]["source"] == "apps-complete.yaml"
    assert "error" in policyview.set_app_list(session, "list.txt", "name\n")  # the extension picks the format


def test_without_a_list_nothing_is_compared_and_the_identifiers_are_still_listed():
    session = _fresh("policy-gx-sx-normal")
    doc = policyview.appmap_json(session)
    assert doc["list"] is None and doc["counts"] == {}
    assert {i["name"] for i in doc["identifiers"]} >= {"gold-pass-std", "VOIP_APP_01"}
    assert all(i["verdict"] is None for i in doc["identifiers"])
    policyview.set_app_list(session, "apps-complete.yaml", _text("apps-complete.yaml"))
    assert policyview.clear_app_list(session)["list"] is None


def test_the_identifier_list_is_a_window_and_the_filter_keeps_the_total_honest():
    session = _fresh("policy-gx-sx-normal")
    policyview.set_app_list(session, "apps-case.yaml", _text("apps-case.yaml"))
    everything = policyview.appmap_json(session, limit=200)
    one = policyview.appmap_json(session, offset=1, limit=1)
    assert one["matched"] == everything["matched"] and len(one["identifiers"]) == 1
    only = policyview.appmap_json(session, verdict="A2")
    assert only["matched"] == 2 and {i["verdict"] for i in only["identifiers"]} == {"A2"}
    assert policyview.appmap_json(session, verdict="ok")["matched"] == everything["matched"] - 2


# ── over HTTP: the list stays on this machine ────────────────────────


@pytest.fixture
def served():
    srv = make_server("127.0.0.1", 0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        store = getattr(srv, "store", None)
        if store is not None:
            store.close_all()
        srv.server_close()
        thread.join(timeout=5)


def _call(srv, route, form=None):
    host, port = srv.server_address
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    req = urllib.request.Request(f"http://{host}:{port}{route}", data=data)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def test_the_routes_serve_the_same_documents_and_the_list_is_held_in_memory_only(served, tmp_path, monkeypatch):
    import re
    import time

    monkeypatch.chdir(tmp_path)
    host, port = served.server_address
    pcap = FIXTURES / "policy-pfcp-rejected" / "capture.pcap"
    with urllib.request.urlopen(urllib.request.Request(
            f"http://{host}:{port}/open", data=urllib.parse.urlencode({"path": str(pcap)}).encode()), timeout=60) as r:
        sid = re.search(r'data-sid="([^"]+)"', r.read().decode()).group(1)
    for _ in range(300):
        status, body = _call(served, f"/api/{sid}/policy")
        if status == 200 and body.get("ready"):
            break
        time.sleep(0.2)
    assert body["totals"]["findings"] == {"C2": 1, "C3": 1}
    row = body["sessions"][0]
    status, one = _call(served, f"/api/{sid}/policy?session={urllib.parse.quote(row['id'])}")
    assert status == 200 and one["id"] == row["id"] and len(one["findings"]) == 2
    assert _call(served, f"/api/{sid}/policy?session=nope")[0] == 400
    status, flow = _call(served, f"/api/{sid}/callflow?policy={urllib.parse.quote(row['id'])}")
    assert status == 200 and flow["policy"] == row["id"]
    assert _call(served, f"/api/{sid}/callflow?policy=nope")[0] == 400
    assert _call(served, f"/api/{sid}/policy-rules?frame=0")[0] == 400

    status, doc = _call(served, f"/api/{sid}/appmap", {"name": "apps-missing.yaml", "text": _text("apps-missing.yaml")})
    assert status == 200 and doc["counts"] == {"A1": 2, "A5": 1}
    status, bad = _call(served, f"/api/{sid}/appmap", {"name": "x.yaml", "text": "applications: nope"})
    assert status == 400 and "line 1" in bad["error"]
    assert _call(served, f"/api/{sid}/appmap")[1]["list"]["source"] == "apps-missing.yaml"
    assert _call(served, f"/api/{sid}/appmap", {"clear": "1"})[1]["list"] is None
    # nothing the user chose was written next to the process
    assert list(tmp_path.iterdir()) == []


def test_finding_sentences_follow_the_request_language_not_the_first_request():
    from telcoladder import i18n

    session = _session("policy-pfcp-rejected")
    with i18n.use("en"):
        english = policyview.policy_json(session)["sessions"][0]["findings"][0]["summary"]
    with i18n.use("zh_TW"):
        chinese = policyview.policy_json(session)["sessions"][0]["findings"][0]["summary"]
    with i18n.use("en"):
        again = policyview.policy_json(session)["sessions"][0]["findings"][0]["summary"]
    assert english == again and chinese != english
    assert any("一" <= ch <= "鿿" for ch in chinese)
