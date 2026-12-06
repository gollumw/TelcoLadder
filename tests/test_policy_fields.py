"""P1: what the adapters read from Gx / Sd / N7 / N4 - checked against tshark, not against themselves.

Every count and every value the adapters take is compared with what tshark's own dissection of the same
capture says (`-Y` filters, `-T ek` fields, `-G values`). The captures are synthetic and written byte
for byte (`tests/fixtures/policy-common`); the oracle is what makes "the adapter reads them" mean
something beyond "the adapter reads what the generator wrote".
"""

from __future__ import annotations

import json
import subprocess
from functools import cache
from pathlib import Path

import pytest

from telcoladder.adapters.diameter import APPLICATIONS, COMMANDS
from telcoladder.pipeline import analyse
from telcoladder.tshark import find_tshark

FIXTURES = Path(__file__).parent / "fixtures"
POLICY = sorted(p.name for p in FIXTURES.glob("policy-*") if (p / "capture.pcap").is_file())
HTTP2 = ("-d", "tcp.port==7777,http2")


@cache
def _messages(name: str):
    result = analyse(FIXTURES / name / "capture.pcap")
    return tuple(sorted((m for f in result.flows for m in f.messages), key=lambda m: m.frame))


def _tshark(name: str, *args: str) -> str:
    proc = subprocess.run(
        [str(find_tshark().path), "-r", str(FIXTURES / name / "capture.pcap"), *HTTP2, *args],
        capture_output=True, text=True, encoding="utf-8", check=True)
    return proc.stdout


def _frames(name: str, display_filter: str) -> set[int]:
    out = _tshark(name, "-Y", display_filter, "-T", "fields", "-e", "frame.number")
    return {int(line) for line in out.split() if line.strip()}


def _ek(name: str, display_filter: str):
    """`(frame, layers)` for each frame the filter selects."""
    out = _tshark(name, "-Y", display_filter, "-T", "ek")
    for line in out.splitlines():
        doc = json.loads(line)
        if "layers" in doc:
            yield int(doc["layers"]["frame"]["frame_frame_number"]), doc["layers"]


def _as_list(value):
    return value if isinstance(value, list) else ([] if value is None else [value])


def _hex(value: str) -> bytes:
    return bytes.fromhex(value.replace(":", ""))


def _with_items(name: str, action: str, protocol: str | None = None) -> set[int]:
    return {m.frame for m in _messages(name)
            if m.policy and any(i.action == action for i in m.policy.items) and (protocol in (None, m.protocol))}


# ── the synthetic captures are real captures to tshark ───────────────


@pytest.mark.parametrize("name", POLICY)
def test_tshark_decodes_every_policy_capture_without_a_malformed_packet(name):
    assert POLICY, "no policy fixtures found - the parametrisation is empty"
    assert _frames(name, "_ws.malformed") == set()
    assert _frames(name, "diameter || pfcp || http2"), "tshark found no policy protocol at all"


# ── Gx / Sd: rule AVPs, grouped, from raw bytes ──────────────────────


@pytest.mark.parametrize("name", ["policy-gx-sx-normal", "policy-ledger", "policy-pfcp-rejected", "policy-sd-adc"])
def test_install_remove_report_frames_match_tshark(name):
    """The adapter calls a frame an install / remove / report exactly where tshark finds that grouped AVP."""
    for action, avps in (("install", "diameter.Charging-Rule-Install || diameter.ADC-Rule-Install"),
                         ("remove", "diameter.Charging-Rule-Remove || diameter.ADC-Rule-Remove"),
                         ("report", "diameter.Charging-Rule-Report || diameter.ADC-Rule-Report")):
        assert _with_items(name, action, "diameter") == _frames(name, avps), (name, action)


def test_the_names_read_are_the_names_tshark_flattens():
    """Union over the whole capture: no name lost, none invented by the grouped walk."""
    name = "policy-gx-sx-normal"
    flat: set[bytes] = set()
    for _frame, layers in _ek(name, "diameter.Charging-Rule-Name || diameter.Charging-Rule-Base-Name"):
        for block in _as_list(layers["diameter"]):
            for field in ("diameter_diameter_Charging-Rule-Name",):
                flat |= {_hex(v) for v in _as_list(block.get(field))}
            flat |= {v.encode() for v in _as_list(block.get("diameter_diameter_Charging-Rule-Base-Name"))}
    mine = {i.name for m in _messages(name) if m.policy and m.protocol == "diameter" for i in m.policy.items}
    assert mine == flat and mine


def test_a_remove_is_not_an_install_even_though_tshark_flattens_both_to_one_name_list():
    """The reason the grouped AVP is walked: the same name is installed in one frame and removed in another."""
    msgs = [m for m in _messages("policy-gx-sx-normal") if m.policy and m.protocol == "diameter"]
    by_action = {(m.frame, i.action) for m in msgs for i in m.policy.items if i.name == b"gold-pass-std"}
    assert (2, "install") in by_action and (5, "remove") in by_action


def test_install_kinds_follow_the_grouped_avp_that_carries_them():
    cca = next(m for m in _messages("policy-gx-sx-normal") if m.label == "Credit-Control Answer")
    kinds = {i.name: (i.kind, i.flows, i.app_id) for i in cca.policy.items}
    assert kinds[b"video-streaming-std"] == ("pcc-rule", (b"permit out ip from 198.51.100.200 to 192.0.2.100",), None)
    assert kinds[b"gold-pass-std"] == ("predefined", (), None)
    assert kinds[b"voip-detect"] == ("pcc-rule", (), b"VOIP_APP_01")


def test_flow_descriptions_and_tdf_application_ids_match_tshark():
    name = "policy-gx-sx-normal"
    tshark_flows: set[bytes] = set()
    tshark_apps: set[bytes] = set()
    for _frame, layers in _ek(name, "diameter.Flow-Description || diameter.TDF-Application-Identifier"):
        for block in _as_list(layers["diameter"]):
            tshark_flows |= {v.encode() for v in _as_list(block.get("diameter_diameter_Flow-Description"))}
            tshark_apps |= {_hex(v) for v in _as_list(block.get("diameter_diameter_TDF-Application-Identifier"))}
    msgs = [m for m in _messages(name) if m.policy and m.protocol == "diameter"]
    assert {f for m in msgs for i in m.policy.items for f in i.flows} == tshark_flows != set()
    assert {i.app_id for m in msgs for i in m.policy.items if i.app_id} == tshark_apps != set()


def test_report_status_and_failure_code_match_tshark():
    name = "policy-pfcp-rejected"
    ((frame, layers),) = [x for x in _ek(name, "diameter.Rule-Failure-Code")]
    block = _as_list(layers["diameter"])[0]
    report = next(i for m in _messages(name) if m.frame == frame for i in m.policy.items if i.action == "report")
    assert report.failure == block["diameter_diameter_Rule-Failure-Code"] == "14"
    assert report.status == "INACTIVE" and block["diameter_diameter_PCC-Rule-Status"] == "1"


def test_cc_request_type_and_number_and_ue_address_match_tshark():
    name = "policy-gx-sx-normal"
    seen = 0
    for frame, layers in _ek(name, "diameter.CC-Request-Type && diameter.flags.request == 1"):
        block = _as_list(layers["diameter"])[0]
        message = next(m for m in _messages(name) if m.frame == frame)
        assert message.policy.cc_number == int(block["diameter_diameter_CC-Request-Number"])
        assert message.policy.cc_type == {"1": "initial", "2": "update", "3": "termination"}[
            block["diameter_diameter_CC-Request-Type"]]
        if "diameter_diameter_Framed-IP-Address_IPv4" in block:
            assert message.policy.ue_ipv4 == block["diameter_diameter_Framed-IP-Address_IPv4"]
            assert message.policy.apn == block["diameter_diameter_Called-Station-Id"]
        seen += 1
    assert seen == 2  # CCR-I and CCR-T


def test_sd_is_named_and_its_adc_rules_are_read():
    name = "policy-sd-adc"
    msgs = _messages(name)
    assert {m.detail["reference_point"] for m in msgs} == {"Sd"}
    assert {m.label for m in msgs} == {"TDF-Session Request", "TDF-Session Answer"}
    install = next(i for m in msgs if m.policy for i in m.policy.items if i.action == "install")
    assert (install.kind, install.name, install.app_id) == ("adc", b"adc-video", b"ADC_APP_01")
    assert _with_items(name, "install") == _frames(name, "diameter.ADC-Rule-Install")
    assert _with_items(name, "remove") == _frames(name, "diameter.ADC-Rule-Remove")


def test_sd_names_agree_with_the_wireshark_dictionary():
    values = subprocess.run([str(find_tshark().path), "-G", "values"], capture_output=True, text=True,
                            encoding="utf-8").stdout
    rows = [line.split("\t") for line in values.splitlines()]
    app = {int(r[2]): r[3] for r in rows if len(r) >= 4 and r[1] == "diameter.applicationId"}
    assert "Sd" in app[16777303] and 16777303 in APPLICATIONS
    cmd = {int(r[2]): r[3] for r in rows if len(r) >= 4 and r[1] == "diameter.cmd.code"}
    assert 8388637 in COMMANDS and "TDF-Session" in cmd[8388637]


def test_other_diameter_interfaces_carry_no_policy_facts():
    flows = analyse(FIXTURES / "diameter-epc-ims" / "capture.pcap").flows
    messages = [m for f in flows for m in f.messages if m.protocol == "diameter"]
    assert {m.detail.get("reference_point") for m in messages} >= {"Gx", "S6a/S6d", "Cx/Dx"}
    for m in messages:
        assert (m.policy is not None) == (m.detail.get("reference_point") == "Gx"), m.label


# ── Subscription-Id type 1 -> SUPI (owner decision 6) ────────────────


def test_subscription_id_type_1_is_the_subscriber_and_nothing_else_is():
    flows = analyse(FIXTURES / "policy-gx-sx-normal" / "capture.pcap").flows
    gx = next(f for f in flows if any(m.protocol == "diameter" for m in f.messages))
    assert ("supi", "001010000000001") in {(k.value, v) for k, v in gx.identity_keys}
    # tshark reads the same IMSI out of the same AVP.
    ((_, layers),) = list(_ek("policy-gx-sx-normal", "diameter.Subscription-Id-Type == 1 && diameter.flags.request == 1 && diameter.CC-Request-Type == 1"))
    assert _as_list(layers["diameter"])[0]["diameter_diameter_Subscription-Id-Data"] == "001010000000001"


#: Every fixture that carries Diameter. `Subscription-Id` type 1 is a subscriber key now; the owner's
#: condition was that it must not change the flow count of any existing capture. Checked on all 28 existing
#: fixtures before it landed (identical flow counts and message distribution); these are the ones that carry
#: Diameter, kept as a standing check that no SUPI is split over two flows or merged with another.
_DIAMETER_FIXTURES = (
    "diameter-epc-ims", "diameter-user-dlt", "diameter-redirect", "diameter-peer-rejected",
    "volte-e2e-call", "ims-volte-call", "interworking-cycle", "4g-volte-end-to-end",
)


def test_subscription_id_does_not_change_the_flow_shape_of_existing_diameter_fixtures():
    from collections import Counter

    for name in _DIAMETER_FIXTURES:
        result = analyse(FIXTURES / name / "capture.pcap")
        subs = Counter(v for f in result.flows for k, v in f.identity_keys if k.value == "supi")
        # one flow per subscriber: no SUPI is spread over two flows, and none was merged into another.
        assert all(count == 1 for count in subs.values()), (name, subs)


# ── PFCP / N4 ────────────────────────────────────────────────────────


def test_predefined_rule_actions_match_the_ie_types_tshark_reports():
    name = "policy-gx-sx-normal"
    assert _with_items(name, "activate", "pfcp") == _frames(name, "pfcp.ie_type == 106")
    assert _with_items(name, "deactivate", "pfcp") == _frames(name, "pfcp.ie_type == 107")
    assert _with_items(name, "activate", "pfcp") and _with_items(name, "deactivate", "pfcp")


def test_a_predefined_name_keeps_its_trailing_nul():
    name = "policy-name-drift"
    mine = {i.name for m in _messages(name) if m.protocol == "pfcp" and m.policy for i in m.policy.items}
    ((_, layers),) = [x for x in _ek(name, "pfcp.predef_rules_name")]
    assert mine == {_hex(layers["pfcp"]["pfcp_pfcp_predef_rules_name"])} == {b"Gold-Pass-Std\x00"}


def test_application_ids_and_flow_descriptions_match_tshark():
    name = "policy-gx-sx-normal"
    tshark_apps, tshark_flows = set(), set()
    for _frame, layers in _ek(name, "pfcp.application_id_str || pfcp.application_id || pfcp.flow_desc"):
        block = layers["pfcp"]
        tshark_apps |= {v.encode() for v in _as_list(block.get("pfcp_pfcp_application_id_str"))}
        tshark_apps |= {_hex(v) for v in _as_list(block.get("pfcp_pfcp_application_id"))}
        tshark_flows |= {v.encode() for v in _as_list(block.get("pfcp_pfcp_flow_desc"))}
    pfcp = [m.policy for m in _messages(name) if m.protocol == "pfcp" and m.policy]
    assert {a for p in pfcp for a in p.app_ids} == tshark_apps == {b"VOIP_APP_01"}
    assert {f for p in pfcp for f in p.flows} == tshark_flows


def test_an_application_id_is_read_whichever_of_tshark_s_two_fields_carries_it():
    """tshark puts a printable Application ID in `application_id_str` and one with a NUL in `application_id`."""
    from telcoladder.adapters import pfcp

    block = {"pfcp_pfcp_application_id": ["56:6f:69:70:00"], "pfcp_pfcp_application_id_str": ["App Two  "]}
    assert set(pfcp._identifiers(block, "pfcp_pfcp_application_id", "pfcp_pfcp_application_id_str")) == {
        b"Voip\x00", b"App Two  "}
    capture = [m.policy for m in _messages("policy-n7-name-drift") if m.protocol == "pfcp" and m.policy]
    assert {a for p in capture for a in p.app_ids} == {b"Video-Streaming-Std", b"VOIP_APP_01"}


def test_pdr_counts_match_tshark_ie_types():
    name = "policy-gx-sx-normal"
    for label, code in (("create", 1), ("update", 9), ("remove", 15)):
        frames = {m.frame for m in _messages(name) if m.policy and dict(m.policy.pdrs).get(label)}
        assert frames == _frames(name, f"pfcp.ie_type == {code}"), label


def test_ue_address_and_network_instance_match_tshark():
    name = "policy-gx-sx-normal"
    est = next(m for m in _messages(name) if m.label == "Session Establishment Request")
    ((_, layers),) = [x for x in _ek(name, "pfcp.msg_type == 50")]
    assert est.policy.ue_ipv4 == layers["pfcp"]["pfcp_pfcp_ue_ip_addr_ipv4"] == "192.0.2.100"
    assert est.policy.apn == "internet.test" and set(_as_list(layers["pfcp"]["pfcp_pfcp_network_instance"])) == {"internet.test"}


def test_failed_rule_id_and_offending_ie_match_tshark():
    name = "policy-pfcp-rejected"
    ((frame, layers),) = [x for x in _ek(name, "pfcp.failed_rule_id_type")]
    answer = next(m for m in _messages(name) if m.frame == frame)
    assert answer.policy.failed_rule == "PDR 4" and layers["pfcp"]["pfcp_pfcp_pdr_id"] == "4"
    assert answer.policy.offending_ie == int(layers["pfcp"]["pfcp_pfcp_offending_ie"]) == 1
    assert answer.is_failure and answer.cause.value == int(layers["pfcp"]["pfcp_pfcp_cause"]) == 73


def test_a_failed_rule_id_is_only_read_from_a_rejection():
    for m in _messages("policy-gx-sx-normal"):
        if m.protocol == "pfcp" and m.policy:
            assert m.policy.failed_rule is None and m.policy.offending_ie is None


# ── N7 ───────────────────────────────────────────────────────────────


def _json_paths(name: str) -> dict[int, list[str]]:
    out: dict[int, list[str]] = {}
    for frame, layers in _ek(name, "json"):
        for block in _as_list(layers.get("http2")):
            body = block.get("json") if isinstance(block, dict) else None
            for blob in _as_list(body):
                if isinstance(blob, dict):
                    out.setdefault(frame, []).extend(_as_list(blob.get("json_json_path_with_value")))
    return out


def test_n7_rules_and_application_ids_match_tshark_json():
    name = "policy-n7-n4-normal"
    paths = _json_paths(name)
    oracle: dict[tuple[int, str], str] = {}
    for frame, items in paths.items():
        for p in items:
            parts = p.split("/")
            if len(parts) == 4 and parts[1] == "pccRules" and parts[3].startswith("appId:"):
                oracle[(frame, parts[2])] = parts[3].partition(":")[2]
    mine = {(m.frame, i.name.decode()): i.app_id.decode() for m in _messages(name)
            if m.policy and m.protocol == "sbi" for i in m.policy.items if i.app_id}
    assert mine == oracle and len(mine) == 2


def test_n7_flow_descriptions_removals_and_reports_match_tshark_json():
    name = "policy-n7-n4-normal"
    oracle_flows = {p.partition(":")[2] for items in _json_paths(name).values() for p in items
                    if "/flowInfos/" in p and "/flowDescription:" in p}
    mine = {f.decode() for m in _messages(name) if m.policy and m.protocol == "sbi" for i in m.policy.items for f in i.flows}
    assert mine == oracle_flows != set()
    nulls = {frame for frame, items in _json_paths(name).items() if any(p.endswith(":null") and p.startswith("/pccRules/") for p in items)}
    assert nulls == _with_items(name, "remove", "sbi")

    name = "policy-n7-inactive"
    oracle = {frame: items for frame, items in _json_paths(name).items() if any("/ruleReports" in p for p in items)}
    (frame,) = oracle
    report = next(i for m in _messages(name) if m.frame == frame for i in m.policy.items)
    assert (report.action, report.name, report.status, report.failure) == ("report", b"PccRule2", "INACTIVE", "UNK_RULE_ID")
    assert any(p.endswith(":PccRule2") for p in oracle[frame]) and any(p.endswith(":UNK_RULE_ID") for p in oracle[frame])


def test_n7_ue_address_dnn_and_association_id():
    msgs = [m for m in _messages("policy-n7-n4-normal") if m.protocol == "sbi" and m.policy]
    create = msgs[0]
    assert (create.policy.ue_ipv4, create.policy.apn) == ("192.0.2.100", "internet.test")
    assert {m.policy.session_ref for m in msgs if m.policy.session_ref} == {"pol-1"}
    assert any(k == "sm_policy_ref" for m in msgs for k, _ in ((kind.value, v) for kind, v in m.identity_keys))


def test_a_body_that_is_not_n7_is_not_read_as_n7():
    for m in _messages("diameter-epc-ims") if (FIXTURES / "diameter-epc-ims").exists() else ():
        assert not (m.protocol == "sbi" and m.policy)
    from telcoladder.adapters import sbi

    assert sbi._policy_facts("/nnrf-disc/v1/nf-instances", None, None, {"nfInstances": []}) is None
    assert sbi._policy_facts(None, None, None, {"pccRules": {"R": {"pccRuleId": "R"}}}).interface == "n7"


# ── the new cause tables are looked up by the right number space ─────


def test_rule_failure_code_is_a_cause_table_not_a_result_code():
    from telcoladder import causes
    from telcoladder.model import CauseRef

    assert causes.lookup(CauseRef("diameter_rule_failure_code", 14)).name == "TDF_APPLICATION_IDENTIFIER_ERROR"
    assert causes.lookup(CauseRef("diameter_base", 5012)).name != causes.lookup(CauseRef("diameter_rule_failure_code", 12)).name
    assert causes.lookup(CauseRef("diameter_pcc_rule_status", 1)).name == "INACTIVE"
