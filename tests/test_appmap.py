"""P3: the application list against what the core provisioned - A1 to A6, each with a list that triggers it.

Every list in `tests/fixtures/policy-common/lists/` is written for one finding and compared with a capture
whose provisioning is known (`policy-gx-sx-normal` provisions `gold-pass-std` as a predefined rule and
`VOIP_APP_01` as an application identifier, on Gx and again on N4).
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path

import pytest

from telcoladder import appmap, cli, policychain
from telcoladder.pipeline import analyse

FIXTURES = Path(__file__).parent / "fixtures"
LISTS = FIXTURES / "policy-common" / "lists"
NORMAL = "policy-gx-sx-normal"


@cache
def _report(name: str):
    result = analyse(FIXTURES / name / "capture.pcap")
    return policychain.build(result.flows, sbi_undecoded=result.sbi_undecoded)


def _compare(capture: str, list_name: str):
    entries = appmap.load_list(LISTS / list_name)
    return appmap.compare(entries, _report(capture), source=list_name)


def _codes(mapping) -> list[tuple[str, str]]:
    return sorted((f["code"], f["identifier"]) for f in mapping.findings())


def test_a_complete_list_has_no_findings():
    assert _codes(_compare(NORMAL, "apps-complete.yaml")) == []


def test_dynamic_rule_names_are_not_asked_of_the_list():
    """`video-streaming-std` and `voip-detect` are defined by the message that carries them."""
    mapping = _compare(NORMAL, "apps-complete.yaml")
    assert {escape for escape in (policychain.escape(i.observed.name) for i in mapping.identifiers)} == {
        "gold-pass-std", "VOIP_APP_01"}


def test_a1_provisioned_but_not_listed_once_per_identifier_not_once_per_hop():
    assert _codes(_compare(NORMAL, "apps-missing.yaml")) == [("A1", "VOIP_APP_01")]


def test_a2_names_the_normalisation_and_never_guesses():
    mapping = _compare(NORMAL, "apps-case.yaml")
    assert _codes(mapping) == [("A2", "VOIP_APP_01"), ("A2", "gold-pass-std")]
    how = {i.observed.name.decode(): i.normalised_by for i in mapping.identifiers}
    assert how == {"gold-pass-std": ["case folded"], "VOIP_APP_01": ["separators - _ . unified"]}


def test_a_typo_is_not_a_variant(tmp_path):
    """Edit distance 1 is not evidence."""
    path = tmp_path / "typo.yaml"
    path.write_text("applications:\n  - name: gold-pass-sdt\n    kind: predefined-rule\n"
                    "  - name: VOIP_APP_01\n    kind: tdf-app\n", encoding="utf-8")
    mapping = appmap.compare(appmap.load_list(path), _report(NORMAL), source="typo.yaml")
    assert ("A1", "gold-pass-std") in _codes(mapping) and not any(c == "A2" for c, _ in _codes(mapping))
    assert [e.text for e in mapping.not_seen] == ["gold-pass-sdt"]


def test_a3_same_name_other_kind():
    mapping = _compare(NORMAL, "apps-kind.yaml")
    assert _codes(mapping) == [("A3", "VOIP_APP_01")]
    (ident,) = [i for i in mapping.identifiers if i.verdict == "A3"]
    assert ident.kinds_listed == ["predefined-rule"] and ident.observed.kind == "tdf-app"


def test_an_application_id_listed_as_either_of_its_two_kinds_is_the_same_identifier(tmp_path):
    path = tmp_path / "pfcp.yaml"
    path.write_text("applications:\n  - name: gold-pass-std\n    kind: predefined-rule\n"
                    "  - name: VOIP_APP_01\n    kind: pfcp-app-id\n", encoding="utf-8")
    assert _codes(appmap.compare(appmap.load_list(path), _report(NORMAL), source="x")) == []


def test_a4_is_worded_as_not_seen_in_this_capture():
    mapping = _compare(NORMAL, "apps-extra.yaml")
    assert _codes(mapping) == [("A4", "CHAT_APP_07"), ("A4", "silver-pass-std")]
    assert all("not seen in this capture" in f["summary"] for f in mapping.findings())


def test_a_listed_name_that_matched_by_a2_is_not_also_reported_as_not_seen():
    mapping = _compare(NORMAL, "apps-case.yaml")
    assert mapping.not_seen == []


def test_a5_a_mismatch_that_a_rejection_names():
    mapping = _compare("policy-pfcp-rejected", "apps-missing.yaml")
    assert _codes(mapping) == [("A1", "GAMING_APP_01"), ("A1", "VOIP_APP_01"), ("A5", "GAMING_APP_01")]
    (a5,) = [f for f in mapping.findings() if f["code"] == "A5"]
    assert "C3" in a5["summary"]


def test_a5_is_not_raised_for_a_listed_name_that_was_rejected(tmp_path):
    path = tmp_path / "all.yaml"
    path.write_text("applications:\n  - name: gold-pass-std\n    kind: predefined-rule\n"
                    "  - name: VOIP_APP_01\n    kind: tdf-app\n  - name: GAMING_APP_01\n    kind: tdf-app\n",
                    encoding="utf-8")
    mapping = appmap.compare(appmap.load_list(path), _report("policy-pfcp-rejected"), source="x")
    assert _codes(mapping) == []  # rejected, but the name is in the DPI's list: not a mapping problem


def test_a6_shows_the_unusual_byte_and_still_names_the_variant():
    mapping = _compare("policy-name-drift", "apps-complete.yaml")
    by_name = {policychain.escape(i.observed.name): i for i in mapping.identifiers}
    drifted = by_name["Gold-Pass-Std\\x00"]
    assert drifted.verdict == "A2" and drifted.flags == ["A6"]
    assert drifted.normalised_by == ["trailing NUL removed", "case folded"]
    assert "A6" in {f["code"] for f in mapping.findings()}


def test_n7_application_ids_are_compared_and_a_case_difference_is_an_a2():
    entries = appmap.load_list(LISTS / "apps-n7-complete.yaml")
    assert _codes(appmap.compare(entries, _report("policy-n7-n4-normal"), source="x")) == []
    mapping = appmap.compare(entries, _report("policy-n7-name-drift"), source="x")
    assert {i.observed.name.decode(): i.verdict for i in mapping.identifiers} == {
        "video-streaming-std": "ok", "Video-Streaming-Std": "A2", "VOIP_APP_01": "ok"}


def test_sd_adc_names_are_provisioned_identifiers(tmp_path):
    path = tmp_path / "adc.yaml"
    path.write_text("applications:\n  - name: adc-video\n    kind: adc\n", encoding="utf-8")
    mapping = appmap.compare(appmap.load_list(path), _report("policy-sd-adc"), source="x")
    assert _codes(mapping) == [("A1", "ADC_APP_01")]


def test_csv_gives_the_same_answer_as_yaml():
    yaml_doc = _compare(NORMAL, "apps-complete.yaml").to_dict()
    csv_doc = _compare(NORMAL, "apps-complete.csv").to_dict()
    for doc in (yaml_doc, csv_doc):
        doc["list"]["source"] = "x"
        for ident in doc["identifiers"]:
            ident["matched_entry"].pop("line")  # the only thing that differs: where in each file the entry sits
    assert yaml_doc == csv_doc


# ── the loader ───────────────────────────────────────────────────────


def test_the_loader_reports_every_problem_with_its_line_number():
    with pytest.raises(appmap.AppListError) as caught:
        appmap.load_list(LISTS / "apps-invalid.yaml")
    problems = caught.value.problems
    assert [p.split(":")[0] for p in problems] == ["line 6", "line 8", "line 10"]
    assert "already listed on line 3" in problems[0] and "`name` is missing" in problems[1]
    assert "tdf-application" in problems[2]


def test_the_csv_loader_reports_line_numbers_too(tmp_path):
    path = tmp_path / "bad.csv"
    path.write_text("name,kind,dpi\na,predefined-rule,x\na,predefined-rule,y\n,tdf-app,z\n", encoding="utf-8")
    with pytest.raises(appmap.AppListError) as caught:
        appmap.load_list(path)
    assert [p.split(":")[0] for p in caught.value.problems] == ["line 3", "line 4"]


def test_the_same_name_with_two_kinds_is_not_a_duplicate(tmp_path):
    path = tmp_path / "two.yaml"
    path.write_text("applications:\n  - name: x\n    kind: tdf-app\n  - name: x\n    kind: rule-base\n", encoding="utf-8")
    assert len(appmap.load_list(path)) == 2


def test_names_are_compared_byte_for_byte_so_a_trailing_space_in_the_list_is_kept(tmp_path):
    path = tmp_path / "space.yaml"
    path.write_text('applications:\n  - name: "gold-pass-std "\n    kind: predefined-rule\n', encoding="utf-8")
    (entry,) = appmap.load_list(path)
    assert entry.name == b"gold-pass-std "
    mapping = appmap.compare([entry], _report(NORMAL), source="x")
    ident = next(i for i in mapping.identifiers if i.observed.name == b"gold-pass-std")
    assert ident.verdict == "A2" and ident.normalised_by == ["surrounding whitespace trimmed"]


@pytest.mark.parametrize("name", ["notes.txt", "list"])
def test_an_unknown_extension_is_refused(tmp_path, name):
    path = tmp_path / name
    path.write_text("x", encoding="utf-8")
    with pytest.raises(appmap.AppListError):
        appmap.load_list(path)


# ── CLI ──────────────────────────────────────────────────────────────


def test_cli_adds_the_mapping_to_the_json(capsys):
    assert cli.main(["policy", str(FIXTURES / NORMAL / "capture.pcap"), "--json",
                     "--app-list", str(LISTS / "apps-missing.yaml")]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert [f["code"] for f in doc["application_mapping"]["findings"]] == ["A1"]
    assert doc["totals"]["findings"] == {}  # the signalling itself is healthy


def test_cli_exits_2_and_prints_the_lines_for_a_bad_list(capsys):
    assert cli.main(["policy", str(FIXTURES / NORMAL / "capture.pcap"), "--app-list", str(LISTS / "apps-invalid.yaml")]) == 2
    err = capsys.readouterr().err
    assert "line 6" in err and "line 8" in err and "line 10" in err


def test_cli_text_in_chinese(capsys):
    assert cli.main(["policy", str(FIXTURES / NORMAL / "capture.pcap"), "--app-list", str(LISTS / "apps-case.yaml"),
                     "--lang", "zh_TW"]) == 0
    out = capsys.readouterr().out
    assert "應用對應檢查" in out and "不分大小寫" in out
