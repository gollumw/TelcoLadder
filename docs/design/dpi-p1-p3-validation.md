# DPI troubleshooting P1-P3: acceptance record

Scope: policy fields (P1), policy chain `telcoladder policy` (P2), application mapping `--app-list` (P3).
Design: [dpi-subscriber-mapping.md](dpi-subscriber-mapping.md). P4-P7 are not built.

## Method

Every scenario is a **synthetic capture written byte for byte** by a deterministic `make.py`
(`tests/fixtures/policy-*`, shared encoders in `tests/fixtures/policy-common/`). Nothing is recorded from a network;
addresses are RFC 5737, subscribers sit in E.212 test network 001/01, every rule and application name is invented.
Each capture is decoded by the **real tshark** (4.6.8 here) - no JSON is fed to the tool directly - and none contains a
malformed packet (asserted by test). The CLI output below is the tool's own, copied verbatim by a script that runs
`telcoladder policy <capture> --json [--app-list <list>]` and compares the finding codes with the expected ones.

Every detection has at least one capture that triggers it and a control that must stay silent. Controls:
`policy-gx-sx-normal`, `policy-n7-n4-normal`, `policy-sd-adc`, `policy-mid-session`, `policy-ambiguous-join`
(zero findings), and the complete lists for P3.

## P2 scenario matrix (C1-C6)

| Capture | Simulation | Expected | Actual CLI output (finding lines) | Result |
|---|---|---|---|---|
| `policy-gx-sx-normal` | Gx + Sx, three rules (dynamic with flow description, predefined, dynamic naming an application), RAR removes the predefined rule, CCR-T and PFCP deletion. Control. | 0 findings; every rule linked to N4 by SDF Filter / Application ID / Activate Predefined Rules | `(no findings)` | **PASS** |
| `policy-n7-n4-normal` | N7 create / 201 with two PCC rules, N4 Establishment with the same Application IDs and flow description, update removes one rule, N4 Modification removes the PDR, delete. Control. | 0 findings | `(no findings)` | **PASS** |
| `policy-sd-adc` | Sd TSR installs and removes one ADC rule, both answered. Control. | 0 findings; enforcement reported as not programmed over N4 | `(no findings)` | **PASS** |
| `policy-mid-session` | Capture starts with a CCR-U and a RAR removing a rule installed before the capture. Control for C5. | 0 findings; the start is reported as not in the capture | `(no findings)` | **PASS** |
| `policy-ambiguous-join` | Normal Gx session plus two PFCP sessions open at once for the same UE address and APN. Control for the join. | 0 findings; not paired, ambiguity listed | `(no findings)` | **PASS** |
| `policy-rule-not-pushed` | RAR installs `gaming-detect`, RAA success, PFCP session in the capture, no Modification. | C1 on the RAR frame | `C1 f5: Decided and acknowledged in RAR, but the PFCP session shows no Establishment or Modification after it: gaming-detect` | **PASS** |
| `policy-n7-not-pushed` | N7 update response installs `PccRule3`, no N4 request follows. | C1 on the 200 frame | `C1 f6: Decided and acknowledged in 200, but the PFCP session shows no Establishment or Modification after it: PccRule3` | **PASS** |
| `policy-cca-error` | CCA to the initial CCR carries Experimental-Result-Code 5143. | C2 with the 3GPP table name; no C1 (no PFCP) | `C2 f2: Rejected on Gx: DIAMETER_ERROR_BEARER_NOT_AUTHORIZED (5143)` | **PASS** |
| `policy-raa-error` | RAA to a rule-install RAR carries Result-Code 5002. | C2 with the base-table name 5002; no C1 | `C2 f6: Rejected on Gx: DIAMETER_UNKNOWN_SESSION_ID (5002)` | **PASS** |
| `policy-pfcp-rejected` | PFCP Modification answered cause 73 with Failed Rule ID and Offending IE; CCR-U reports the rule INACTIVE with Rule-Failure-Code 14. | C2 on the PFCP response, C3 on the CCR-U | `C2 f8: Rejected on N4 / Sx: Rule creation / modification Failure (73), Failed Rule ID PDR 4, Offending IE 1`<br>`C3 f9: Rule gaming-detect reported INACTIVE, TDF_APPLICATION_IDENTIFIER_ERROR (14)` | **PASS** |
| `policy-n7-inactive` | N7 update carries ruleReports INACTIVE / UNK_RULE_ID; a later update to an unknown association is answered 404. | C3 from ruleReports, C2 for HTTP 404 | `C3 f5: Rule PccRule2 reported INACTIVE, UNK_RULE_ID`<br>`C2 f8: Rejected on N7: HTTP 404` | **PASS** |
| `policy-unanswered` | A RAR with no RAA and a PFCP Modification with no response. | two C4; tshark finds the same two requests | `C4 f5: No answer in the capture to RAR`<br>`C4 f6: No answer in the capture to Modification request` | **PASS** |
| `policy-unanswered-decision` | A RAR installs a rule, no RAA, nothing on N4. | one C4 and no C1 (acceptance unknown) | `C4 f5: No answer in the capture to RAR` | **PASS** |
| `policy-ledger` | Remove of a never-installed rule; identical re-install; removal at the PCRF followed by a Modification that does not deactivate. | three C5, one per check | `C5 f5: Remove of rule never-installed-rule, which this session never installed`<br>`C5 f7: Install of rule video-streaming-std again with exactly the content already installed`<br>`C5 f9,11: Rule gold-pass-std was removed in RAR but the PFCP Modification that followed does not deactivate it` | **PASS** |
| `policy-name-drift` | Gx predefined `gold-pass-std`; N4 Activate Predefined Rules `Gold-Pass-Std` + NUL. | C6 naming trailing NUL removed, case folded | `C6 f2: Charging-Rule-Name gold-pass-std on Gx is Gold-Pass-Std\x00 on N4 (trailing NUL removed, case folded)` | **PASS** |
| `policy-n7-name-drift` | N7 appId `video-streaming-std`; N4 Application ID `Video-Streaming-Std`. | C6 naming case folded | `C6 f2: appId video-streaming-std on N7 is Video-Streaming-Std on N4 (case folded)` | **PASS** |

Reproduce any row: `telcoladder policy tests/fixtures/<capture>/capture.pcap`.

## P3 scenario matrix (A1-A6)

| Capture + list | Simulation | Actual finding lines | Result |
|---|---|---|---|
| `policy-gx-sx-normal` + `apps-complete.yaml` | complete list. Control. | `(no findings)` | **PASS** |
| `policy-gx-sx-normal` + `apps-complete.csv` | the same list as CSV: identical result. Control. | `(no findings)` | **PASS** |
| `policy-n7-n4-normal` + `apps-n7-complete.yaml` | complete list for the 5G capture. Control. | `(no findings)` | **PASS** |
| `policy-gx-sx-normal` + `apps-missing.yaml` | one entry removed (VOIP_APP_01) | `A1: VOIP_APP_01 (tdf-app) is provisioned but has no entry in the list` | **PASS** |
| `policy-gx-sx-normal` + `apps-case.yaml` | one name in another case, one with `-` for `_` | `A2: VOIP_APP_01 is not in the list, but equals VOIP-APP-01 after: separators - _ . unified`<br>`A2: gold-pass-std is not in the list, but equals Gold-Pass-Std after: case folded` | **PASS** |
| `policy-gx-sx-normal` + `apps-kind.yaml` | VOIP_APP_01 listed as a predefined rule | `A3: VOIP_APP_01 is provisioned as tdf-app but listed as predefined-rule` | **PASS** |
| `policy-gx-sx-normal` + `apps-extra.yaml` | two entries never provisioned | `A4: CHAT_APP_07 (tdf-app, line 12) is in the list and was not seen in this capture`<br>`A4: silver-pass-std (predefined-rule, line 9) is in the list and was not seen in this capture` | **PASS** |
| `policy-pfcp-rejected` + `apps-missing.yaml` | GAMING_APP_01 unlisted and named by the C3 rejection | `A1: VOIP_APP_01 (tdf-app) is provisioned but has no entry in the list`<br>`A1: GAMING_APP_01 (tdf-app) is provisioned but has no entry in the list`<br>`A5: GAMING_APP_01 is also named by a rejection (C2, C3)` | **PASS** |
| `policy-name-drift` + `apps-complete.yaml` | N4 name with NUL and another case | `A2: Gold-Pass-Std\x00 is not in the list, but equals gold-pass-std after: trailing NUL removed, case folded`<br>`A6: Gold-Pass-Std\x00 contains a control or non-ASCII byte` | **PASS** |

Reproduce: `telcoladder policy tests/fixtures/<capture>/capture.pcap --app-list tests/fixtures/policy-common/lists/<list>`.
`apps-invalid.yaml` is refused by the loader (exit 2) with `line 6` (duplicate of line 3), `line 8` (no name) and
`line 10` (unknown kind); `apps-complete.csv` gives the same result as the YAML.

## Cross-checks that do not depend on the tool agreeing with itself

| Check | Oracle | Result |
|---|---|---|
| install / remove / report frames of Gx and Sd | `diameter.Charging-Rule-Install` / `-Remove` / `-Report`, `diameter.ADC-Rule-*` frame sets | equal |
| rule names, flow descriptions, TDF application ids, PCC-Rule-Status, Rule-Failure-Code | tshark `-T ek` values | equal |
| Sd named, `TDF-Session` command | `tshark -G values` (`diameter.applicationId`, `diameter.cmd.code`) | agrees |
| PFCP activate / deactivate frames, PDR counts | `pfcp.ie_type == 106 / 107 / 1 / 9 / 15` | equal |
| predefined name keeps its trailing NUL | `pfcp.predef_rules_name` bytes | equal |
| Failed Rule ID, Offending IE, cause 73 | `pfcp.failed_rule_id_type`, `pfcp.pdr_id`, `pfcp.offending_ie`, `pfcp.cause` | equal |
| N7 rule ids, appIds, flow descriptions, removals (`null`), ruleReports | tshark's own JSON paths (`json.path_with_value`) | equal |
| C4 = requests with no answer | `diameter.answer_in`, `pfcp.response_in` (two-pass) | same frames |
| C2 = rejection frames | `pfcp.cause >= 64`, `diameter.Result-Code >= 3000`, `http2.headers.status >= 400` | same frames |
| cause tables | `tshark -G values` (`diameter.Rule-Failure-Code` 24 values, `diameter.PCC-Rule-Status` 3) | verbatim |
| **existing** `diameter-user-dlt` (not written for this) | three RARs without RAA | C4 on exactly those three; tshark agrees |
| **existing** `diameter-epc-ims` | one Gx CCA with Result-Code 5012 | one C2, nothing else |
| `telcoladder anonymize` on `policy-pfcp-rejected`, then `policy` | same capture, pseudonymised addresses and hosts | same findings, same pairing |

### `Subscription-Id` type 1 -> SUPI: flow-count check

Run on all 28 pre-existing fixtures before and after the change: **identical flow counts and identical message
distribution per flow, 0 differences.** (`IdKind.SM_POLICY_REF` first shipped as a SESSION-class key and changed three
fixtures - N7 delete exchanges became flows of their own; it is an EXCHANGE-class key now, like a stream id, and the
comparison above is of the shipped state.)

## Mutation checks

Each change was applied to the code, the named test file run, and the file restored:

| Mutation | Test file | Result |
|---|---|---|
| Gx `Charging-Rule-Remove` read as an install | `test_policy_fields.py` | reddened |
| PFCP Activate / Deactivate not told apart | `test_policy_fields.py` | reddened |
| pair Gx to N4 without comparing the APN | `test_policychain.py` | reddened |
| C1 also asked for decisions nobody acknowledged | `test_policychain.py` | reddened (after adding `policy-unanswered-decision`; it **survived** before that capture existed) |
| C5 fires on a capture that starts mid-session | `test_policychain.py` | reddened |
| link a rule to N4 by "any later request" instead of a stated name | `test_policychain.py` | reddened |
| compare list names case-insensitively by default | `test_appmap.py` | reddened (`apps-case` stops reporting A2) |

## What the tool cannot do, or reports as not visible

* **A dynamic rule's own name is not on N4.** With no flow description and no application id the rule is listed as
  *rule-level enforcement not visible on the wire*; the PFCP Modification that follows is session-level evidence only.
  Rule bases are not linked to N4 (the PGW-C may expand them).
* **Pairing Gx / N7 with PFCP needs the UE address.** No address on either side, or two PFCP sessions with the same
  address and APN open together, gives *not paired* / *ambiguous* and no verdict about enforcement
  (`policy-mid-session`, `policy-ambiguous-join`). A session still open at the end of the capture is treated as open.
  The "same subscriber flow" join is implemented and unit-tested, but no committed capture holds Gx and PFCP in one
  flow (that needs GTPv2-C with matching tunnel ids).
* **No PFCP in the capture means C1 cannot be asked.** A capture that starts mid-session holds rules whose install it
  never saw; the ledger checks (C5) do not fire for them. Sd sessions never pair with N4 (the TDF is not programmed that way).
* **A lost answer and an answer missing from the capture look the same** (C4). Requests whose answer may sit in
  undecodable HTTP/2 headers are listed as not visible, not as C4.
* **N7 bodies tshark cannot read** (compressed, split without reassembly) yield no facts, and so no findings.
* **PFCP grouped IEs are not preserved by tshark's `-T ek`.** Names are therefore compared as sets, and Activate vs
  Deactivate Predefined Rules is told apart by the `ie_type` order; if that order and the name list disagree in
  length, the names are kept with no action rather than guessed.
* C3 needs a failure code, or a rule the ledger holds active; an INACTIVE report for a rule already removed is not flagged.
* Application mapping compares only names that carry no definition (predefined, rule base, ADC names, application
  identifiers); a dynamic rule's name is not compared. `any` in the list matches every kind.
* Timing is chosen by the generator, not measured; latencies on these captures prove the arithmetic, not any network.
* tshark 4.2 (the oldest CI version) may name some PFCP / Diameter fields differently; CI is the check for that.
* Not built: browser views, MCP tools, RADIUS / binding checks, and `anonymize --pseudonymise-rule-names`.
  Rule and application names are kept by default, which is what the anonymiser already does.

## Test run

- `pytest -q`: see the PR for the final count; the full suite passed (1751 tests) before the last fixture was added.
- `cd web && npm run build` (`tsc --noEmit` and `vite build`): passes; no web source changed, the committed bundle is unchanged.
