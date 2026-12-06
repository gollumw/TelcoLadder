# Design: policy chain, application mapping and subscriber binding for DPI troubleshooting

Status: **phases P1-P4 are implemented** (policy fields, `telcoladder policy`, `--app-list`, and the browser's *Policy* and
*Applications* views); the acceptance record is [dpi-p1-p3-validation.md](dpi-p1-p3-validation.md). Section 2 describes the code *before* P1. The binding checks
(scenario 3) and the MCP tools describe later phases (P5-P7): designed, not built. Where the
implementation differs from the first sketch, the text below says what was built.

## 0. What this is for, in priority order

A DPI node on Gi / SGi / N6 enforces policy that the core decided elsewhere.
When it misbehaves, the work is mostly not inside the DPI:

1. **Policy chain trace (first).** Subscriber (IMSI / MSISDN / UE IP /
   APN-DNN) → PCRF / PCF decision (Gx CCR-I/U/T, CCA, RAR/RAA,
   Charging-Rule-Install/Remove, ADC rules, TDF-Application-Identifier, Sd when
   present; N7 SmPolicy decisions in 5G) → enforcement on PGW-U / UPF (Sx / N4
   PFCP PDR / FAR / QER / URR, Application ID, predefined rule names). For every
   hop: was it sent, was it accepted (Result-Code, Experimental-Result,
   Charging-Rule-Report, PFCP cause), and how long did it take.
2. **Application mapping (second).** Once the signalling is proven healthy:
   do the application names the core provisions (rule names, rule-base names,
   TDF-Application-Identifier, ADC rules, PFCP Application ID, predefined rules)
   exist in the DPI's own application definitions? Input is a list the user
   supplies (CSV / YAML); no vendor log format is assumed.
3. **UE-IP-to-subscriber binding races (third).** Accounting arriving after
   traffic, a lost Stop with the address reassigned, missing or wrong binding
   fields, partially bound multi-session / dual-stack subscribers.

## 1. Offline by construction

Operator security rules commonly forbid sending network data to AI or cloud
services. Every troubleshooting function in this design therefore:

* runs entirely on the user's machine, from a capture file and (for 0.2) a
  local application list;
* needs no AI, no network access and no account: the verdicts are
  deterministic rules over decoded packets — the same input gives the same
  output on any machine;
* sends nothing anywhere.

What the code already guarantees today, and what this design must keep:

| Property | Today |
|---|---|
| runtime dependencies | `tshark` and PyYAML only |
| browser view | served by `telcoladder serve` on `127.0.0.1` by default; the bundle is committed under `telcoladder/static/` and loads nothing from outside — every `fetch` goes to the local `/api/` |
| AI integration | none in the engine. The MCP server is a separate subcommand (`telcoladder mcp`, stdio only, no HTTP transport) that does nothing unless an agent client the user installed spawns it |

Design commitments for the new features:

* All three checks are complete in the CLI and the browser. **MCP is an
  optional extra surface, off unless the user runs `telcoladder mcp`**; no
  finding exists only there.
* A new test pins the property: engine modules may not import
  network-capable client libraries (`urllib.request`, `http.client`,
  `socket` outside the local server), and the built bundle may not reference
  an absolute URL it loads. The user guide gains a short "Offline guarantee"
  section stating exactly what is tested — no claim beyond it.

---

## 2. What the tool reads today

### Policy chain

| Hop | Adapter | Read today | Not read |
|---|---|---|---|
| Gx (app 16777238) | `adapters/diameter.py` | command, Session-Id, Result-Code / Experimental-Result (grouped AVP walked from raw bytes, because `-T ek` flattens grouped AVPs), `User-Name` → SUPI, `Subscription-Id` type 0 → MSISDN; request/answer pairing and per-hop legs in `diameterflows.py` | `CC-Request-Type`, `CC-Request-Number`, Charging-Rule-Install / Remove / Report and their contents (rule name, rule-base name, PCC-Rule-Status, Rule-Failure-Code, Flow-Description, Precedence), ADC-Rule-*, TDF-Application-Identifier, Event-Trigger, `Framed-IP-Address`, `Called-Station-Id`, `Subscription-Id` type 1 (IMSI) |
| Sd (app 16777303) | — | the message, as an unnamed application number | everything else; Sd is not in `APPLICATIONS` |
| N7 (`npcf-smpolicycontrol`) | `adapters/sbi.py` | the HTTP/2 request/response, service name, PCF/SMF roles (`nf.py`), SUPI from path or body | SmPolicyDecision contents (`pccRules`, `sessRules`, `qosDecs`, `traffContDecs`, `appId`, `refQosData`), `ruleReports` in update requests, `ipv4Address` / `dnn` in SmPolicyContextData |
| Sx / N4 (PFCP) | `adapters/pfcp.py` | message type, SEID, F-TEID, Outer Header Creation, cause (cause table `pfcp.yaml`), Session Deletion releases | PDR / FAR / QER / URR IDs, precedence, PDI Application ID, SDF flow description, Activate / Deactivate Predefined Rules, Failed Rule ID, Offending IE, UE IP Address, Network Instance |

### Subscriber binding

| Source | Read today |
|---|---|
| RADIUS | **nothing**: outside the display-filter union; `coverage.KNOWN_UNSUPPORTED` names it in the unclaimed-traffic census |
| GTPv2-C | IMSI → SUPI, TEIDs, APN and EBI in `detail`; **PAA, PDN type, Charging ID, MSISDN not read** |
| NAS-5GS | UE IPv4 and DNN in `detail` (PDU-session matrix); IPv6 interface identifier not read |
| NAS-EPS | PDN address not read |
| GTP-U | one `Message` per G-PDU joined by `gtp_tunnel(dst, TEID)`; inner IP header not read |
| Plain IP (no GTP) | **not read** — counted as unclaimed TCP/UDP |

### Correlation

`correlate.py` is a union-find over `Message.identity_keys`, `lifecycle.py`
splits reused keys on confirmed releases. Gx joins a subscriber through
IMSI / MSISDN / Session-Id; PFCP joins through F-TEIDs shared with GTPv2-C
(S5/S8) or NGAP. **When a capture holds only Gx + Sx (or N7 + N4) the two are
not joined today**: nothing they both carry is an identity key — the common
fact is the UE address and APN/DNN.

### Anonymisation

`anonymize.py` rewrites every `FT_IPv4` / `FT_IPv6` field by type, but its
identifier lists lack `radius.3GPP_IMSI`, `radius.Calling_Station_Id`,
`radius.User_Name`, and byte-typed prefix fields
(`radius.Framed_IPv6_Prefix`, `diameter.Framed-IPv6-Prefix`, the GTPv2 PAA
prefix). Rule and application names are not personal data, but they can name
an operator's products. They are kept by default, because they are what is being debugged; pseudonymising them
on request (`--pseudonymise-rule-names`) is planned with the binding phase's anonymiser work and is not built yet.

---

## 3. Scenario 1 — policy chain trace

### 3.1 The chain as a record

A new module `policychain.py` builds, per policy session, a **rule ledger**:
one row per (session, rule) with every event that touched the rule, in order:

```
rule <name>  kind: dynamic | predefined | rule-base | adc | tdf-app
  decided     CCA-I / RAR / N7 201 / N7 notify      frame, time, PCRF/PCF → PCEF/SMF
  answered    RAA Result-Code / N7 HTTP status       frame, time, accepted?
  pushed      PFCP Establishment / Modification     frame, time, what carried it (see 3.3)
  enforced    PFCP Response cause                    frame, time, accepted? Failed Rule ID / Offending IE
  reported    Charging-Rule-Report / N7 ruleReports  frame, time, status, failure code
  removed     Charging-Rule-Remove / N7 decision     frame, time
```

Session-level hops (CCR → CCA, RAR → RAA, PFCP request → response, decision →
first PFCP message) are rows of their own with their latency.

A policy session is: a Gx / Sd `Session-Id`; an N7 SM policy association
(`sm-policies/{id}`, the resource id from the 201 `Location`, the same pattern
`sbi.py` uses for `sm-contexts`); a PFCP session (SEID pair).

### 3.2 Joining policy to enforcement

In order of strength, each join labelled in the output with the evidence used:

1. **Same subscriber flow** — Gx/N7 and PFCP already share a flow through
   existing keys (SUPI ↔ GTPv2-C ↔ F-TEID ↔ PFCP, or SUPI ↔ NAS ↔ NGAP ↔ PFCP).
2. **Same UE address and APN/DNN, overlapping in time** — Gx
   `Framed-IP-Address` + `Called-Station-Id`, or N7 `ipv4Address` + `dnn`,
   equal to PFCP UE IP Address + Network Instance / APN-DNN, both sessions
   open at the same time. This is the usual case on a Gx + Sx capture. It is a
   **pairing in the policy-chain view, not a correlation key** (section 5.1
   gives the reason); it is reported as "joined by UE address", and two
   candidates for one session are reported as ambiguous, never resolved.

### 3.3 Rule to PFCP: only what the wire states

A dynamic PCC rule is translated by PGW-C / SMF into PDRs, FARs, QERs and URRs;
**the rule name is not on N4.** The tool therefore links a rule to N4 only
through facts both sides carry:

| Rule kind | N4 evidence | Link |
|---|---|---|
| predefined rule (`Charging-Rule-Name` without definition) | Activate / Deactivate Predefined Rules IE carries the name | byte-equal name |
| rule base | same IE (PGW-C may expand it) | byte-equal name, otherwise "not visible on N4" |
| application detection (TDF-Application-Identifier, ADC, N7 `appId`) | PDI Application ID | byte-equal identifier |
| dynamic rule with Flow-Description | PDI SDF Filter flow description | byte-equal IPFilterRule string |
| anything else | — | **"rule-level enforcement not visible on the wire"**; session-level evidence only (a modification followed, accepted, with *n* PDRs) |

No fuzzy matching on precedence or QoS values: similarity is not evidence, and
a wrong link would be believed.

### 3.4 Detections

| # | Finding | Evidence |
|---|---|---|
| C1 | **decided, not pushed** — a rule was installed / removed at the PCRF/PCF, the PFCP session for that subscriber is in the capture, and no Establishment / Modification follows | the decision frame; the PFCP session's frames. If no PFCP is in the capture at all: *not visible*, never C1 |
| C2 | **rejected at a hop** — CCA / RAA Result-Code or Experimental-Result not success; N7 4xx/5xx; PFCP cause not accepted (with Failed Rule ID / Offending IE when present) | the answer frame and its cause entry from the existing tables |
| C3 | **reported inactive** — Charging-Rule-Report or N7 `ruleReports` with an inactive status and a failure code | report frame; failure code name from a new cause table built from `tshark -G values` |
| C4 | **unanswered** — RAR, CCR, N7 request or PFCP request with no answer in the capture | request frame; reuses the never-completed rule in `procedures` |
| C5 | **ledger inconsistencies** — remove of a never-installed rule (within the capture), install of an already-active rule, removed at the PCRF but no Deactivate Predefined Rules / Remove PDR on N4 | the frames on each side |
| C6 | **name differs between hops** — a predefined name on Gx and the name on N4 differ only in case, whitespace or a trailing NUL | both byte strings, shown escaped |
| — | **hop latency** — CCR→CCA, RAR→RAA, decision→first PFCP, PFCP request→response, N7 request→response | numbers only; judged against the user's thresholds in the browser and `--threshold` on the CLI (the existing `behavior.py` / `kpiThresholds.ts` rule) |

A capture that starts mid-session shows rules active before it began; their
install is *not visible*, and C5 never fires for them.

### 3.5 Modules

| Module | Change |
|---|---|
| `adapters/diameter.py` | *(built in P1)* add Sd (16777303) to `APPLICATIONS`; Gx/Sd/Gy: walk Charging-Rule-Install / Remove / Report, ADC-Rule-Install / Remove / Report from raw bytes (same `_walk_avps` as `Experimental-Result`, because the flattened rule-name list cannot say which names were installed and which removed); read `CC-Request-Type`, `CC-Request-Number`, `TDF-Application-Identifier`, `Framed-IP-Address`, `Called-Station-Id`; `Subscription-Id` type 1 → SUPI |
| `adapters/sbi.py` | for `npcf-smpolicycontrol`: decision and report members through the existing `_json_members`; the SM-policy resource id as a new `IdKind.SM_POLICY_REF`. *Built:* the decision body is read from the raw DATA bytes (`http2.data.data`) rather than through `_json_members`, which flattens the nesting; the key is an exchange-class key (it pairs an update or delete with its create, like a stream id) so that no existing capture changes its flow count |
| `adapters/pfcp.py` | grouped IEs (Create / Update / Remove PDR, FAR, QER, URR; PDI; Activate / Deactivate Predefined Rules; Failed Rule ID) *Built:* measured in P1 - `-T ek` does not keep IE grouping, so identifiers are read as per-message sets, Activate vs Deactivate Predefined Rules is told apart by the `pfcp.ie_type` order (and left unclassified if the counts disagree), and an Application ID is read from either of tshark's two fields (`application_id` / `application_id_str`). No frame-byte walking was needed |
| `data/causes/` | `diameter_rule_failure_code.yaml` (Rule-Failure-Code), `diameter_pcc_rule_status.yaml`, names verbatim from `tshark -G values`; N7 failure codes are strings in the JSON and need no table |
| `policychain.py` | *(P2)* **new**: ledger, joins, detections; consumes flows, adds no wire inference |

---

## 4. Scenario 2 — application mapping

### 4.1 Input: the user's list, nothing else

```yaml
# dpi-apps.yaml — written by the user from their DPI's configuration
applications:
  - name: video-streaming-std        # the name as the core provisions it
    kind: predefined-rule            # predefined-rule | rule-base | pcc-rule | adc | tdf-app | pfcp-app-id | any
    dpi: StreamingVideo              # the DPI's own application / signature name (free text, shown only)
  - name: VOIP_APP_01
    kind: tdf-app
    dpi: VoIP
```

CSV with the same columns is accepted. The file is read locally; no vendor
export format is parsed or assumed. A loader validates the columns and refuses
duplicates with the line number.

### 4.2 What is compared

Every application identifier provisioned in the capture — Charging-Rule-Name
and Charging-Rule-Base-Name (install and remove), ADC rule names,
TDF-Application-Identifier, N7 `appId` and PCC rule ids, PFCP Application ID
and predefined rule names — becomes an **observed identifier** with its kind,
hop, session count and first frame. Then:

| # | Finding | Rule |
|---|---|---|
| A1 | **provisioned, not in the DPI list** | no byte-equal entry |
| A2 | **spelling variant** | not byte-equal, but equal after a stated normalisation: case fold; trimmed whitespace; trailing NUL removed; `-` / `_` / `.` unified. Each finding names the normalisation that matched. There is no edit-distance matching: a typo stays an A1 |
| A3 | **kind mismatch** | byte-equal name, but provisioned as a different kind than the list says (e.g. sent as TDF-Application-Identifier, listed as predefined rule) |
| A4 | **in the list, not provisioned in this capture** | worded as "not seen in this capture" — a capture covers the sessions it holds, not the network |
| A5 | **provisioned and rejected** | the identifier is also in a C2/C3 finding (e.g. a Rule-Failure-Code naming an unknown rule) — the strongest evidence that the mismatch matters |
| A6 | **non-printable bytes** | the identifier contains control or non-ASCII bytes; shown escaped |

Output per identifier: observed bytes (escaped), kind, where seen (hop,
frame, sessions), list entry matched (or the nearest by A2), verdict.

### 4.3 Modules

`appmap.py` (**new**): list loader and comparison; consumes `policychain`
observed identifiers. CLI `--app-list PATH`; browser: a file picker that
reads the list in the page and posts it to the local server only.

---

## 5. Scenario 3 — UE address to subscriber binding

### 5.1 A UE address is evidence, not an identity key

Making `UE_IP` a union-find key is rejected: reassignment is one of the faults
being looked for, and a shared key merges the old and new owner into one flow
(`lifecycle` can split only on a confirmed release — the lost Stop is exactly
the case without one); private pools overlap across APNs, and plain IP carries
no APN to scope a key with; and a conflict needs both claimants side by side,
which union-find erases. Adapters write the address into `detail`; a
post-correlation module builds **binding intervals**.

### 5.2 Modules

| Module | Change |
|---|---|
| `adapters/radius.py` | **new**: Accounting-Request (Start / Interim-Update / Stop / Accounting-On / Off), Accounting-Response. Access-Request / Accept / Reject are not read: RADIUS scope is Accounting only. Keys: `3GPP-IMSI` → SUPI; `Acct-Session-Id` → new `RADIUS_SESSION` scoped to the NAS; `3GPP-Charging-ID` + `3GPP-GGSN-Address` → new `CHARGING_ID`; a `RADIUS_TRANSACTION` pairing key (`SOLITARY`). `detail`: Framed-IP-Address, Framed-IPv6-Prefix, Delegated-IPv6-Prefix, Called-Station-Id, 3GPP-PDP-Type, 3GPP-RAT-Type, Acct-Delay-Time, Event-Timestamp, Acct-Terminate-Cause, NAS-IP-Address. Release: the Accounting-Response to a Stop. Cause table for Acct-Terminate-Cause from `tshark -G values` |
| `adapters/gtpv2.py` | PAA (only from an accepted Create Session Response — the request carries an all-zero address for dynamic allocation), PDN type, Charging ID → `CHARGING_ID` scoped to the PGW-C, MSISDN via `identity.msisdn_from_tbcd` |
| `adapters/pfcp.py` | UE IP Address IE (v4, v6, prefix length, allocation flags), Network Instance, APN-DNN |
| `adapters/naseps.py`, `adapters/nas5gs.py` | PDN address; IPv6 interface identifier (5G NAS hands over only the IID — the prefix arrives by Router Advertisement on the user plane) |
| `adapters/gtp.py` | inner source / destination of a G-PDU (uplink inner source = UE) |
| `ipbinding.py` | **new**: `Binding(family, address-or-prefix, apn, supi, msisdn, source, opened, closed, close_kind)`, every field `Sourced \| None`; the subscriber comes from the **flow** and only when it holds exactly one SUPI |
| `userplane.py` | **new**: plain IP and inner G-PDU headers **aggregated** per address per second (packets, bytes, direction, first / last frame) — never one ladder row per packet; same `extract` / `-T ek` path and `-o` / decode-as rules; `coverage` gains a "user plane, aggregated" reason so every frame still lands in exactly one reason |

On plain IP an address is a UE address only if a binding names it or the user
passes `--ue-pool CIDR`; no guess from ports or direction.

### 5.3 Detections

| # | Finding |
|---|---|
| B1 | **late binding** — user-plane traffic before the first binding from the selected source (gap, packets, bytes); the core's allocation (PAA / PFCP UE IP / CCR-I) before the RADIUS Start (accounting lag); `Acct-Delay-Time > 0` as stated. If no allocation event for the address is in the capture, the result is **indeterminate** ("session may predate the capture"), never B1 |
| B2 | **stale binding** — two subscribers bound to one (APN, address) with the first never closed; old Stop after the new Start; Interim after Stop; GTP-C / PFCP / CCR-T closed but no RADIUS Stop; Accounting-On / Off with bindings of that NAS still open |
| B3 | **missing / wrong fields** — Start or CCR-I without an address; Start without a subscriber identity or without Called-Station-Id; Framed-IP ≠ PAA, Framed-IPv6-Prefix ≠ PAA prefix, Called-Station-Id ≠ GTPv2 APN / PFCP APN-DNN (joined by `CHARGING_ID` or by the flow); Interim address ≠ Start address; GTP-U inner address ≠ bound address |
| B4 | **partial binding** — IPv4v6 PDN bound for one family only (with the other family's traffic counted); *k* sessions, fewer bound; one address live in two APNs at once — reported as ambiguity for an address-keyed DPI, not as a network failure |

Gaps are numbers; the user's tolerance applies in the browser and via
`--late-tolerance` (default 0). When the user plane and the binding source come
from different capture points, the output says the gap compares two clocks.

### 5.4 Input modes

| Mode | Says |
|---|---|
| user plane only | inventory of active UE addresses (needs `--ue-pool`); `not_visible` states that no binding source is in the capture, so no B-finding is possible |
| GTP-U with its signalling | inner addresses bound through existing tunnel keys — the reference every other source is compared with |
| user plane + RADIUS / Gx / GTP-C / PFCP | B1–B4; `--mapping-source radius\|gx\|gtpc\|pfcp` names the feed the DPI consumes |

---

## 6. Outputs

All computed on the server / in the engine; the browser only formats (the
Overview rule).

**CLI** — `telcoladder policy CAPTURE [--app-list PATH] [--threshold …]` for
scenarios 1–2 and `telcoladder binding CAPTURE [--ue-pool …]
[--mapping-source …] [--late-tolerance …]` for scenario 3, each with `--json`;
a short section in `summarize`. Examples in docs are generated from fixtures,
never composed.

**Browser**

* *Policy* view: one row per policy session; columns PCRF/PCF → PCEF/SMF →
  PGW-U/UPF; each rule a horizontal ledger with a dot per hop (green
  accepted, red rejected, hollow not seen) and the latency between dots;
  clicking a dot opens the ladder at that frame.
* *Applications* view: the A-findings table, filterable by verdict, with the
  observed bytes escaped.
* *Addresses* view: one track per UE address, binding bars per source,
  Start / Interim / Stop markers, a user-plane activity band, red overlays for
  B1 / B2.
* Ladder: Gx / Sd / N7 / PFCP / RADIUS rows as today, with a chip naming the
  rules a row installs, removes or reports.

**MCP (optional, off unless started)** — `trace_policy_chain`,
`check_application_mapping`, `check_subscriber_binding`, returning the same
facts as the CLI JSON plus `not_visible`.

---

## 7. Samples and tests

### 7.1 How samples are made

All synthetic, hand-written byte-for-byte by a deterministic `make.py` per
fixture (the `tests/fixtures/diameter-epc-ims/make.py` pattern: no randomness,
no current time), with a `scenario.md` stating what the capture proves and what
it does not. Provenance: "designed from telecom engineering practice".
Identifiers: IMSIs in the E.212 test network (MCC 001 / MNC 01); node and UE
addresses from RFC 5737 and `2001:db8::/32`; MSISDNs invented with a visible
pattern and added to the invented-number allowlist in
`tests/test_no_real_subscriber_data.py`; APNs / DNNs such as `internet.test`;
rule and application names invented and generic (`video-streaming-std`,
`VOIP_APP_01`), naming no operator product. DPI application lists are
synthetic YAML / CSV files beside the captures.

### 7.2 Fixtures and expected results

**Scenario 1 — `policy-*`** (4G: Gx + Sx, PCRF / PGW-C / PGW-U; 5G: N7 + N4)

| Fixture | Content | Expected |
|---|---|---|
| `policy-gx-sx-normal` | Gx + Sx only, no GTPv2-C: CCR-I → CCA-I (one dynamic rule with Flow-Description, one predefined rule, one TDF-Application-Identifier) → Sx Establishment (matching SDF filter, Activate Predefined Rules, Application ID) → accepted; RAR remove → RAA → Sx Modification; CCR-T | 3 rules, every hop accepted, each rule linked to N4 by the evidence in 3.3, joined by UE address + APN and labelled so; **0 findings**; latencies listed |
| `policy-rule-not-pushed` | RAR installs a rule, RAA success, no Sx Modification although the PFCP session is in the capture | C1 |
| `policy-pfcp-rejected` | Sx Modification answered with a rule-creation failure cause and Failed Rule ID; CCR-U with Charging-Rule-Report inactive + Rule-Failure-Code | C2 and C3 |
| `policy-raa-error` | RAA with Result-Code 5002 (unknown session id) | C2 with the cause entry |
| `policy-unanswered` | RAR without RAA; Sx request without response | C4 ×2 |
| `policy-name-drift` | predefined rule name on Gx differs from the N4 name in case and a trailing NUL | C6 with both byte strings |
| `policy-mid-session` | capture starts with a CCR-U and a remove of a rule installed earlier | no C5 (*not visible*) |
| `policy-n7-n4-normal` | 5G: SMF → PCF create, 201 SmPolicyDecision (pccRules with appId), N4 Establishment with Application ID, update removes a rule, delete | links by Application ID; 0 findings |
| `policy-n7-inactive` | update with `ruleReports` inactive and a failure code; a later update to an unknown association answered 404 | C3 from N7, C2 for the 404 |
| `policy-n7-not-pushed`, `policy-n7-name-drift` | an update decision with no N4 request after it; N7 `appId` vs N4 Application ID in another case | C1; C6 |
| `policy-cca-error` | CCA with an Experimental-Result-Code, no PFCP | C2 (and no C1: nothing to compare with) |
| `policy-ledger` | remove of a never-installed rule; identical re-install; removed at the PCRF but not deactivated on N4 | C5 ×3 |
| `policy-unanswered-decision` | RAR installs a rule, no RAA, nothing on N4 | C4 only |
| `policy-ambiguous-join` | two PFCP sessions open for the same UE address and APN | not paired, ambiguity reported |
| `policy-sd-adc` | Sd TSR/TSA with ADC rule install | Sd named; ADC rule in the ledger |

**Scenario 2 — application lists** (`tests/fixtures/policy-common/lists/`, each compared with a scenario 1 capture)

| List | Against | Expected |
|---|---|---|
| `apps-complete.yaml` | `policy-gx-sx-normal` | 0 findings |
| `apps-missing.yaml` (one entry removed) | same | A1 for that identifier |
| `apps-case.yaml` (one name in another case, one with `_` for `-`) | same | A2 ×2, each naming its normalisation |
| `apps-kind.yaml` (TDF id listed as predefined rule) | same | A3 |
| `apps-extra.yaml` (two entries never provisioned) | same | A4 ×2, worded "not seen in this capture" |
| `apps-missing.yaml` | `policy-pfcp-rejected` | A1 + A5 (rejected with a failure code) |
| `apps-invalid.yaml` (duplicate, missing column) | — | loader refuses with line numbers |
| `apps-complete.csv` | `policy-gx-sx-normal` | identical result to the YAML |

**Scenario 3 — `binding-*`** (GTPv2-C + RADIUS + Gi plain IP unless stated)

| Fixture | Expected |
|---|---|
| `binding-normal` | 1 binding per source, all agreeing; 0 findings |
| `binding-userplane-only` | inventory only; `not_visible` names the missing source |
| `binding-late-start` | B1: gap, packets before the Start; accounting lag; `Acct-Delay-Time` |
| `binding-predates-capture` | indeterminate; **no B1** |
| `binding-stop-lost-reuse` | B2 overlap + GTP-C closed without RADIUS Stop |
| `binding-stop-after-start` | B2 reversed order + Interim after Stop |
| `binding-nas-restart` | B2 Accounting-On with open bindings |
| `binding-missing-fields` | B3 ×3 (no Framed-IP; Framed-IP ≠ PAA via Charging-ID; APN ≠) |
| `binding-ipv6-prefix` | B3 prefix mismatch |
| `binding-dual-stack-partial` | B4 unbound IPv6 with its traffic |
| `binding-multi-pdn` | B4 missing session; B4 ambiguous address (not a failure) |
| `binding-5g-pfcp` | B1 on N6; GTP-U inner address agrees with PFCP |
| `binding-anonymize` | after `telcoladder anonymize`: no original identifier or prefix survives, and the same findings come out |

### 7.3 Test discipline

* tshark cross-validation for every new field: counts per message type and
  per rule-report status against `tshark -Y`; field values against
  `tshark -T ek` / `-V`; cause-table names against `tshark -G values`.
* Every verdict test mutation-checked (e.g. link rules by precedence →
  `policy-gx-sx-normal` must redden on a false link; drop the indeterminate
  rule → `binding-predates-capture` reddens; compare names case-insensitively
  by default → `apps-case` stops reporting A2).
* The offline test of section 1.
* `Subscription-Id` type 1 → SUPI checked against every existing Diameter
  fixture's flow count before it lands.

---

## 8. Phases and estimate

Working days for one person who knows the codebase; tests are new test
functions.

| Phase | Scope | Tests | Days | Main risk |
|---|---|---|---|---|
| **P1 — policy fields** | Gx/Sd rule AVPs from raw bytes (Gy has no PCC rules and is not read), Sd application, N7 decision / report members, PFCP identifiers, two cause tables, offline test | ~35 | 4 | `ek` keeps no IE grouping (measured); handled by set-valued identifiers and the IE-type order |
| **P2 — policy chain** | `policychain.py` ledger, joins, C1–C6, latencies, CLI `policy`, summary section, `policy-*` fixtures | ~35 | 5 | joining by UE address on Gx + Sx captures: false pairs when pools overlap — mitigated by APN scoping and reporting ambiguity |
| **P3 — application mapping** | `appmap.py`, YAML / CSV loader, A1–A6, CLI `--app-list`, `apps-*` lists | ~20 | 2 | normalisation rules that hide a real difference; kept explicit and named per finding |
| **P4 — browser for 1–2** | *Policy* and *Applications* views, ladder chips, local list upload, i18n zh_TW, user guide incl. offline section | ~15 | 4 | many rules × many sessions on one screen; paging like the packet list |
| **P5 — binding sources** | RADIUS adapter, anonymiser coverage, GTPv2 / PFCP / NAS address fields, `CHARGING_ID`, `ipbinding.py` | ~35 | 4 | anonymiser missing a RADIUS attribute form (a leak path); Charging-ID reuse after a PGW restart |
| **P6 — user plane and binding checks** | `userplane.py`, census reason, B1–B4, CLI `binding`, *Addresses* view, `binding-*` fixtures | ~40 | 6 | user-plane volume: the aggregate pass must not hold packets in memory; cost measured on a generated large file before it is on by default |
| **P7 — optional MCP tools** | three tools over the same JSON | ~8 | 1 | none beyond keeping it opt-in |
| **Total** | | **~190** | **~26** | |

P1–P3 deliver the first two priorities (policy chain, application mapping) in the CLI (~11 days); P4 adds
the browser; P5–P6 are scenario 3.

---

## 9. Design choices

1. **A UE address is evidence, not a correlation key** (5.1), including for the Gx + Sx policy join (3.2). A
   session is paired only when address, APN and time agree and exactly one candidate qualifies.
2. **Rule-to-N4 links only by byte-equal names, Application ID and flow description** (3.3); everything else is
   "not visible on the wire". No similarity-based links.
3. **RADIUS scope is Accounting only** (Start / Interim-Update / Stop / Accounting-On / Off). Access-Request / Accept /
   Reject are not read.
4. **Application list format:** the `name`, `kind`, `dpi` columns of 4.1 are enough; `dpi` is shown and never compared.
5. **A2 shows only named normalisations** (case, surrounding whitespace, trailing NUL, `-` `_` `.` as one separator).
   There is no edit-distance matching.
6. **`Subscription-Id` type 1 → SUPI on Gx:** built, after checking that no existing capture changes its flow count.
7. **Rule and application names in `anonymize`:** kept by default; `--pseudonymise-rule-names` is planned and not built.
8. **MCP for the new checks belongs to a later phase (P7).** Until then every check is complete in the CLI; none depends
   on MCP, and none needs AI or the network.
9. **No default thresholds:** every latency and gap is listed with its value; `--threshold HOP=SECONDS` decides what is slow.
10. **User plane (P6):** the aggregated pass is on by default below a measured size and opt-in (`--user-plane`) above it.
11. **Phase order:** P1 → P2 → P3, then the browser views (P4), then binding sources and checks (P5-P6), then MCP (P7).
