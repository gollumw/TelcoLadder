"""The `policy-*` scenarios: one function per capture, plus the text of its `scenario.md`.

Each fixture directory holds a three-line `make.py` that calls `write(name, here)`.
Everything is deterministic: fixed timestamps, no randomness, no clock.

Common cast (all invented, none from any network):

* 4G — PCEF / PGW-C `198.51.100.41`, PCRF `198.51.100.51`, PGW-U `198.51.100.42`,
  TDF `198.51.100.43`; subscriber IMSI `001010000000001`, UE `192.0.2.100`, APN `internet.test`.
* 5G — SMF `198.51.100.44`, PCF `198.51.100.52`, UPF `198.51.100.45`.
* Rules: `video-streaming-std` (dynamic, with a flow description), `gold-pass-std`
  (predefined), `voip-detect` (dynamic, naming the application `VOIP_APP_01`).
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

_HERE = Path(__file__).parent


def _load_wire():
    spec = importlib.util.spec_from_file_location("policy_wire", _HERE / "wire.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


w = _load_wire()

FLOW_VIDEO = "permit out ip from 198.51.100.200 to 192.0.2.100"
FLOW_GAME = "permit out ip from 198.51.100.201 to 192.0.2.100"
VIDEO, PREDEF, VOIP_RULE, VOIP_APP = "video-streaming-std", "gold-pass-std", "voip-detect", "VOIP_APP_01"
GAME_RULE, GAME_APP = "gaming-detect", "GAMING_APP_01"

CP, UP = 0x1001, 0x2001  # PFCP SEIDs (control-plane side, user-plane side)
PGWC, PGWU = w.PCEF[0], w.PGW_U


# ── building blocks ──────────────────────────────────────────────────
class Gx:
    """One Gx session between the PGW-C (PCEF) and the PCRF, with a running hop-by-hop counter."""

    def __init__(self, net, seq: int = 1, *, imsi: str = w.IMSI, ue: str = w.UE_V4, apn: str = w.APN):
        self.net, self.imsi, self.ue, self.apn = net, imsi, ue, apn
        self.session = f"{w.PCEF[1]};1000;{seq};{imsi}"
        self.hop = seq * 100
        self.number = 0

    def _next(self) -> int:
        self.hop += 1
        return self.hop

    def ccr(self, t: float, kind: int, *, extra=(), dt: float | None = 0.012, result: int | None = w.SUCCESS,
            experimental: int | None = None, answer_extra=(), ue: str | None = ..., apn: str | None = ...):
        """CCR (PCEF → PCRF) and, unless `dt` is None, its CCA."""
        hop = self._next()
        number = 0 if kind == 1 else self.number + 1
        self.number = number
        self.net.diameter(t, w.PCEF, w.PCRF, w.ccr(
            self.session, kind, number, hop=hop, imsi=self.imsi,
            ue_ip=self.ue if ue is ... else ue, apn=self.apn if apn is ... else apn, extra=list(extra)))
        if dt is not None:
            self.net.diameter(t + dt, w.PCRF, w.PCEF, w.cca(
                self.session, kind, number, hop=hop, result=result, experimental=experimental,
                extra=list(answer_extra)))

    def rar(self, t: float, extra, *, dt: float | None = 0.010, result: int | None = w.SUCCESS,
            experimental: int | None = None, answer_extra=()):
        """RAR (PCRF → PCEF) and, unless `dt` is None, its RAA."""
        hop = self._next()
        self.net.diameter(t, w.PCRF, w.PCEF, w.rar(self.session, hop=hop, extra=list(extra)))
        if dt is not None:
            self.net.diameter(t + dt, w.PCEF, w.PCRF, w.raa(
                self.session, hop=hop, result=result, experimental=experimental, extra=list(answer_extra)))


class Sx:
    """One PFCP session between the PGW-C and PGW-U."""

    def __init__(self, net, *, cp: int = CP, up: int = UP, cp_ip: str = PGWC, up_ip: str = PGWU):
        self.net, self.cp, self.up, self.cp_ip, self.up_ip = net, cp, up, cp_ip, up_ip
        self.seq = 0

    def _next(self) -> int:
        self.seq += 1
        return self.seq

    def establish(self, t: float, pdrs, *, dt: float | None = 0.010, cause: int = 1, answer_extra=()):
        seq = self._next()
        self.net.pfcp(t, self.cp_ip, self.up_ip, w.pfcp(
            w.MSG_EST_REQ, [w.node_id(self.cp_ip), w.f_seid(self.cp, self.cp_ip), *pdrs, w.far(w.IE_CREATE_FAR, 1)],
            seid=0, seq=seq))
        if dt is not None:
            self.net.pfcp(t + dt, self.up_ip, self.cp_ip, w.pfcp(
                w.MSG_EST_RSP, [w.node_id(self.up_ip), w.cause(cause), w.f_seid(self.up, self.up_ip), *answer_extra],
                seid=self.cp, seq=seq))

    def modify(self, t: float, ies, *, dt: float | None = 0.010, cause: int = 1, answer_extra=()):
        seq = self._next()
        self.net.pfcp(t, self.cp_ip, self.up_ip, w.pfcp(w.MSG_MOD_REQ, list(ies), seid=self.up, seq=seq))
        if dt is not None:
            self.net.pfcp(t + dt, self.up_ip, self.cp_ip, w.pfcp(
                w.MSG_MOD_RSP, [w.cause(cause), *answer_extra], seid=self.cp, seq=seq))

    def delete(self, t: float, *, dt: float | None = 0.010):
        seq = self._next()
        self.net.pfcp(t, self.cp_ip, self.up_ip, w.pfcp(w.MSG_DEL_REQ, [], seid=self.up, seq=seq))
        if dt is not None:
            self.net.pfcp(t + dt, self.up_ip, self.cp_ip, w.pfcp(w.MSG_DEL_RSP, [w.cause(1)], seid=self.cp, seq=seq))


def _initial_rules(*, predefined: bytes | str = PREDEF) -> list[bytes]:
    return [w.dynamic_rule(VIDEO, FLOW_VIDEO), w.predefined_rule(predefined), w.dynamic_rule(VOIP_RULE, app_id=VOIP_APP)]


def _initial_pdrs(*, predefined: bytes | str = PREDEF, app: bytes | str = VOIP_APP, ue: str = w.UE_V4,
                  apn: str = w.APN) -> list[bytes]:
    return [
        w.pdr(w.IE_CREATE_PDR, 1, 1, ue=ue, flow=FLOW_VIDEO, net=apn),
        w.pdr(w.IE_CREATE_PDR, 2, 1, app=app, net=apn),
        w.pdr(w.IE_CREATE_PDR, 3, 1, predefined_rule=predefined, net=apn),
    ]


def _start_4g(net, *, predefined: bytes | str = PREDEF, app: bytes | str = VOIP_APP,
              rules: list[bytes] | None = None, ue: str = w.UE_V4, seq: int = 1):
    """CCR-I → CCA-I with three rules, then the PGW-C pushes them to the PGW-U."""
    gx, sx = Gx(net, seq, ue=ue), Sx(net)
    gx.ccr(0.000, 1, answer_extra=rules if rules is not None else _initial_rules())
    sx.establish(0.030, _initial_pdrs(predefined=predefined, app=app, ue=ue))
    return gx, sx


def _end_4g(net, gx: Gx, sx: Sx, t: float = 5.0) -> None:
    gx.ccr(t, 3)
    sx.delete(t + 0.020)


# ── scenarios ────────────────────────────────────────────────────────
def normal(net) -> None:
    """Every hop answers, every rule reaches the user plane under its own name."""
    gx, sx = _start_4g(net)
    gx.rar(2.000, [w.rule_remove(PREDEF)])
    sx.modify(2.030, [w.pdr(w.IE_UPDATE_PDR, 3, 1, deactivate=PREDEF)])
    _end_4g(net, gx, sx)


def cca_error(net) -> None:
    """The PCRF refuses the initial request: CCA carries an Experimental-Result."""
    gx = Gx(net)
    gx.ccr(0.000, 1, experimental=5143)


def rule_not_pushed(net) -> None:
    """RAR installs a new rule and is acknowledged; the PGW-U never hears about it."""
    gx, sx = _start_4g(net)
    gx.rar(2.000, [w.dynamic_rule(GAME_RULE, FLOW_GAME)])
    _end_4g(net, gx, sx)


def pfcp_rejected(net) -> None:
    """The PGW-U refuses the rule, and the PGW-C reports it inactive to the PCRF."""
    gx, sx = _start_4g(net)
    gx.rar(2.000, [w.dynamic_rule(GAME_RULE, FLOW_GAME, app_id=GAME_APP)])
    sx.modify(2.030, [w.pdr(w.IE_CREATE_PDR, 4, 1, app=GAME_APP, flow=FLOW_GAME)],
              cause=w.CAUSE_RULE_CREATION_FAILURE, answer_extra=[w.failed_rule(4), w.offending(w.IE_CREATE_PDR)])
    gx.ccr(2.200, 2, extra=[w.rule_report(GAME_RULE, 1, 14)])
    _end_4g(net, gx, sx)


def raa_error(net) -> None:
    """The PCEF answers the RAR with a base Result-Code (unknown session)."""
    gx, sx = _start_4g(net)
    gx.rar(2.000, [w.dynamic_rule(GAME_RULE, FLOW_GAME)], result=5002)
    _end_4g(net, gx, sx)


def unanswered(net) -> None:
    """A RAR with no RAA, and a PFCP Modification with no response."""
    gx, sx = _start_4g(net)
    gx.rar(2.000, [w.rule_remove(PREDEF)], dt=None)
    sx.modify(2.500, [w.pdr(w.IE_UPDATE_PDR, 3, 1, deactivate=PREDEF)], dt=None)
    gx.ccr(5.000, 3)
    sx.delete(5.020)


def unanswered_decision(net) -> None:
    """A RAR installs a rule and gets no RAA; nothing follows on N4. Whether it was accepted is unknown."""
    gx, sx = _start_4g(net)
    gx.rar(2.000, [w.dynamic_rule(GAME_RULE, FLOW_GAME)], dt=None)
    _end_4g(net, gx, sx)


def name_drift(net) -> None:
    """The predefined rule is `gold-pass-std` on Gx and `Gold-Pass-Std` plus a NUL on N4."""
    gx, sx = _start_4g(net, predefined=b"Gold-Pass-Std\x00")
    _end_4g(net, gx, sx)


def ledger(net) -> None:
    """Remove of a rule never installed; an identical install repeated; removed at the PCRF but still active on N4."""
    gx, sx = _start_4g(net)
    gx.rar(2.000, [w.rule_remove("never-installed-rule")])
    gx.rar(3.000, [w.dynamic_rule(VIDEO, FLOW_VIDEO)])  # identical to the install in the CCA-I
    gx.rar(4.000, [w.rule_remove(PREDEF)])
    sx.modify(4.030, [w.pdr(w.IE_UPDATE_PDR, 1, 1, flow=FLOW_VIDEO)])  # a Modification that does not deactivate it
    _end_4g(net, gx, sx, 6.0)


def mid_session(net) -> None:
    """The capture starts after the session did: a CCR-U, then a remove of a rule installed earlier."""
    gx, sx = Gx(net, 7), Sx(net, cp=0x1101, up=0x2101)
    gx.number = 3
    gx.ccr(0.000, 2, extra=[w.rule_report(VIDEO, 0)])
    gx.rar(1.000, [w.rule_remove(PREDEF)])
    sx.modify(1.030, [w.pdr(w.IE_UPDATE_PDR, 3, 1, deactivate=PREDEF)])
    gx.ccr(3.000, 3)
    sx.delete(3.020)


def ambiguous(net) -> None:
    """Two PFCP sessions open at once for the same UE address and APN: the join must not pick one."""
    gx, sx = _start_4g(net)
    other = Sx(net, cp=0x1201, up=0x2201)
    other.establish(0.050, _initial_pdrs())
    gx.rar(2.000, [w.rule_remove(PREDEF)])
    sx.modify(2.030, [w.pdr(w.IE_UPDATE_PDR, 3, 1, deactivate=PREDEF)])
    _end_4g(net, gx, sx)
    other.delete(5.050)


def sd_adc(net) -> None:
    """Sd: the PCRF installs one ADC rule on the TDF and later removes it."""
    session = f"{w.PCRF[1]};2000;1;{w.IMSI}"
    net.diameter(0.000, w.PCRF, w.TDF, w.tsr(session, hop=1, extra=[w.adc_install("adc-video", "ADC_APP_01")]))
    net.diameter(0.015, w.TDF, w.PCRF, w.tsa(session, hop=1))
    net.diameter(3.000, w.PCRF, w.TDF, w.tsr(session, hop=2, extra=[w.adc_remove("adc-video")]))
    net.diameter(3.012, w.TDF, w.PCRF, w.tsa(session, hop=2))


# ── 5G: N7 + N4 ──────────────────────────────────────────────────────
N7_PATH = "/npcf-smpolicycontrol/v1/sm-policies"
N7_AUTH = f"{w.PCF_N7}:{w.SBI_PORT}"
N4_CP, N4_UP = 0x3001, 0x4001


def _n7_create(net, *, t: float = 0.0, status: int = 201):
    body = {"supi": f"imsi-{w.IMSI}", "pduSessionId": 1, "dnn": w.APN, "ipv4Address": w.UE_V4,
            "notificationUri": f"http://{w.SMF_N7}:{w.SBI_PORT}/nsmf-callback/v1/sm-policies/cb1"}
    net.http2(t, w.SMF_N7, w.PCF_N7, w.h2_request(1, 3, N7_PATH, N7_AUTH, body), preface=True)
    decision = {"pccRules": {
        "PccRule1": {"pccRuleId": "PccRule1", "appId": VIDEO, "precedence": 100,
                     "flowInfos": [{"flowDescription": FLOW_VIDEO, "flowDirection": "DOWNLINK"}]},
        "PccRule2": {"pccRuleId": "PccRule2", "appId": VOIP_APP, "precedence": 110},
    }, "sessRules": {"SessRule1": {"sessRuleId": "SessRule1"}}}
    net.http2(t + 0.020, w.PCF_N7, w.SMF_N7, w.h2_response(
        1, status, decision, location=f"http://{N7_AUTH}{N7_PATH}/pol-1"))


def _n4_establish(net, t: float = 0.060, *, app1: str = VIDEO, app2: str = VOIP_APP):
    n4 = Sx(net, cp=N4_CP, up=N4_UP, cp_ip=w.SMF_PFCP, up_ip=w.UPF_N4)
    n4.establish(t, [w.pdr(w.IE_CREATE_PDR, 1, 1, ue=w.UE_V4, flow=FLOW_VIDEO, app=app1, net=w.APN),
                     w.pdr(w.IE_CREATE_PDR, 2, 1, app=app2, net=w.APN)])
    return n4


def n7_normal(net) -> None:
    """5G: SMF creates a policy association, the PCF decides two rules, the SMF programs the UPF; a rule is removed."""
    _n7_create(net)
    n4 = _n4_establish(net)
    net.http2(2.000, w.SMF_N7, w.PCF_N7, h2_update(3, "pol-1", {}))
    net.http2(2.020, w.PCF_N7, w.SMF_N7, w.h2_response(3, 200, {"pccRules": {"PccRule2": None}}))
    n4.modify(2.040, [w.remove_pdr(2)])
    net.http2(5.000, w.SMF_N7, w.PCF_N7, w.h2_request(5, 3, f"{N7_PATH}/pol-1/delete", N7_AUTH, {}))
    net.http2(5.015, w.PCF_N7, w.SMF_N7, w.h2_response(5, 204))
    n4.delete(5.030)


def h2_update(stream: int, ref: str, body: dict) -> bytes:
    return w.h2_request(stream, 3, f"{N7_PATH}/{ref}/update", N7_AUTH, body)


def n7_inactive(net) -> None:
    """5G: the SMF reports a rule inactive with a failure code; a later update names an association the PCF does not have."""
    _n7_create(net)
    n4 = _n4_establish(net)
    report = {"ruleReports": [{"pccRuleIds": ["PccRule2"], "ruleStatus": "INACTIVE", "failureCode": "UNK_RULE_ID"}]}
    net.http2(2.000, w.SMF_N7, w.PCF_N7, h2_update(3, "pol-1", report))
    net.http2(2.020, w.PCF_N7, w.SMF_N7, w.h2_response(3, 200, {}))
    net.http2(3.000, w.SMF_N7, w.PCF_N7, h2_update(5, "pol-9", {}))
    net.http2(3.010, w.PCF_N7, w.SMF_N7, w.h2_response(5, 404, {"title": "Not Found", "status": 404}))
    n4.delete(5.030)


def n7_not_pushed(net) -> None:
    """5G: the PCF installs a rule in an update and the SMF never touches the UPF."""
    _n7_create(net)
    n4 = _n4_establish(net)
    decision = {"pccRules": {"PccRule3": {"pccRuleId": "PccRule3", "appId": GAME_APP, "precedence": 120}}}
    net.http2(2.000, w.SMF_N7, w.PCF_N7, h2_update(3, "pol-1", {}))
    net.http2(2.020, w.PCF_N7, w.SMF_N7, w.h2_response(3, 200, decision))
    n4.delete(5.030)


def n7_name_drift(net) -> None:
    """5G: the PCF names the application `video-streaming-std`; the SMF programs the UPF with `Video-Streaming-Std`."""
    _n7_create(net)
    n4 = _n4_establish(net, app1="Video-Streaming-Std")
    n4.delete(5.030)


SCENARIOS = {
    "policy-gx-sx-normal": normal,
    "policy-cca-error": cca_error,
    "policy-rule-not-pushed": rule_not_pushed,
    "policy-pfcp-rejected": pfcp_rejected,
    "policy-raa-error": raa_error,
    "policy-unanswered": unanswered,
    "policy-unanswered-decision": unanswered_decision,
    "policy-name-drift": name_drift,
    "policy-ledger": ledger,
    "policy-mid-session": mid_session,
    "policy-ambiguous-join": ambiguous,
    "policy-sd-adc": sd_adc,
    "policy-n7-n4-normal": n7_normal,
    "policy-n7-inactive": n7_inactive,
    "policy-n7-not-pushed": n7_not_pushed,
    "policy-n7-name-drift": n7_name_drift,
}


DOCS: dict[str, tuple[str, str]] = {
    "policy-gx-sx-normal": (
        "Gx and Sx only (no GTPv2-C). CCR-I answered with three rules - `video-streaming-std` (dynamic, with a "
        "flow description), `gold-pass-std` (predefined) and `voip-detect` (dynamic, naming the application "
        "`VOIP_APP_01`). The PGW-C programs the PGW-U with the same flow description, the same application id and "
        "an Activate Predefined Rules carrying the same name. A RAR removes the predefined rule, the PGW-C "
        "deactivates it on N4, CCR-T and the PFCP deletion close the session.",
        "The policy chain with every hop accepted and every rule linked to N4 by evidence the wire states. The join "
        "of the Gx session to the PFCP session is by UE address and APN.",
    ),
    "policy-cca-error": (
        "The PCRF answers the initial CCR with an Experimental-Result-Code (DIAMETER_ERROR_BEARER_NOT_AUTHORIZED) "
        "and no rules. No PFCP in the capture.",
        "A rejection at the first hop, looked up in the 3GPP Experimental-Result table; and that no PFCP session in "
        "the capture is reported as not visible, never as a missing push.",
    ),
    "policy-rule-not-pushed": (
        "Like the normal capture until a RAR installs a new dynamic rule `gaming-detect`. The PCEF answers "
        "success. The PFCP session is in the capture and no Modification follows.",
        "Decided and acknowledged at the policy hop, never programmed on the user plane (C1).",
    ),
    "policy-pfcp-rejected": (
        "A RAR installs `gaming-detect`, naming the application `GAMING_APP_01`. The PGW-C sends a PFCP Modification "
        "creating a PDR for it; the PGW-U answers cause 73 with a Failed Rule ID and an Offending IE. The PGW-C then "
        "reports the rule INACTIVE with Rule-Failure-Code 14 in a CCR-U.",
        "A rejection at the PFCP hop (C2) and an inactive report with a failure code (C3), both naming the same "
        "application.",
    ),
    "policy-raa-error": (
        "A RAR installing `gaming-detect` is answered with Result-Code 5002 (unknown session id) from the base table.",
        "A rejection at the policy hop (C2); the rule is not counted as decided-and-not-pushed (C1), because it was "
        "never accepted.",
    ),
    "policy-unanswered": (
        "A RAR removing the predefined rule gets no RAA; a PFCP Modification deactivating it gets no response.",
        "Two requests with no answer in the capture (C4). It cannot say whether the answers were lost in the "
        "network or only missing from the capture.",
    ),
    "policy-unanswered-decision": (
        "A RAR installs `gaming-detect` and gets no RAA. The PFCP session is in the capture and nothing follows on N4.",
        "One C4 and no C1: a decision nobody acknowledged is not 'acknowledged but not pushed'.",
    ),
    "policy-name-drift": (
        "The PCRF installs the predefined rule `gold-pass-std`; the PGW-C activates `Gold-Pass-Std` followed by a "
        "NUL byte on N4. Everything else matches.",
        "The two names differ only in case and a trailing NUL (C6), and nothing was linked by name.",
    ),
    "policy-ledger": (
        "A RAR removes a rule that was never installed; a RAR re-installs `video-streaming-std` with exactly the "
        "content already installed; a RAR removes `gold-pass-std` and the following PFCP Modification does not "
        "deactivate it.",
        "Three ledger inconsistencies (C5). The session starts inside the capture, which is what makes the first "
        "one a finding.",
    ),
    "policy-mid-session": (
        "The capture starts with a CCR-U and a rule report, then a RAR removes a rule installed before the capture "
        "began; the PGW-C deactivates it on N4.",
        "No finding: a rule whose install is not in the capture is not an inconsistency.",
    ),
    "policy-ambiguous-join": (
        "The normal Gx session plus two PFCP sessions open at the same time for the same UE address and APN.",
        "The policy session is not paired with either PFCP session; the ambiguity is reported and nothing about "
        "enforcement is claimed.",
    ),
    "policy-sd-adc": (
        "Sd: the PCRF sends a TDF-Session-Request installing one ADC rule naming `ADC_APP_01`, then another "
        "removing it. Both are answered.",
        "Sd is recognised and the ADC rule is in the ledger. There is no N4 here, so enforcement is not visible.",
    ),
    "policy-n7-n4-normal": (
        "N7 and N4: the SMF creates an SM policy association; the PCF decides two PCC rules (application ids "
        "`video-streaming-std` and `VOIP_APP_01`, one with a flow description); the SMF programs the UPF with the same "
        "ids and flow description; an update removes a rule and the SMF removes the PDR; the association is deleted.",
        "The 5G chain with every hop accepted; rules link to N4 by Application ID.",
    ),
    "policy-n7-inactive": (
        "The SMF reports `PccRule2` INACTIVE with failure code UNK_RULE_ID in an update; a later update names an "
        "association the PCF answers 404.",
        "An inactive report (C3) from `ruleReports`, and a rejection at the N7 hop (C2).",
    ),
    "policy-n7-not-pushed": (
        "An update response installs `PccRule3` naming `GAMING_APP_01`; the PFCP session is in the capture and the SMF "
        "sends nothing more before the deletion.",
        "Decided over N7, never programmed over N4 (C1).",
    ),
    "policy-n7-name-drift": (
        "The PCF names the application `video-streaming-std`; the SMF programs the UPF with `Video-Streaming-Std`.",
        "A name that differs only in case between N7 and N4 (C6).",
    ),
}


def write(name: str, out_dir: Path) -> None:
    net = w.Wire()
    SCENARIOS[name](net)
    count = net.write(out_dir / "capture.pcap")
    built, proves = DOCS[name]
    (out_dir / "scenario.md").write_text(
        f"# {name}\n\nSynthetic, written byte for byte by `make.py` (shared encoders in `../policy-common/`). "
        "Provenance: designed from telecom engineering practice. Nodes use RFC 5737 addresses and the E.212 test "
        "network 001/01; every name is invented.\n\n"
        f"**What is in it.** {built}\n\n**What it proves.** {proves}\n\n"
        "**What it does not prove.** That a particular vendor puts these bytes on the wire, or anything about "
        "timing: the gaps are chosen, not measured.\n\n"
        f"{count} frames. Regenerate with `python3 make.py`.\n",
        encoding="utf-8",
    )
    print(f"{out_dir / 'capture.pcap'}: {count} frames")
