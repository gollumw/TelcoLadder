"""The policy chain as JSON and as text. Same facts in both; nothing is computed here.

`policy_version` changes only on a breaking change to the JSON. Names are always the escaped form
(`policychain.escape`), so a trailing NUL is visible and the JSON stays valid.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from telcoladder.i18n import _
from telcoladder.policychain import (
    Finding,
    Hop,
    N4Session,
    PolicyReport,
    PolicySession,
    RuleLedger,
    escape,
)

POLICY_VERSION = 1

#: Hops a `--threshold` may name. No default threshold exists: a latency is a number until the
#: user says what is slow.
HOP_NAMES = ("ccr-cca", "rar-raa", "tsr-tsa", "n7", "n4", "decision-to-n4")


def _round(value: float | None) -> float | None:
    return None if value is None else round(value, 6)


def _hop(h: Hop) -> dict[str, Any]:
    return {"hop": h.name, "request_frame": h.request_frame, "answer_frame": h.answer_frame,
            "request": h.request, "answer": h.answer, "seconds": _round(h.seconds), "outcome": h.outcome,
            "threshold_seconds": h.threshold, "slow": h.slow}


def _finding(f: Finding) -> dict[str, Any]:
    return {"code": f.code, "session": f.session, "frames": f.frames, "summary": f.summary, "detail": f.detail}


def _rule(r: RuleLedger) -> dict[str, Any]:
    return {
        "name": r.text, "kind": r.kind, "n4": r.n4_visibility, "linked_by": r.links,
        "events": [{"stage": e.stage, "hop": e.hop, "frame": e.frame, "time": _round(e.ts),
                    "outcome": e.outcome, "text": e.text} for e in r.events],
    }


def _session(s: PolicySession) -> dict[str, Any]:
    return {
        "id": s.id, "interface": s.interface, "supi": s.supi, "ue_ipv4": s.ue_ipv4, "apn": s.apn,
        "frames": [s.first_frame, max(m.frame for m in s.messages)], "start_in_capture": s.start_visible,
        "enforcement": {"pfcp_session": s.join.n4, "joined_by": s.join.evidence,
                        "ambiguous_with": s.join.ambiguous, "why_not": s.join.reason},
        "hops": [_hop(h) for h in s.hops], "rules": [_rule(r) for r in s.rules],
        "findings": [_finding(f) for f in s.findings], "not_visible": s.not_visible,
    }


def _n4(n: N4Session, joined: dict[str, str]) -> dict[str, Any]:
    return {"id": n.id, "ue_ipv4": n.ue_ipv4, "apn": n.apn,
            "frames": [n.first_frame, max(m.frame for m in n.messages)],
            "paired_with": joined.get(n.id), "hops": [_hop(h) for h in n.hops],
            "findings": [_finding(f) for f in n.findings]}


def to_dict(report: PolicyReport, *, source_name: str, appmap: Any = None) -> dict[str, Any]:
    joined = {s.join.n4: s.id for s in report.sessions if s.join.n4}
    counts = Counter(f.code for f in report.findings)
    doc: dict[str, Any] = {
        "policy_version": POLICY_VERSION,
        "source": source_name,
        "totals": {"policy_sessions": len(report.sessions), "pfcp_sessions": len(report.n4_sessions),
                   "findings": {code: counts[code] for code in sorted(counts)}},
        "thresholds": report.thresholds,
        "sessions": [_session(s) for s in report.sessions],
        "pfcp_sessions": [_n4(n, joined) for n in report.n4_sessions],
        "findings": [_finding(f) for f in report.findings],
        "not_visible": report.not_visible,
        "observed_identifiers": [
            {"kind": o.kind, "name": escape(o.name), "hops": o.hops, "first_frame": o.frames[0],
             "sessions": len(o.sessions), "named_in": o.rejected_in} for o in report.observed],
    }
    if appmap is not None:
        doc["application_mapping"] = appmap.to_dict()
    return doc


# ── text ─────────────────────────────────────────────────────────────


def _seconds(value: float | None) -> str:
    return "-" if value is None else f"{value:.3f} s"


def render_text(report: PolicyReport, *, source_name: str, appmap: Any = None) -> str:
    out: list[str] = []
    counts = Counter(f.code for f in report.findings)
    out.append(_("Policy chain: {name}").format(name=source_name))
    out.append(_("{policy} policy sessions, {n4} PFCP sessions; findings: {findings}").format(
        policy=len(report.sessions), n4=len(report.n4_sessions),
        findings=", ".join(f"{c} x{counts[c]}" for c in sorted(counts)) or _("none")))
    joined = {s.join.n4: s.id for s in report.sessions if s.join.n4}

    for s in report.sessions:
        out.append("")
        who = " ".join(x for x in (f"SUPI {s.supi}" if s.supi else "", f"UE {s.ue_ipv4}" if s.ue_ipv4 else "",
                                   f"APN {s.apn}" if s.apn else "") if x)
        out.append(f"[{s.interface}] {s.id}  {who}".rstrip())
        if s.join.n4:
            out.append("  " + _("enforcement: {id} (paired by {evidence})").format(id=s.join.n4, evidence=s.join.evidence))
        elif s.join.ambiguous:
            out.append("  " + _("enforcement: ambiguous - {ids} ({reason})").format(
                ids=", ".join(s.join.ambiguous), reason=s.join.reason))
        else:
            out.append("  " + _("enforcement: not visible ({reason})").format(reason=s.join.reason))
        if s.hops:
            out.append("  " + _("hops:"))
            for h in s.hops:
                slow = "" if h.slow is None else (_("  SLOW (> {limit} s)").format(limit=h.threshold) if h.slow else "")
                answer = h.answer or _("no answer in the capture")
                out.append(f"    f{h.request_frame} {h.request} -> {('f' + str(h.answer_frame) + ' ') if h.answer_frame else ''}"
                           f"{answer}  {_seconds(h.seconds)}  {h.outcome}{slow}")
        if s.rules:
            out.append("  " + _("rules:"))
            for r in s.rules:
                tail = {"linked": _("on N4 via {via}").format(via=", ".join(r.links)),
                        "not-visible": _("rule-level enforcement not visible on the wire"),
                        "not-pushed": _("never pushed to N4 (C1)"),
                        "not-joined": ""}[r.n4_visibility]
                out.append(f"    {r.text} ({r.kind})" + (f" - {tail}" if tail else ""))
                for e in r.events:
                    out.append(f"      f{e.frame} {e.stage}" + (f" [{e.outcome}]" if e.outcome else "")
                               + (f" {e.text}" if e.text else ""))
        for f in s.findings:
            out.append(f"  {f.code} f{','.join(map(str, f.frames))}: {f.summary}")
        for line in s.not_visible:
            out.append("  " + _("not visible: {what}").format(what=line))

    for n in report.n4_sessions:
        if n.id in joined and not n.findings:
            continue
        out.append("")
        out.append(f"[n4] {n.id}  " + (_("paired with {id}").format(id=joined[n.id]) if n.id in joined else _("not paired")))
        for f in n.findings:
            out.append(f"  {f.code} f{','.join(map(str, f.frames))}: {f.summary}")
        for h in n.hops:
            if n.id not in joined:
                answer = h.answer or _("no answer in the capture")
                out.append(f"    f{h.request_frame} {h.request} -> {answer}  {_seconds(h.seconds)}  {h.outcome}")

    if report.not_visible:
        out.append("")
        out.append(_("Not visible in this capture:"))
        out.extend(f"  - {line}" for line in report.not_visible)
    if appmap is not None:
        out.append("")
        out.extend(appmap.render_text())
    return "\n".join(out) + "\n"
