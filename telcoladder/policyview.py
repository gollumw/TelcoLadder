"""The policy chain and the application mapping, shaped for the browser.

Nothing is judged here. `policychain` and `appmap` decide; this module only arranges what they decided
into pages and into the three stages a person reads - *decision* (PCRF / PCF), *push* (decision to N4)
and *enforcement* (PGW-U / UPF) - so that the browser formats it and computes nothing of its own.

A capture can hold any number of policy sessions and a session any number of rules, so every list is a
window: `offset` / `limit`, the same discipline as the packet list. A total always accompanies a window,
and no list is cut without saying how many there are.

The application list the user picks in the page is held in memory on this machine for the lifetime of
the session (`Session.app_list`); it is never written to disk and never sent anywhere.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from telcoladder import appmap, i18n, policychain, policyreport
from telcoladder.i18n import _
from telcoladder.policychain import (
    CHIPS_ON_EVENT, Finding, N4Session, PolicyReport, PolicySession, escape, event_policy, message_chips,
    session_messages,
)

PAGE_MAX = 200
RULES_PAGE_MAX = 100

#: A stage's status. `ok` is the only one that is not a problem; `not-visible` is the capture's limit,
#: not the network's fault, and the browser draws it hollow.
STATUSES = ("ok", "rejected", "unanswered", "not-pushed", "mismatch", "not-visible", "not-seen")

_DECISION_HOPS = ("ccr-cca", "rar-raa", "tsr-tsa", "n7")


# ── the report, cached per analysis ──────────────────────────────────


def report_for(session: Any) -> PolicyReport | None:
    """The policy report of this session's analysis, in the request language.

    The finding sentences are written when the report is built, so the report is kept per language (and per
    analysis): the first request's language must not decide what every later request reads.
    """
    with session.lock:
        analysis = session.analysis
        cached = session.policy
    if analysis is None:
        return None
    lang = i18n.current()
    if isinstance(cached, tuple) and cached[0] is analysis and cached[1] == lang:
        return cached[2]
    report = policychain.build(analysis.flows, sbi_undecoded=analysis.sbi_undecoded)
    with session.lock:
        session.policy = (analysis, lang, report)
    return report


def _appmap_for(session: Any, report: PolicyReport) -> appmap.AppMapping | None:
    with session.lock:
        chosen = session.app_list
    if chosen is None:
        return None
    name, entries = chosen
    return appmap.compare(entries, report, source=name)


# ── stages ───────────────────────────────────────────────────────────


def _hop_frame(hop: policychain.Hop) -> int:
    return hop.request_frame


def _stage(stage: str, status: str, *, frames: list[int], hops: int = 0, seconds: float | None = None,
           why: str | None = None) -> dict[str, Any]:
    return {"stage": stage, "status": status, "frames": frames, "hops": hops,
            "max_seconds": None if seconds is None else round(seconds, 6), "why": why}


def _worst(hops: list[policychain.Hop]) -> tuple[str, list[int]]:
    bad = [h for h in hops if h.outcome == "rejected"]
    if bad:
        return "rejected", [h.answer_frame or h.request_frame for h in bad]
    lost = [h for h in hops if h.outcome == "unanswered"]
    if lost:
        return "unanswered", [h.request_frame for h in lost]
    return "ok", []


def _slowest(hops: list[policychain.Hop]) -> float | None:
    seconds = [h.seconds for h in hops if h.seconds is not None]
    return max(seconds) if seconds else None


def chain(s: PolicySession, n4: N4Session | None) -> list[dict[str, Any]]:
    """The three stages of one policy session. Each says what the capture shows, never what it guesses."""
    decision_hops = [h for h in s.hops if h.name in _DECISION_HOPS]
    push_hops = [h for h in s.hops if h.name == "decision-to-n4"]

    status, frames = _worst(decision_hops)
    # C3: the enforcing side reported a rule inactive. It travels on the decision interface but it is
    # enforcement that failed, so it is drawn on the third stage, not here.
    decision = _stage("decision", status if decision_hops else "not-seen", frames=frames or [h.request_frame for h in decision_hops[:1]],
                      hops=len(decision_hops), seconds=_slowest(decision_hops))

    enforcement_hops = n4.hops if n4 else []
    if s.interface not in ("gx", "n7"):
        why = _("enforcement is not programmed over N4 on this interface")
        push = _stage("push", "not-visible", frames=[], why=why)
        enforce = _stage("enforcement", "not-visible", frames=[], why=why)
    elif n4 is None:
        why = s.join.reason or _("not paired with a PFCP session")
        push = _stage("push", "not-visible", frames=[], why=why)
        enforce = _stage("enforcement", "not-visible", frames=[], why=why)
    else:
        c1 = [f for f in s.findings if f.code == "C1"]
        if c1:
            push = _stage("push", "not-pushed", frames=sorted({fr for f in c1 for fr in f.frames}),
                          hops=len(push_hops), seconds=_slowest(push_hops))
        elif push_hops:
            push = _stage("push", "ok", frames=[push_hops[0].request_frame], hops=len(push_hops),
                          seconds=_slowest(push_hops))
        else:
            push = _stage("push", "not-seen", frames=[], why=_("no accepted decision to push"))
        e_status, e_frames = _worst(enforcement_hops)
        c3 = [f for f in s.findings if f.code == "C3"]
        c6 = [f for f in s.findings if f.code == "C6"]
        if e_status == "ok" and c3:
            e_status, e_frames = "rejected", sorted({fr for f in c3 for fr in f.frames})
        elif e_status == "ok" and c6:
            e_status, e_frames = "mismatch", sorted({fr for f in c6 for fr in f.frames})
        enforce = _stage("enforcement", e_status if enforcement_hops else "not-seen",
                         frames=e_frames or [h.request_frame for h in enforcement_hops[:1]],
                         hops=len(enforcement_hops), seconds=_slowest(enforcement_hops))
    return [decision, push, enforce]


def _n4_only_chain(n: N4Session) -> list[dict[str, Any]]:
    status, frames = _worst(n.hops)
    return [
        _stage("decision", "not-seen", frames=[], why=_("no Gx / N7 session is paired with this PFCP session")),
        _stage("push", "not-visible", frames=[], why=_("no Gx / N7 session is paired with this PFCP session")),
        _stage("enforcement", status, frames=frames or [h.request_frame for h in n.hops[:1]], hops=len(n.hops),
               seconds=_slowest(n.hops)),
    ]


# ── lists ────────────────────────────────────────────────────────────


def _finding_row(f: Finding) -> dict[str, Any]:
    return {"code": f.code, "frames": f.frames, "summary": f.summary, "session": f.session}


def _who(s: PolicySession) -> dict[str, Any]:
    return {"supi": s.supi, "ue_ipv4": s.ue_ipv4, "apn": s.apn}


def _row(s: PolicySession, n4s: dict[str, N4Session]) -> dict[str, Any]:
    n4 = n4s.get(s.join.n4) if s.join.n4 else None
    return {
        "id": s.id, "interface": s.interface, "kind": "policy", **_who(s),
        "frames": [s.first_frame, max(m.frame for m in s.messages)],
        "paired_with": s.join.n4, "rules": len(s.rules),
        "chain": chain(s, n4),
        # The paired PFCP session's findings belong to this chain: a rejection on N4 is this session's.
        "findings": [_finding_row(f) for f in sorted(s.findings + (n4.findings if n4 else []),
                                                     key=lambda f: (f.frames[0], f.code))],
    }


def _n4_row(n: N4Session) -> dict[str, Any]:
    return {
        "id": n.id, "interface": "n4", "kind": "pfcp", "supi": None, "ue_ipv4": n.ue_ipv4, "apn": n.apn,
        "frames": [n.first_frame, max(m.frame for m in n.messages)], "paired_with": None, "rules": 0,
        "chain": _n4_only_chain(n), "findings": [_finding_row(f) for f in n.findings],
    }


def _all_rows(report: PolicyReport) -> list[dict[str, Any]]:
    n4s = {n.id: n for n in report.n4_sessions}
    paired = {s.join.n4 for s in report.sessions if s.join.n4}
    rows = [_row(s, n4s) for s in report.sessions]
    rows += [_n4_row(n) for n in report.n4_sessions if n.id not in paired]
    return rows


def _matches(row: dict[str, Any], code: str | None) -> bool:
    if code is None or code == "":
        return True
    if code == "any":
        return bool(row["findings"])
    if code == "none":
        return not row["findings"]
    return any(f["code"] == code for f in row["findings"])


def policy_json(session: Any, *, offset: int = 0, limit: int = 50, code: str | None = None) -> dict[str, Any]:
    """`/api/<sid>/policy`: totals for the whole capture and one window of policy sessions.

    `code` narrows the window to the sessions with that finding (`C1`..`C6`), `any` or `none`; the totals
    never narrow - they describe the capture.
    """
    report = report_for(session)
    if report is None:
        return {"ready": False, "present": False, "sessions": []}
    rows = _all_rows(report)
    counts = Counter(f.code for f in report.findings)
    shown = [r for r in rows if _matches(r, code)]
    offset = max(0, offset)
    limit = min(PAGE_MAX, max(1, limit))
    return {
        "ready": True,
        "present": bool(rows),
        "policy_version": policyreport.POLICY_VERSION,
        "totals": {"sessions": len(report.sessions), "pfcp_sessions": len(report.n4_sessions),
                   "rows": len(rows), "with_findings": sum(1 for r in rows if r["findings"]),
                   "findings": {c: counts[c] for c in sorted(counts)}},
        "matched": len(shown), "offset": offset, "limit": limit, "code": code or "",
        "sessions": shown[offset:offset + limit],
        "not_visible": report.not_visible,
        "thresholds": report.thresholds,
        "application_list": _application_list_info(session),
    }


def _hop_json(h: policychain.Hop) -> dict[str, Any]:
    return policyreport._hop(h)  # the CLI's own shape: one definition of a hop


def _rule_json(r: policychain.RuleLedger) -> dict[str, Any]:
    return policyreport._rule(r)


def session_json(session: Any, session_id: str, *, rules_offset: int = 0, rules_limit: int = 25) -> dict[str, Any]:
    """`/api/<sid>/policy?session=<id>`: one session with its hops, findings and one window of its rules."""
    report = report_for(session)
    if report is None:
        return {"ready": False}
    n4s = {n.id: n for n in report.n4_sessions}
    rules_offset = max(0, rules_offset)
    rules_limit = min(RULES_PAGE_MAX, max(1, rules_limit))
    for s in report.sessions:
        if s.id != session_id:
            continue
        n4 = n4s.get(s.join.n4) if s.join.n4 else None
        return {
            "ready": True, "kind": "policy", "id": s.id, "interface": s.interface, **_who(s),
            "frames": [s.first_frame, max(m.frame for m in s.messages)], "start_in_capture": s.start_visible,
            "enforcement": {"pfcp_session": s.join.n4, "joined_by": s.join.evidence,
                            "ambiguous_with": s.join.ambiguous, "why_not": s.join.reason},
            "chain": chain(s, n4),
            "hops": [_hop_json(h) for h in s.hops],
            "n4_hops": [_hop_json(h) for h in (n4.hops if n4 else [])],
            "findings": [_finding_row(f) | {"detail": f.detail}
                         for f in sorted(s.findings + (n4.findings if n4 else []),
                                         key=lambda f: (f.frames[0], f.code))],
            "rules_total": len(s.rules), "rules_offset": rules_offset, "rules_limit": rules_limit,
            "rules": [_rule_json(r) for r in s.rules[rules_offset:rules_offset + rules_limit]],
            "not_visible": s.not_visible,
        }
    for n in report.n4_sessions:
        if n.id == session_id:
            return {
                "ready": True, "kind": "pfcp", "id": n.id, "interface": "n4", "supi": None, "ue_ipv4": n.ue_ipv4,
                "apn": n.apn, "frames": [n.first_frame, max(m.frame for m in n.messages)], "start_in_capture": True,
                "enforcement": {"pfcp_session": n.id, "joined_by": None, "ambiguous_with": [], "why_not": None},
                "chain": _n4_only_chain(n), "hops": [], "n4_hops": [_hop_json(h) for h in n.hops],
                "findings": [_finding_row(f) | {"detail": f.detail} for f in n.findings],
                "rules_total": 0, "rules_offset": 0, "rules_limit": rules_limit, "rules": [],
                "not_visible": [],
            }
    return {"error": _("This capture has no policy session {id}.").format(id=session_id)}


def rules_page(session: Any, frame: int, *, offset: int = 0, limit: int = 50) -> dict[str, Any]:
    """`/api/<sid>/policy-rules?frame=N`: one window of the chips of one message. The ladder row carries
    the first few; this is the rest, fetched only when asked for - a decision can install any number of rules."""
    with session.lock:
        analysis = session.analysis
    if analysis is None:
        return {"ready": False, "chips": [], "total": 0}
    offset = max(0, offset)
    limit = min(RULES_PAGE_MAX, max(1, limit))
    messages = [m for f in analysis.flows for m in f.messages if m.frame == frame and m.policy]
    chips = [c for m in messages for c in message_chips(m)]
    return {"ready": True, "frame": frame, "total": len(chips), "offset": offset, "limit": limit,
            "chips": chips[offset:offset + limit]}


# ── application mapping ──────────────────────────────────────────────


def _application_list_info(session: Any) -> dict[str, Any] | None:
    with session.lock:
        chosen = session.app_list
    if chosen is None:
        return None
    name, entries = chosen
    return {"source": name, "entries": len(entries)}


def set_app_list(session: Any, name: str, text: str) -> dict[str, Any]:
    """`POST /api/<sid>/appmap`: parse the list the user picked in the page and keep it in memory.

    The list is parsed by the same loader as `--app-list` - one definition of the format, and its
    refusals (with line numbers) are returned verbatim.
    """
    try:
        entries = appmap.load_text(name, text)
    except appmap.AppListError as exc:
        # One string, problems with their line numbers one per line: the page shows it as it is.
        return {"error": _("The list was not accepted:") + "\n" + "\n".join(exc.problems),
                "problems": exc.problems}
    with session.lock:
        session.app_list = (name, entries)
    return appmap_json(session)


def clear_app_list(session: Any) -> dict[str, Any]:
    with session.lock:
        session.app_list = None
    return appmap_json(session)


def appmap_json(session: Any, *, offset: int = 0, limit: int = 100, verdict: str | None = None) -> dict[str, Any]:
    """`/api/<sid>/appmap`: the A1-A6 result for the chosen list, windowed.

    With no list chosen the identifiers the capture provisioned are still listed (`list: null`): the
    page can say what there is to compare before the user has a list.
    """
    report = report_for(session)
    if report is None:
        return {"ready": False}
    mapping = _appmap_for(session, report)
    offset = max(0, offset)
    limit = min(PAGE_MAX, max(1, limit))
    if mapping is None:
        observed = [{"name": escape(o.name), "kind": o.kind, "hops": o.hops, "first_frame": o.frames[0],
                     "frames": o.frames, "sessions": len(o.sessions), "session_ids": o.sessions,
                     "verdict": None, "flags": [], "matched_entry": None, "normalised_by": []}
                    for o in report.observed]
        return {"ready": True, "list": None, "findings_total": 0, "counts": {}, "matched": len(observed),
                "offset": offset, "limit": limit, "identifiers": observed[offset:offset + limit],
                "not_seen_in_capture": []}
    doc = mapping.to_dict()
    for i in doc["identifiers"]:
        i["normalised_by"] = [_(h) for h in i["normalised_by"]]  # named normalisations, in the request language
    counts = Counter(f["code"] for f in doc["findings"])
    ids = doc["identifiers"]
    if verdict == "findings":
        ids = [i for i in ids if i["verdict"] != "ok" or i["flags"]]
    elif verdict and verdict != "all":
        ids = [i for i in ids if i["verdict"] == verdict or verdict in i["flags"]]
    not_seen = doc["not_seen_in_capture"] if verdict in (None, "", "all", "findings", "A4") else []
    return {
        "ready": True, "list": doc["list"], "findings_total": len(doc["findings"]),
        "counts": {c: counts[c] for c in sorted(counts)},
        "findings": doc["findings"] if len(doc["findings"]) <= PAGE_MAX else doc["findings"][:PAGE_MAX],
        "matched": len(ids), "offset": offset, "limit": limit,
        "identifiers": ids[offset:offset + limit],
        "not_seen_in_capture": not_seen[:PAGE_MAX], "not_seen_total": len(doc["not_seen_in_capture"]),
    }


__all__ = ["CHIPS_ON_EVENT", "appmap_json", "chain", "clear_app_list", "policy_json", "report_for", "rules_page",
           "session_json", "set_app_list"]
