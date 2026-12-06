"""The policy chain: what the policy function decided, and whether the user plane heard about it.

A DPI node (or any PCEF / UPF) enforces policy that the core decided elsewhere. When it misbehaves
the answer is mostly *not* inside the DPI: the decision was refused, never sent, never answered, or
arrived under a different name. This module lines the hops up and says which one.

    PCRF / PCF  --Gx / Sd / N7-->  PCEF / SMF  --Sx / N4-->  PGW-U / UPF
    decided        answered            pushed        enforced     reported

It **reads facts, it adds none.** Every input is a `PolicyFacts` an adapter took from the wire
(`model.PolicyFacts`); every verdict below is a deterministic rule over those, so the same capture
gives the same output on any machine, with no network and no AI.

## What is never guessed

* **A rule is linked to N4 only by what both sides state byte for byte**: a predefined rule's name
  (Gx `Charging-Rule-Name` = N4 `Activate Predefined Rules`), an application identifier (Gx
  `TDF-Application-Identifier` / N7 `appId` = N4 `Application ID`), a flow description (Gx
  `Flow-Description` / N7 `flowDescription` = N4 `SDF Filter`). A dynamic rule's *name* is not on N4,
  so a dynamic rule with none of those is reported as "rule-level enforcement not visible on the
  wire" - the PFCP Modification that followed it is session-level evidence, nothing more. No
  matching on precedence or QoS: similarity is not evidence, and a wrong link would be believed.
* **A UE address is evidence, not an identity key.** Gx and N4 are paired only when the address, the
  APN and the time agree and exactly one N4 session qualifies; two candidates are reported as
  ambiguous and nothing is paired (`join`). The address never enters `correlate`.
* **Not in the capture is not a finding.** A capture that starts mid-session holds rules whose
  install it never saw; those are "not visible", and the inconsistency checks do not fire for them.
  No PFCP session in the capture means C1 cannot be asked at all.

## The findings

| Code | Meaning |
|---|---|
| C1 | decided and acknowledged, but no PFCP Establishment / Modification follows |
| C2 | a hop answered with a failure (Result-Code, HTTP status, PFCP cause) |
| C3 | a rule reported inactive with a failure code, or inactive while the ledger holds it active |
| C4 | a request with no answer in the capture |
| C5 | ledger inconsistency: remove of a never-installed rule, an identical re-install, removed at the policy hop but not deactivated on N4 |
| C6 | the same name differs between hops only by case, whitespace or a trailing NUL |

Latencies are numbers; the user's thresholds (`--threshold HOP=SECONDS`) decide what is slow.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from telcoladder import causes
from telcoladder.i18n import N_, _
from telcoladder.model import CauseRef, Flow, IdKind, Message, PolicyItem

# ── names ────────────────────────────────────────────────────────────


def escape(raw: bytes) -> str:
    """A name as text, with every byte that is not plain printable ASCII shown as `\\xNN`.

    A trailing NUL or a stray control byte is exactly what a finding is about, so it must be
    visible - and unambiguous: a literal backslash is doubled.
    """
    out: list[str] = []
    for ch in raw.decode("utf-8", "surrogateescape"):
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif 0xDC80 <= code <= 0xDCFF:
            out.append(f"\\x{code - 0xDC00:02x}")
        elif ch.isprintable():
            out.append(ch)
        else:
            out.append(f"\\x{code:02x}" if code < 256 else f"\\u{code:04x}")
    return "".join(out)


def has_unusual_bytes(raw: bytes) -> bool:
    """Any control byte or any non-ASCII byte - what an application list written by hand never has."""
    return any(b < 0x20 or b >= 0x7F for b in raw)


#: Named normalisations, applied in this order. A finding says which of them made two names equal.
NORMALISATIONS: tuple[tuple[str, Any], ...] = (
    (N_("trailing NUL removed"), lambda b: b.rstrip(b"\x00")),
    (N_("surrounding whitespace trimmed"), lambda b: b.strip(b" \t\r\n")),
    (N_("case folded"), lambda b: b.lower()),
)

#: Offered by the application check only (`appmap`): `-`, `_` and `.` are one separator.
SEPARATORS: tuple[str, Any] = (
    N_("separators - _ . unified"), lambda b: b.replace(b"_", b"-").replace(b".", b"-"),
)


def _apply(steps: Sequence[tuple[str, Any]], raw: bytes) -> bytes:
    for _name, fn in steps:
        raw = fn(raw)
    return raw


def match_after_normalising(a: bytes, b: bytes, *, extra: Sequence[tuple[str, Any]] = ()) -> list[str] | None:
    """The smallest set of named normalisations that makes `a` and `b` equal, or None.

    `[]` means they are byte-equal. The search is over subsets in increasing size, so a pair that
    differs only in case never reports "trailing NUL removed" as well.
    """
    steps = list(NORMALISATIONS) + list(extra)
    if a == b:
        return []
    from itertools import combinations
    for size in range(1, len(steps) + 1):
        for subset in combinations(steps, size):
            if _apply(subset, a) == _apply(subset, b):
                return [name for name, _fn in subset]
    return None


# ── result shapes ────────────────────────────────────────────────────

HOP_LABELS = {
    "gx": "Gx", "sd": "Sd", "n7": "N7", "n4": "N4 / Sx",
}


@dataclass
class Event:
    """One thing that happened to a rule, in order."""

    stage: str
    """`decided`, `answered`, `pushed`, `enforced`, `reported` or `removed`."""
    hop: str
    frame: int
    ts: float
    outcome: str | None = None
    """`accepted`, `rejected`, `unanswered`, or None when the stage has no verdict (`decided`, `reported`)."""
    text: str = ""


@dataclass
class RuleLedger:
    name: bytes
    kind: str
    events: list[Event] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    """What tied this rule to N4 on the wire: `Application ID`, `SDF Filter`, `Activate Predefined Rules`."""
    n4_visibility: str = "not-joined"
    """`linked`, `not-visible` (joined, but nothing the wire states ties the rule to N4), `not-pushed` (C1: no
    PFCP message followed the decision) or `not-joined`."""

    @property
    def text(self) -> str:
        return escape(self.name)


@dataclass
class Hop:
    """One request and its answer."""

    name: str
    """`ccr-cca`, `rar-raa`, `tsr-tsa`, `n7`, `n4`, or `decision-to-n4`."""
    request_frame: int
    answer_frame: int | None
    seconds: float | None
    request: str
    answer: str | None
    outcome: str
    """`accepted`, `rejected` or `unanswered`."""
    slow: bool | None = None
    threshold: float | None = None


@dataclass
class Finding:
    code: str
    summary: str
    session: str
    frames: list[int]
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class Join:
    """How a policy session was tied to a PFCP session, or why it was not."""

    n4: str | None
    evidence: str | None = None
    ambiguous: list[str] = field(default_factory=list)
    reason: str | None = None


@dataclass
class N4Session:
    id: str
    messages: list[Message]
    flow_ids: set[int]
    ue_ipv4: str | None
    apn: str | None
    first_ts: float
    last_ts: float
    hops: list[Hop] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def first_frame(self) -> int:
        return min(m.frame for m in self.messages)

    @property
    def open_from(self) -> float:
        started = any(m.label == "Session Establishment Request" for m in self.messages)
        return self.first_ts if started else -_INF

    @property
    def open_until(self) -> float:
        return min((m.ts for m in self.messages if _ends_session(m)), default=_INF)


_INF = float("inf")


def _ends_session(m: Message) -> bool:
    """A request that closes the session: CCR-T, an N7 delete, a PFCP Session Deletion Request."""
    if not _is_request(m):
        return False
    if m.protocol == "pfcp":
        return m.label == "Session Deletion Request"
    if m.protocol == "sbi":
        return m.detail.get("path", "").rstrip("/").endswith("/delete")
    return bool(m.policy and m.policy.cc_type == "termination")


@dataclass
class PolicySession:
    id: str
    interface: str
    messages: list[Message]
    answers: dict[int, Message | None]
    """request frame → its answer (None when there is none in the capture)."""
    flow_ids: set[int]
    supi: str | None
    ue_ipv4: str | None
    apn: str | None
    start_visible: bool
    join: Join = field(default_factory=lambda: Join(None, reason="not looked for"))
    rules: list[RuleLedger] = field(default_factory=list)
    hops: list[Hop] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    not_visible: list[str] = field(default_factory=list)
    removed_not_deactivated: list[tuple[PolicyItem, Message, Message]] = field(default_factory=list)
    """C5 (c) candidates: `(removed item, the message that removed it, the first Modification after it)`."""

    @property
    def first_ts(self) -> float:
        return min(m.ts for m in self.messages)

    @property
    def last_ts(self) -> float:
        return max(m.ts for m in self.messages)

    @property
    def first_frame(self) -> int:
        return min(m.frame for m in self.messages)

    @property
    def open_from(self) -> float:
        """A session whose start is not in the capture was open before it."""
        return self.first_ts if self.start_visible else -_INF

    @property
    def open_until(self) -> float:
        """A session is open until a message ends it; with none in the capture it is open at the end."""
        return min((m.ts for m in self.messages if _ends_session(m)), default=_INF)


@dataclass
class Observed:
    """An identifier the core provisioned, with where it was seen. The input to `appmap`."""

    kind: str
    """`predefined-rule`, `rule-base`, `adc`, `tdf-app`, `pfcp-app-id` or `unknown` (a removed name whose kind the wire does not say)."""
    name: bytes
    hops: list[str] = field(default_factory=list)
    frames: list[int] = field(default_factory=list)
    sessions: list[str] = field(default_factory=list)
    rejected_in: list[str] = field(default_factory=list)
    """Codes (C2 / C3) of findings that name this identifier."""


@dataclass
class PolicyReport:
    sessions: list[PolicySession]
    n4_sessions: list[N4Session]
    findings: list[Finding]
    not_visible: list[str]
    observed: list[Observed]
    thresholds: dict[str, float]


# ── plumbing ─────────────────────────────────────────────────────────

_SUCCESS_STATUS = "accepted"


def _is_request(m: Message) -> bool:
    if m.protocol == "sbi":
        return "path" in m.detail
    return m.label.endswith("Request")


def _key(m: Message, kind: IdKind) -> set[str]:
    return {value for k, value in m.identity_keys if k is kind}


def _label(m: Message) -> str:
    return m.label


def _shorthand(m: Message) -> str:
    """A compact name for a message in the ledger: `CCA-I`, `RAR`, `PFCP Modification`, `201`."""
    label = m.label
    facts = m.policy
    if m.protocol == "diameter":
        if label.startswith("Credit-Control"):
            suffix = {"initial": "-I", "update": "-U", "termination": "-T", "event": "-E"}.get(
                facts.cc_type if facts else None, "")
            return ("CCR" if label.endswith("Request") else "CCA") + suffix
        return {"Re-Auth Request": "RAR", "Re-Auth Answer": "RAA", "TDF-Session Request": "TSR",
                "TDF-Session Answer": "TSA"}.get(label, label)
    if m.protocol == "pfcp":
        return label.replace("Session ", "").replace("Request", "request").replace("Response", "response")
    return label


class _UnionFind:
    def __init__(self) -> None:
        self.parent: dict[Any, Any] = {}

    def find(self, x: Any) -> Any:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: Any, b: Any) -> None:
        self.parent[self.find(a)] = self.find(b)


def _first(values: Iterable[Any]) -> Any:
    return next((v for v in values if v), None)


# ── building sessions ────────────────────────────────────────────────


def _pairs(messages: Sequence[Message]) -> dict[int, Message | None]:
    """Each request's answer, by the protocol's own pairing fact; None when there is none.

    * Diameter: same command code and Hop-by-Hop id, from the peer the request went to.
    * PFCP: same sequence number, from the peer the request went to.
    * SBI: same HTTP/2 stream.
    """
    by_proto: dict[str, list[Message]] = defaultdict(list)
    for m in messages:
        by_proto[m.protocol].append(m)
    out: dict[int, Message | None] = {}
    for m in messages:
        if not _is_request(m):
            continue
        answer = None
        for cand in by_proto[m.protocol]:
            if cand.frame <= m.frame or _is_request(cand):
                continue
            if m.protocol == "diameter":
                same = (cand.detail.get("hop-by-hop-id") == m.detail.get("hop-by-hop-id")
                        and cand.detail.get("command-code") == m.detail.get("command-code")
                        and cand.src.key == m.dst.key)
            elif m.protocol == "pfcp":
                same = (cand.detail.get("seqno") == m.detail.get("seqno")
                        and cand.src.key == m.dst.key and cand.dst.key == m.src.key)
            else:
                same = bool(_key(cand, IdKind.SBI_STREAM) & _key(m, IdKind.SBI_STREAM))
            if same:
                answer = cand
                break
        out[m.frame] = answer
    return out


def _group_gx(messages: Sequence[Message]) -> list[list[Message]]:
    groups: dict[str, list[Message]] = defaultdict(list)
    for m in messages:
        session = m.detail.get("session-id")
        if m.protocol == "diameter" and m.policy and m.policy.interface in ("gx", "sd") and session:
            groups[session].append(m)
    return list(groups.values())


def _group_n7(messages: Sequence[Message]) -> list[list[Message]]:
    """SM policy associations: messages joined by the association id or by sharing an HTTP/2 stream."""
    sbi = [m for m in messages if m.protocol == "sbi"]
    wanted = {m.frame for m in sbi if m.policy and m.policy.interface == "n7"}
    ufind = _UnionFind()
    streams = {s for m in sbi if m.frame in wanted for s in _key(m, IdKind.SBI_STREAM)}
    members = [m for m in sbi if m.frame in wanted or _key(m, IdKind.SM_POLICY_REF)
               or (_key(m, IdKind.SBI_STREAM) & streams)]
    for m in members:
        ufind.find(("m", m.frame))
        for ref in _key(m, IdKind.SM_POLICY_REF):
            ufind.union(("m", m.frame), ("ref", ref))
        for stream in _key(m, IdKind.SBI_STREAM):
            ufind.union(("m", m.frame), ("stream", stream))
    groups: dict[Any, list[Message]] = defaultdict(list)
    for m in members:
        groups[ufind.find(("m", m.frame))].append(m)
    # A group is an N7 association only if it holds a message that is itself about N7.
    return [g for g in groups.values() if any(m.frame in wanted for m in g)]


def _group_n4(messages: Sequence[Message], answers: Mapping[int, Message | None]) -> list[list[Message]]:
    """PFCP sessions: messages joined through the SEIDs they carry, and each request with its answer.

    The pairing matters when the capture misses the Establishment: a Modification names only the
    peer's SEID and its response only ours, so nothing but the sequence number ties them together.
    """
    ufind = _UnionFind()
    seen: list[Message] = []
    for m in messages:
        if m.protocol == "pfcp" and m.policy and m.policy.interface == "n4":
            seen.append(m)
            ufind.find(("m", m.frame))
            for seid in _key(m, IdKind.PFCP_SEID):
                ufind.union(("m", m.frame), ("seid", seid))
            answer = answers.get(m.frame)
            if answer is not None:
                ufind.union(("m", m.frame), ("m", answer.frame))
    groups: dict[Any, list[Message]] = defaultdict(list)
    for m in seen:
        groups[ufind.find(("m", m.frame))].append(m)
    return list(groups.values())


def _supi(messages: Sequence[Message]) -> str | None:
    return _first(v for m in messages for v in sorted(_key(m, IdKind.SUPI)))


def _flow_ids(messages: Sequence[Message], owner: Mapping[int, int]) -> set[int]:
    return {owner[m.frame] for m in messages if m.frame in owner}


def _start_visible(interface: str, messages: Sequence[Message]) -> bool:
    if interface == "gx":
        return any(m.policy and m.policy.cc_type == "initial" and _is_request(m) for m in messages)
    if interface == "n7":
        return any(_is_request(m) and m.detail.get("path", "").rstrip("/").endswith("/sm-policies") and
                   m.label.startswith("POST") for m in messages)
    return False


# ── joining policy to enforcement ────────────────────────────────────


def _apn_agrees(a: str | None, b: str | None) -> bool | None:
    """True / False when both sides state an APN, None when one does not."""
    if not a or not b:
        return None
    return a.casefold() == b.casefold()


def _join(session: PolicySession, n4s: Sequence[N4Session]) -> Join:
    if session.interface not in ("gx", "n7"):
        return Join(None, reason=_("{iface} is not programmed over N4").format(iface=HOP_LABELS[session.interface]))
    if not n4s:
        return Join(None, reason=_("no PFCP session in the capture"))

    same_flow = [n for n in n4s if n.flow_ids & session.flow_ids]
    if len(same_flow) == 1:
        return Join(same_flow[0].id, evidence=_("same subscriber flow"))
    if len(same_flow) > 1:
        return Join(None, ambiguous=[n.id for n in same_flow],
                    reason=_("{count} PFCP sessions share this subscriber flow").format(count=len(same_flow)))

    if not session.ue_ipv4:
        return Join(None, reason=_("the policy session states no UE address"))
    candidates: list[tuple[N4Session, bool | None]] = []
    for n in n4s:
        if n.ue_ipv4 != session.ue_ipv4:
            continue
        if not (session.open_from <= n.open_until and n.open_from <= session.open_until):
            continue
        agree = _apn_agrees(session.apn, n.apn)
        if agree is False:
            continue
        candidates.append((n, agree))
    if not candidates:
        return Join(None, reason=_("no PFCP session with UE address {ip} open at the same time").format(ip=session.ue_ipv4))
    if len(candidates) > 1:
        return Join(None, ambiguous=[n.id for n, _a in candidates],
                    reason=_("{count} PFCP sessions share UE address {ip} and APN at the same time").format(
                        count=len(candidates), ip=session.ue_ipv4))
    n, agree = candidates[0]
    evidence = (_("UE address and APN") if agree else _("UE address (APN not stated on both sides)"))
    return Join(n.id, evidence=evidence)


# ── ledger ───────────────────────────────────────────────────────────

_INACTIVE = ("INACTIVE", "TEMPORARY_INACTIVE")


def _outcome(answer: Message | None) -> str:
    if answer is None:
        return "unanswered"
    return "rejected" if answer.is_failure else "accepted"


def _decisions(session: PolicySession):
    """Every message that carries install / remove items, with whether the other side accepted it.

    A decision carried by an *answer* (CCA, an N7 201 / 200) is accepted unless that answer is a
    failure. A decision carried by a *request* (RAR, TSR, an N7 notification) is accepted only when
    its answer is a success; with no answer it is unknown (None) - and C4 reports the missing answer.
    """
    for m in session.messages:
        if not m.policy or not any(i.action in ("install", "remove") for i in m.policy.items):
            continue
        if _is_request(m):
            answer = session.answers.get(m.frame)
            accepted = None if answer is None else not answer.is_failure
        else:
            accepted = not m.is_failure
        yield m, accepted


def _n4_requests(n4: Sequence[N4Session]) -> list[Message]:
    return sorted((m for n in n4 for m in n.messages
                   if _is_request(m) and m.label in ("Session Establishment Request", "Session Modification Request")),
                  key=lambda m: m.frame)


def _n4_answer(n4: N4Session, request: Message) -> Message | None:
    return _pairs(n4.messages).get(request.frame)


def _link(item: PolicyItem, n4_msgs: Sequence[Message], after: int) -> tuple[list[str], Message | None]:
    """What on N4, after frame `after`, states this rule by name: `(evidence, the request carrying it)`.

    Byte-equal only. Several kinds of evidence can hold at once; the first request that carries any of
    them is the one reported.
    """
    for m in n4_msgs:
        if m.frame <= after or not _is_request(m) or not m.policy:
            continue
        evidence: list[str] = []
        names = {(i.action, i.name) for i in m.policy.items}
        wanted = "deactivate" if item.action == "remove" else "activate"
        if item.kind in ("predefined", "rule") and (wanted, item.name) in names:
            evidence.append("Deactivate Predefined Rules" if wanted == "deactivate" else "Activate Predefined Rules")
        if item.action == "install":
            if item.app_id is not None and item.app_id in m.policy.app_ids:
                evidence.append("Application ID")
            if any(f in m.policy.flows for f in item.flows):
                evidence.append("SDF Filter")
        if evidence:
            return evidence, m
    return [], None


def _build_rules(session: PolicySession, n4: N4Session | None, n4_messages: Sequence[Message],
                 findings: list[Finding], n4_answers_all: Mapping[int, Message | None]) -> None:
    ledger: dict[bytes, RuleLedger] = {}

    def rule(item: PolicyItem) -> RuleLedger:
        entry = ledger.get(item.name)
        if entry is None:
            entry = ledger[item.name] = RuleLedger(item.name, item.kind)
        elif entry.kind in ("rule", "predefined") and item.kind not in ("rule",):
            entry.kind = item.kind
        return entry

    n4_answers = n4_answers_all
    active: dict[bytes, PolicyItem] = {}
    ever: set[bytes] = set()

    for m in sorted(session.messages, key=lambda x: x.frame):
        if not m.policy:
            continue
        answer = session.answers.get(m.frame) if _is_request(m) else None
        for item in m.policy.items:
            entry = rule(item)
            if item.action in ("install", "remove"):
                if _is_request(m):
                    accepted = None if answer is None else not answer.is_failure
                else:
                    accepted = not m.is_failure
                outcome = {True: "accepted", False: "rejected", None: "unanswered"}[accepted]
                what = (_("installed in {message}") if item.action == "install" else _("removed in {message}")).format(
                    message=_shorthand(m))
                entry.events.append(Event("decided" if item.action == "install" else "removed", session.interface,
                                          m.frame, m.ts, outcome, what))
                if _is_request(m):
                    if answer is not None:
                        entry.events.append(Event("answered", session.interface, answer.frame, answer.ts,
                                                  _outcome(answer), _shorthand(answer)))
                if accepted is not False:
                    _ledger_checks(session, item, m, active, ever, findings)
                if accepted:
                    _link_to_n4(session, entry, item, m, n4, n4_messages, n4_answers)
                if accepted is not False:
                    if item.action == "install":
                        active[item.name] = item
                        ever.add(item.name)
                    else:
                        active.pop(item.name, None)
            elif item.action == "report":
                detail = item.status or "?"
                if item.failure:
                    detail += f" ({_failure_text(session.interface, item.failure)})"
                entry.events.append(Event("reported", session.interface, m.frame, m.ts, None, detail))
                if item.status in _INACTIVE and (item.failure or item.name in active):
                    findings.append(Finding("C3", _("Rule {rule} reported {status}{failure}").format(
                        rule=escape(item.name), status=item.status,
                        failure=f", {_failure_text(session.interface, item.failure)}" if item.failure else ""),
                        session.id, [m.frame], {
                            "rule": escape(item.name), "status": item.status, "failure": item.failure,
                            "failure_name": _failure_text(session.interface, item.failure) if item.failure else None,
                            "application": escape(active[item.name].app_id) if item.name in active and active[item.name].app_id else None,
                        }))
    session.rules = sorted(ledger.values(), key=lambda r: min((e.frame for e in r.events), default=0))


def _failure_text(interface: str, failure: str | None) -> str:
    if failure is None:
        return ""
    if interface in ("gx", "sd") and failure.isdigit():
        info = causes.lookup(CauseRef("diameter_rule_failure_code", int(failure)))
        return f"{info.name} ({failure})" if info else failure
    return failure


def _ledger_checks(session: PolicySession, item: PolicyItem, m: Message, active: dict[bytes, PolicyItem],
                   ever: set[bytes], findings: list[Finding]) -> None:
    """C5 (a) and (b). (c) needs N4 and runs in `_link_to_n4`."""
    if item.action == "remove" and session.start_visible and item.name not in ever:
        findings.append(Finding("C5", _("Remove of rule {rule}, which this session never installed").format(
            rule=escape(item.name)), session.id, [m.frame], {"check": "remove-never-installed", "rule": escape(item.name)}))
    if item.action == "install" and item.name in active and active[item.name] == item:
        findings.append(Finding("C5", _("Install of rule {rule} again with exactly the content already installed").format(
            rule=escape(item.name)), session.id, [m.frame], {"check": "duplicate-install", "rule": escape(item.name)}))


def _link_to_n4(session: PolicySession, entry: RuleLedger, item: PolicyItem, m: Message, n4: N4Session | None,
                n4_messages: Sequence[Message], n4_answers: Mapping[int, Message | None]) -> None:
    if n4 is None:
        entry.n4_visibility = "not-joined"
        return
    evidence, request = _link(item, n4_messages, m.frame)
    if request is None:
        if entry.n4_visibility != "linked":
            entry.n4_visibility = "not-visible"
        if item.action == "remove" and item.kind in ("predefined", "rule"):
            _removed_but_active(session, entry, item, m, n4_messages)
        return
    entry.n4_visibility = "linked"
    entry.links.extend(e for e in evidence if e not in entry.links)
    entry.events.append(Event("pushed", "n4", request.frame, request.ts, None,
                              _("{evidence} in {message}").format(evidence=", ".join(evidence),
                                                                  message=_shorthand(request))))
    answer = n4_answers.get(request.frame)
    entry.events.append(Event("enforced", "n4", answer.frame if answer else request.frame,
                              answer.ts if answer else request.ts, _outcome(answer),
                              _shorthand(answer) if answer else _("no answer in the capture")))


def _removed_but_active(session: PolicySession, entry: RuleLedger, item: PolicyItem, m: Message,
                        n4_messages: Sequence[Message]) -> None:
    """C5 (c): a predefined rule seen activated on N4 is removed at the policy hop, a Modification
    follows, and nothing in it deactivates that name."""
    activated = any(i.action == "activate" and i.name == item.name
                    for n in n4_messages if n.policy for i in n.policy.items)
    later_mods = [n for n in n4_messages if n.frame > m.frame and _is_request(n)
                  and n.label == "Session Modification Request"]
    if activated and later_mods:
        session.removed_not_deactivated.append((item, m, later_mods[0]))


# ── findings that need the whole session ─────────────────────────────


def _answer_findings(session: PolicySession, answered: Mapping[int, Message | None],
                     hidden: frozenset[int] = frozenset()) -> list[Finding]:
    """C2 for the policy hop, and C4."""
    out: list[Finding] = []
    for m in session.messages:
        if _is_request(m):
            answer = answered.get(m.frame)
            if answer is None and m.frame in hidden:
                session.not_visible.append(_("the answer to {message} may be in HTTP/2 headers that could not be decoded").format(
                    message=_shorthand(m)))
            elif answer is None:
                out.append(Finding("C4", _("No answer in the capture to {message}").format(message=_shorthand(m)),
                                   session.id, [m.frame], {"hop": session.interface, "message": m.label}))
    # Failures: every answer of this session, found through its requests and every failed answer that
    # carries the policy facts (a CCA is paired with its CCR, a 404 with its stream).
    seen: set[int] = set()
    candidates = [a for a in answered.values() if a is not None] + [m for m in session.messages if not _is_request(m)]
    for a in candidates:
        if a.frame in seen or not a.is_failure:
            continue
        seen.add(a.frame)
        out.append(_c2(session.id, session.interface, a))
    return out


def _c2(session_id: str, interface: str, answer: Message) -> Finding:
    detail: dict[str, Any] = {"hop": interface, "message": answer.label}
    text = answer.label
    if answer.cause is not None:
        info = causes.lookup(answer.cause)
        detail["cause_table"], detail["cause_value"] = answer.cause.table, answer.cause.value
        if info is not None:
            detail["cause"] = info.name
            text = f"{info.name} ({answer.cause.value})"
        else:
            text = f"{answer.cause.table} {answer.cause.value}"
    elif answer.detail.get("path") is None and answer.label.isdigit():
        detail["status"] = int(answer.label)
        text = f"HTTP {answer.label}"
    if answer.policy and answer.policy.failed_rule:
        detail["failed_rule"] = answer.policy.failed_rule
        text += f", Failed Rule ID {answer.policy.failed_rule}"
    if answer.policy and answer.policy.offending_ie is not None:
        detail["offending_ie"] = answer.policy.offending_ie
        text += f", Offending IE {answer.policy.offending_ie}"
    return Finding("C2", _("Rejected on {hop}: {cause}").format(hop=HOP_LABELS[interface], cause=text),
                   session_id, [answer.frame], detail)


def _c1(session: PolicySession, n4s: Mapping[str, N4Session]) -> list[Finding]:
    if session.join.n4 is None:
        return []
    n4 = n4s[session.join.n4]
    requests = [m for m in n4.messages if _is_request(m)
                and m.label in ("Session Establishment Request", "Session Modification Request")]
    out: list[Finding] = []
    for m, accepted in _decisions(session):
        if accepted is not True:
            continue
        if any(r.frame > m.frame for r in requests):
            continue
        names = [escape(i.name) for i in m.policy.items if i.action in ("install", "remove")]
        out.append(Finding("C1", _("Decided and acknowledged in {message}, but the PFCP session shows no Establishment or Modification after it: {rules}").format(
            message=_shorthand(m), rules=", ".join(names)), session.id, [m.frame],
            {"rules": names, "n4_session": n4.id, "joined_by": session.join.evidence}))
    return out


def _c5c(session: PolicySession, n4: N4Session | None) -> list[Finding]:
    out: list[Finding] = []
    for item, decision, mod in session.removed_not_deactivated:
        later = [n for n in (n4.messages if n4 else []) if n.frame > decision.frame and _is_request(n)
                 and n.label == "Session Modification Request" and n.policy]
        if any(i.action == "deactivate" and i.name == item.name for n in later for i in n.policy.items):
            continue
        out.append(Finding("C5", _("Rule {rule} was removed in {message} but the PFCP Modification that followed does not deactivate it").format(
            rule=escape(item.name), message=_shorthand(decision)), session.id, [decision.frame, mod.frame],
            {"check": "removed-not-deactivated", "rule": escape(item.name)}))
    return out


def _c6(session: PolicySession, n4: N4Session | None) -> list[Finding]:
    """Same name, different bytes: the one case where a near miss is worth saying, because it is named."""
    if n4 is None:
        return []
    n4_msgs = [m for m in n4.messages if m.policy]
    n4_predefined = {i.name for m in n4_msgs for i in m.policy.items if i.action in ("activate", "deactivate")}
    n4_apps = {a for m in n4_msgs for a in m.policy.app_ids}
    out: list[Finding] = []
    seen: set[tuple[str, bytes]] = set()
    for m in session.messages:
        if not m.policy:
            continue
        for item in m.policy.items:
            if item.action != "install":
                continue
            checks = []
            if item.kind == "predefined":
                checks.append(("Activate Predefined Rules", item.name, n4_predefined, "Charging-Rule-Name"))
            if item.app_id is not None:
                label = "Application ID"
                source = "TDF-Application-Identifier" if session.interface == "gx" else "appId"
                checks.append((label, item.app_id, n4_apps, source))
            for ie, name, pool, source in checks:
                if name in pool or (ie, name) in seen:
                    continue
                for other in sorted(pool):
                    how = match_after_normalising(name, other)
                    if how:
                        seen.add((ie, name))
                        out.append(Finding("C6", _("{source} {a} on {hop} is {b} on N4 ({how})").format(
                            source=source, a=escape(name), hop=HOP_LABELS[session.interface], b=escape(other),
                            how=", ".join(_(h) for h in how)), session.id, [m.frame], {
                                "policy": escape(name), "n4": escape(other), "differs_by": how, "n4_ie": ie}))
                        break
    return out


# ── hops and latency ─────────────────────────────────────────────────

_HOP_NAME = {"Credit-Control": "ccr-cca", "Re-Auth": "rar-raa", "TDF-Session": "tsr-tsa"}


def _hops(session: PolicySession, thresholds: Mapping[str, float]) -> list[Hop]:
    out: list[Hop] = []
    for m in sorted(session.messages, key=lambda x: x.frame):
        if not _is_request(m):
            continue
        answer = session.answers.get(m.frame)
        name = next((v for k, v in _HOP_NAME.items() if m.label.startswith(k)), "n7")
        out.append(_hop(name, m, answer, thresholds))
    return out


def _hop(name: str, request: Message, answer: Message | None, thresholds: Mapping[str, float]) -> Hop:
    seconds = round(answer.ts - request.ts, 6) if answer is not None else None
    limit = thresholds.get(name)
    return Hop(name, request.frame, answer.frame if answer else None, seconds, _shorthand(request),
               _shorthand(answer) if answer else None, _outcome(answer),
               slow=(seconds is not None and seconds > limit) if limit is not None else None, threshold=limit)


def _decision_to_n4(session: PolicySession, n4: N4Session | None, thresholds: Mapping[str, float]) -> list[Hop]:
    if n4 is None:
        return []
    requests = sorted((m for m in n4.messages if _is_request(m)
                       and m.label in ("Session Establishment Request", "Session Modification Request")),
                      key=lambda m: m.frame)
    out: list[Hop] = []
    for m, accepted in _decisions(session):
        if accepted is not True:
            continue
        nxt = next((r for r in requests if r.frame > m.frame), None)
        if nxt is None:
            continue
        seconds = round(nxt.ts - m.ts, 6)
        limit = thresholds.get("decision-to-n4")
        out.append(Hop("decision-to-n4", m.frame, nxt.frame, seconds, _shorthand(m), _shorthand(nxt), "accepted",
                       slow=(seconds > limit) if limit is not None else None, threshold=limit))
    return out


# ── observed identifiers (for `appmap`) ──────────────────────────────

_KIND_OF_ITEM = {"predefined": "predefined-rule", "rule-base": "rule-base", "adc": "adc", "adc-base": "adc",
                 "rule": "unknown"}


def _observe(sessions: Sequence[PolicySession], n4s: Sequence[N4Session], findings: Sequence[Finding]) -> list[Observed]:
    found: dict[tuple[str, bytes], Observed] = {}

    def see(kind: str, name: bytes, hop: str, frame: int, session: str) -> None:
        if not name:
            return
        entry = found.setdefault((kind, name), Observed(kind, name))
        if hop not in entry.hops:
            entry.hops.append(hop)
        if frame not in entry.frames:
            entry.frames.append(frame)
        if session not in entry.sessions:
            entry.sessions.append(session)

    for s in sessions:
        for m in s.messages:
            if not m.policy:
                continue
            for item in m.policy.items:
                if item.action in ("install", "remove") and item.kind in _KIND_OF_ITEM:
                    # A dynamic rule is defined by the message that carries it; it is not something the
                    # enforcing side must already know. Predefined names, rule bases and ADC names are.
                    if item.kind != "pcc-rule":
                        see(_KIND_OF_ITEM[item.kind], item.name, s.interface, m.frame, s.id)
                if item.action == "install" and item.app_id is not None:
                    see("tdf-app", item.app_id, s.interface, m.frame, s.id)
    for n in n4s:
        for m in n.messages:
            if not m.policy:
                continue
            for item in m.policy.items:
                see("predefined-rule", item.name, "n4", m.frame, n.id)
            for app in m.policy.app_ids:
                see("pfcp-app-id", app, "n4", m.frame, n.id)

    # A removed name whose kind the wire does not say is the same identifier as the installed one of
    # that name, when there is one: fold it in rather than listing the name twice.
    for key in [k for k in found if k[0] == "unknown"]:
        twin = next((o for k, o in found.items() if k[1] == key[1] and k[0] != "unknown"), None)
        if twin is not None:
            gone = found.pop(key)
            twin.hops += [h for h in gone.hops if h not in twin.hops]
            twin.frames = sorted(set(twin.frames) | set(gone.frames))
            twin.sessions += [x for x in gone.sessions if x not in twin.sessions]

    # An identifier "named" by a rejection: the failure code on a report, or the request a failed answer answers.
    by_text: dict[str, list[Observed]] = defaultdict(list)
    for entry in found.values():
        by_text[escape(entry.name)].append(entry)
    for f in findings:
        for key in ("application", "rule"):
            text = f.detail.get(key)
            if text:
                for entry in by_text.get(text, []):
                    if f.code not in entry.rejected_in:
                        entry.rejected_in.append(f.code)
        for text in f.detail.get("names", []):
            for entry in by_text.get(text, []):
                if f.code not in entry.rejected_in:
                    entry.rejected_in.append(f.code)
    return sorted(found.values(), key=lambda o: (o.frames[0], o.kind, o.name))


def _named_in_request(session: PolicySession, request: Message) -> list[str]:
    """Identifiers a request carries, as escaped text: what a rejection of it is about."""
    names: list[str] = []
    if request.policy:
        for item in request.policy.items:
            if item.action in ("install", "remove", "activate", "deactivate"):
                names.append(escape(item.name))
            if item.app_id is not None:
                names.append(escape(item.app_id))
        names += [escape(a) for a in request.policy.app_ids]
    return names


# ── entry point ──────────────────────────────────────────────────────


def build(flows: Sequence[Flow], *, thresholds: Mapping[str, float] | None = None,
          sbi_undecoded: Iterable[Any] = ()) -> PolicyReport:
    """Trace the policy chain across every flow of an analysis.

    `sbi_undecoded` is `Analysis.sbi_undecoded`: HTTP/2 streams whose headers could not be read. A
    request on one of those streams may well have been answered, so it is not reported as unanswered.
    """
    thresholds = dict(thresholds or {})
    blind = set(sbi_undecoded)
    owner: dict[int, int] = {}
    messages: list[Message] = []
    for index, flow in enumerate(flows):
        for m in flow.messages:
            owner[m.frame] = index
            messages.append(m)
    messages.sort(key=lambda m: m.frame)
    answers = _pairs(messages)
    hidden_answers = [m for m in messages if m.protocol == "sbi" and _is_request(m) and answers.get(m.frame) is None
                      and any((IdKind.SBI_STREAM, k) in blind for k in _key(m, IdKind.SBI_STREAM))]

    n4s: list[N4Session] = []
    for group in _group_n4(messages, answers):
        group.sort(key=lambda m: m.frame)
        seids = sorted({s.rpartition("/")[2] for m in group for s in _key(m, IdKind.PFCP_SEID)}, key=int)
        sid = "n4:" + ",".join(seids) if seids else f"n4:frame{group[0].frame}"
        n4s.append(N4Session(
            sid, group, _flow_ids(group, owner),
            _first(m.policy.ue_ipv4 for m in group if m.policy), _first(m.policy.apn for m in group if m.policy),
            min(m.ts for m in group), max(m.ts for m in group)))
    n4_by_id = {n.id: n for n in n4s}

    sessions: list[PolicySession] = []
    for group in _group_gx(messages) + _group_n7(messages):
        group.sort(key=lambda m: m.frame)
        policy_msgs = [m for m in group if m.policy]
        interface = policy_msgs[0].policy.interface
        if interface == "n7":
            ref = _first(m.policy.session_ref for m in group if m.policy) or _first(
                v for m in group for v in _key(m, IdKind.SM_POLICY_REF))
            sid = f"n7:{str(ref).rpartition('/')[2]}" if ref else f"n7:frame{group[0].frame}"
        else:
            sid = f"{interface}:{group[0].detail.get('session-id', group[0].frame)}"
        sessions.append(PolicySession(
            sid, interface, group, {k: v for k, v in answers.items() if any(k == m.frame for m in group)},
            _flow_ids(group, owner), _supi(group),
            _first(m.policy.ue_ipv4 for m in policy_msgs), _first(m.policy.apn for m in policy_msgs),
            _start_visible(interface, group)))
    sessions.sort(key=lambda s: s.first_frame)

    findings: list[Finding] = []
    not_visible: list[str] = []
    joined: set[str] = set()
    for s in sessions:
        s.join = _join(s, n4s)
        n4 = n4_by_id.get(s.join.n4) if s.join.n4 else None
        if n4 is not None:
            joined.add(n4.id)
        n4_msgs = n4.messages if n4 else []
        s.hops = _hops(s, thresholds) + _decision_to_n4(s, n4, thresholds)
        local: list[Finding] = []
        _build_rules(s, n4, n4_msgs, local, answers)
        local += _answer_findings(s, s.answers, frozenset(m.frame for m in hidden_answers))
        c1 = _c1(s, n4_by_id)
        local += c1
        pushed_never = {name for f in c1 for name in f.detail["rules"]}
        for r in s.rules:
            if r.text in pushed_never and r.n4_visibility == "not-visible":
                r.n4_visibility = "not-pushed"
        local += _c5c(s, n4)
        local += _c6(s, n4)
        s.findings = sorted(local, key=lambda f: (f.frames[0], f.code))
        _session_not_visible(s, n4)
        findings += s.findings
        not_visible += [f"{s.id}: {line}" for line in s.not_visible]

    for n in n4s:
        pair = answers
        hops = [_hop("n4", m, pair.get(m.frame), thresholds) for m in sorted(n.messages, key=lambda x: x.frame)
                if _is_request(m)]
        n.hops = hops
        local = []
        for m in n.messages:
            if _is_request(m) and pair.get(m.frame) is None:
                local.append(Finding("C4", _("No answer in the capture to {message}").format(message=_shorthand(m)),
                                     n.id, [m.frame], {"hop": "n4", "message": m.label}))
            if not _is_request(m) and m.is_failure:
                finding = _c2(n.id, "n4", m)
                request = next((r for r, a in pair.items() if a is m), None)
                if request is not None:
                    req_msg = next(x for x in n.messages if x.frame == request)
                    finding.detail["names"] = _named_in_request_n4(req_msg)
                local.append(finding)
        n.findings = sorted(local, key=lambda f: (f.frames[0], f.code))
        findings += n.findings
        if n.id not in joined:
            not_visible.append(_("{id}: not paired with any Gx / N7 session ({why})").format(
                id=n.id, why=_unjoined_reason(n, sessions)))

    # The same C2 on the policy hop can carry the names its request carried.
    for s in sessions:
        for f in s.findings:
            if f.code == "C2":
                request = next((r for r, a in s.answers.items() if a is not None and a.frame == f.frames[0]), None)
                if request is not None:
                    req_msg = next(x for x in s.messages if x.frame == request)
                    f.detail["names"] = _named_in_request(s, req_msg)

    findings.sort(key=lambda f: (f.frames[0], f.code))
    return PolicyReport(sessions, n4s, findings, not_visible, _observe(sessions, n4s, findings), thresholds)


def _named_in_request_n4(request: Message) -> list[str]:
    names = []
    if request.policy:
        names += [escape(a) for a in request.policy.app_ids]
        names += [escape(i.name) for i in request.policy.items]
    return names


def _unjoined_reason(n: N4Session, sessions: Sequence[PolicySession]) -> str:
    for s in sessions:
        if n.id in s.join.ambiguous:
            return _("ambiguous with other PFCP sessions for {id}").format(id=s.id)
    return _("no policy session shares its UE address and APN")


def _session_not_visible(s: PolicySession, n4: N4Session | None) -> None:
    if s.interface not in ("gx", "n7"):
        s.not_visible.append(_("enforcement is not programmed over N4 on this interface"))
        return
    if n4 is None:
        s.not_visible.append(_("enforcement not visible: {reason}").format(reason=s.join.reason))
        return
    explained = {f.detail.get("rule") for f in s.findings if f.code in ("C5",)} | {
        name for f in s.findings if f.code in ("C1", "C6") for name in f.detail.get("rules", [f.detail.get("policy")])}
    unlinked = [r for r in s.rules if r.n4_visibility == "not-visible" and r.text not in explained]
    for r in unlinked:
        s.not_visible.append(_("rule {rule}: rule-level enforcement not visible on the wire").format(rule=r.text))
    if not s.start_visible:
        s.not_visible.append(_("the capture starts after this session did; rules installed before it are not visible"))



CHIPS_ON_EVENT = 5


# ── the ladder of one policy session, and rule chips on its rows ─────


def session_messages(report: PolicyReport, session_id: str) -> list[Message] | None:
    """The messages of one policy session, plus its paired PFCP session: the ladder of the chain."""
    n4s = {n.id: n for n in report.n4_sessions}
    for s in report.sessions:
        if s.id == session_id:
            n4 = n4s.get(s.join.n4) if s.join.n4 else None
            return list(s.messages) + (list(n4.messages) if n4 else [])
    for n in report.n4_sessions:
        if n.id == session_id:
            return list(n.messages)
    return None


# ── rule chips on the ladder ─────────────────────────────────────────

_ACTION_ORDER = {"install": 0, "activate": 1, "remove": 2, "deactivate": 3, "report": 4}


def _chip(action: str, kind: str, name: bytes, *, status: str | None = None, failure: str | None = None,
          app_id: bytes | None = None) -> dict[str, Any]:
    chip: dict[str, Any] = {"action": action, "kind": kind, "name": escape(name)}
    if app_id is not None:
        chip["app"] = escape(app_id)
    if status:
        chip["status"] = status
    if failure:
        chip["failure"] = failure
    return chip


def message_chips(m: Message) -> list[dict[str, Any]]:
    """Every rule, application and decision a policy message carries, in a stable order."""
    facts = m.policy
    if facts is None:
        return []
    chips = [_chip(i.action, i.kind, i.name, status=i.status, failure=i.failure, app_id=i.app_id)
             for i in facts.items]
    chips += [_chip("application", "pfcp-app-id", a) for a in facts.app_ids]
    return chips


def event_policy(m: Message) -> dict[str, Any] | None:
    """What the ladder row for `m` says about policy: the count and the first few chips."""
    chips = message_chips(m)
    if not chips:
        return None
    return {"total": len(chips), "chips": chips[:CHIPS_ON_EVENT]}


__all__ = [
    "Finding", "Hop", "Join", "N4Session", "NORMALISATIONS", "Observed", "PolicyReport", "PolicySession",
    "RuleLedger", "SEPARATORS", "build", "escape", "event_policy", "has_unusual_bytes", "match_after_normalising",
    "message_chips", "session_messages",
]
