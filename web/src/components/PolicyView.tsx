"use client";

import { t, useLang } from "../i18n";
import { AlertTriangle, ArrowLeft, ArrowUpRight, Loader2, ShieldCheck } from "lucide-react";
import { cn } from "@/lib/utils";
import { POLICY_WINDOW, type PolicyController } from "@/data/usePolicy";
import { RULES_WINDOW } from "@/data/apiSource";
import type { PolicyFinding, PolicyHop, PolicyRule, PolicySessionRow } from "@/data/source";
import type { CorrelationEntry, ProtocolNode, RawPacket, SessionIdentity } from "@/lib/types";
import { SessionAnalysisView } from "./SessionAnalysisView";
import { FrameButton, HOP_LABEL, INTERFACE_LABEL, Pager, PolicyChain, fmtSeconds } from "./PolicyParts";

/**
 * 政策鏈路 —— 「PCRF／PCF 決定了什麼，PGW-U／UPF 有沒有照做」。
 *
 * 每一條鏈路是 用戶 → 決策（Gx／Sd／N7）→ 推到 N4 → 生效（PGW-U／UPF）三段，哪一段斷了、被拒、
 * 沒回應、名稱對不上，一眼看得出；每一跳的延遲是一個數字，不是「過慢」的判定。C1–C6 的每一筆發現
 * 都帶著封包編號，點下去落在梯形圖那一格。
 *
 * **這個元件只排版，不判定。** 狀態、發現、延遲全是後端（`policychain` 經 `policyview`）算好的；
 * 列表與規則都是視窗（換頁重取），總數由後端給。
 */

const CODES = ["C1", "C2", "C3", "C4", "C5", "C6"] as const;

const CODE_MEANING: Record<string, string> = {
  C1: "decided, never pushed to N4",
  C2: "a hop answered with a failure",
  C3: "a rule was reported inactive",
  C4: "a request has no answer",
  C5: "the rule ledger disagrees with itself",
  C6: "the same name differs between hops",
};

const OUTCOME_STYLE: Record<string, string> = {
  accepted: "text-signal-mint",
  rejected: "text-signal-red font-semibold",
  unanswered: "text-signal-amber",
};

function who(row: { supi: string | null; ueIpv4: string | null; apn: string | null }): string {
  return [row.supi && `SUPI ${row.supi}`, row.ueIpv4 && `UE ${row.ueIpv4}`, row.apn && `APN ${row.apn}`]
    .filter(Boolean)
    .join(" · ");
}

function FindingChip({ f, onOpen }: { f: PolicyFinding; onOpen: (frame: number) => void }) {
  return (
    <button
      type="button"
      title={f.summary}
      onClick={(e) => {
        e.stopPropagation();
        onOpen(f.frames[0]);
      }}
      className="rounded border border-signal-red-border bg-signal-red-bg px-1.5 py-0.5 font-mono text-[11px] text-signal-red transition-colors hover:border-signal-cyan"
    >
      {f.code} #{f.frames.join(",")}
    </button>
  );
}

export function PolicyView({
  policy,
  correlationEntries,
  rawPackets,
  identities,
  selectedFrame,
  onSelectFrame,
  treeByFrame,
  onRequestTree,
  onViewInDataMining,
}: {
  policy: PolicyController;
  correlationEntries: CorrelationEntry[];
  rawPackets: RawPacket[];
  identities: SessionIdentity[];
  selectedFrame: number | null;
  onSelectFrame: (frame: number) => void;
  treeByFrame?: Record<number, ProtocolNode[] | null>;
  onRequestTree?: (frame: number) => void;
  onViewInDataMining: (frame: number) => void;
}) {
  useLang();
  const { page, error } = policy;

  if (error) {
    return (
      <div className="rounded-lg border border-signal-red-border bg-signal-red-bg p-5">
        <div className="flex items-center gap-2 text-signal-red-fg">
          <AlertTriangle className="h-4 w-4" />
          <span className="text-sm font-semibold">{t("Could not load the policy chains")}</span>
        </div>
        <p className="mt-2 text-sm text-fg-muted">{error}</p>
      </div>
    );
  }
  if (!page) {
    return (
      <div className="flex items-center gap-2 rounded-lg border border-border bg-surface-1 p-10 text-sm text-fg-muted">
        <Loader2 className="h-4 w-4 animate-spin text-signal-cyan" />
        {t("Tracing the policy chains…")}
      </div>
    );
  }
  if (!page.present) {
    // 「這份檔沒有政策訊息」是正常狀態，不是錯誤。
    return (
      <div className="rounded-lg border border-border bg-surface-1 p-10 text-center">
        <ShieldCheck className="mx-auto h-5 w-5 text-fg-dim" />
        <p className="mt-2 text-sm text-fg-muted">{t("This capture contains no Gx, Sd, N7 or N4 policy messages.")}</p>
        <p className="mt-1 text-xs text-fg-dim">
          {t("The Policy view lines up what the PCRF / PCF decided with what the PGW-U / UPF was told. Open a capture with Gx, Sd or N7 and PFCP to use it.")}
        </p>
      </div>
    );
  }

  const open = (id: string, frame?: number) => {
    policy.open(id);
    if (frame !== undefined) onSelectFrame(frame);
  };

  // ── 打開了一條 ──
  if (policy.selected) {
    const row = page.sessions.find((s) => s.id === policy.selected);
    const d = policy.detail && policy.detail.id === policy.selected ? policy.detail : null;
    const title = `${INTERFACE_LABEL[d?.interface ?? row?.interface ?? ""] ?? ""} ${t("policy chain")}`.trim();
    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            onClick={() => policy.open(null)}
            className="flex items-center gap-1.5 rounded border border-border bg-surface-2 px-2.5 py-1.5 text-xs font-medium text-fg-muted transition-colors hover:border-signal-cyan hover:text-signal-cyan"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            {t("Back to the policy chain list")}
          </button>
          <span className="max-w-[70%] truncate font-mono text-xs text-fg-dim" title={policy.selected}>{policy.selected}</span>
        </div>

        {policy.detailError && (
          <div className="rounded-lg border border-signal-red-border bg-signal-red-bg p-4 text-sm text-fg-muted">{policy.detailError}</div>
        )}

        {d ? (
          <section className="space-y-3 rounded-lg border border-border bg-surface-1 p-4">
            <h2 className="text-sm font-semibold text-fg">{title}</h2>
            <p className="font-mono text-[11px] text-fg-dim">{who(d)}</p>
            <PolicyChain stages={d.chain} interfaceName={d.interface} large onOpen={(frame) => onSelectFrame(frame)} />
            <Enforcement d={d} />

            <Findings findings={d.findings} onOpen={onSelectFrame} onPacket={onViewInDataMining} selectedFrame={selectedFrame} />
            <HopTable title={t("Decision hops")} hops={d.hops} onOpen={onSelectFrame} selectedFrame={selectedFrame} />
            {d.n4Hops.length > 0 && (
              <HopTable title={t("N4 / Sx hops")} hops={d.n4Hops} onOpen={onSelectFrame} selectedFrame={selectedFrame} />
            )}
            <RuleLedger
              rules={d.rules}
              total={d.rulesTotal}
              offset={d.rulesOffset}
              onPage={policy.setRulesOffset}
              onOpen={onSelectFrame}
              selectedFrame={selectedFrame}
            />
            {d.notVisible.length > 0 && (
              <div className="rounded border border-dashed border-border bg-surface-2 p-3">
                <p className="text-[11px] font-semibold text-fg-dim">{t("Not visible in this capture")}</p>
                <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[11px] text-fg-muted">
                  {d.notVisible.map((line) => <li key={line}>{line}</li>)}
                </ul>
              </div>
            )}
          </section>
        ) : (
          !policy.detailError && (
            <div className="flex items-center gap-2 rounded-lg border border-border bg-surface-1 p-6 text-sm text-fg-muted">
              <Loader2 className="h-4 w-4 animate-spin text-signal-cyan" />
              {t("Loading the hop-by-hop detail…")}
            </div>
          )
        )}

        {policy.ladder ? (
          <SessionAnalysisView
            supi={policy.selected}
            subscriberLabel={title}
            backLabel={t("Back to the policy chain list")}
            callFlowEvents={policy.ladder.events}
            procedures={policy.ladder.procedures}
            behaviors={policy.ladder.behaviors ?? []}
            participants={policy.ladder.participants}
            ladderIsWireView={policy.ladder.wire}
            uncorrelatedDomains={policy.ladder.uncorrelatedDomains}
            correlationEntries={correlationEntries}
            rawPackets={rawPackets}
            identities={identities}
            selectedFrame={selectedFrame}
            onSelectFrame={onSelectFrame}
            treeByFrame={treeByFrame}
            onRequestTree={onRequestTree}
            onBackToDataMining={() => policy.open(null)}
            onViewInDataMining={onViewInDataMining}
            onLoadPolicyRules={policy.loadChips}
          />
        ) : (
          <div className="flex items-center gap-2 rounded-lg border border-border bg-surface-1 p-6 text-sm text-fg-muted">
            <Loader2 className="h-4 w-4 animate-spin text-signal-cyan" />
            {t("Loading the ladder for this chain…")}
          </div>
        )}
      </div>
    );
  }

  // ── 列表 ──
  const totals = page.totals;
  const codeButton = (value: string, label: string, count?: number, danger = false) => (
    <button
      key={value || "all"}
      type="button"
      onClick={() => policy.setFilter(value, 0)}
      title={CODE_MEANING[value] ? t(CODE_MEANING[value]) : undefined}
      className={cn(
        "rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors",
        policy.code === value
          ? danger
            ? "border-signal-red-border bg-signal-red-bg text-signal-red"
            : "border-signal-cyan-border bg-signal-cyan-bg text-signal-cyan"
          : "border-border bg-surface-2 text-fg-dim hover:border-border-focus hover:text-fg-muted",
      )}
    >
      {label}
      {count !== undefined && <span className="ml-1 font-mono tabular-nums">{count}</span>}
    </button>
  );

  return (
    <div className="space-y-4">
      <section className="rounded-lg border border-border bg-surface-1 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-fg">
            <ShieldCheck className="h-4 w-4 text-signal-cyan" />
            {t("Policy chains")}
          </h2>
          <span className="font-mono text-[11px] text-fg-dim">
            {t("{n} policy sessions · {p} PFCP sessions · {f} with findings", {
              n: totals.sessions, p: totals.pfcpSessions, f: totals.withFindings,
            })}
          </span>
        </div>
        <p className="mt-1 text-[11px] text-fg-dim">
          {t("One row per chain: what the PCRF / PCF decided over Gx, Sd or N7, whether the PGW-U / UPF was told over N4, and whether it accepted. A dashed box is something this capture cannot show, not a fault. Latencies are measured numbers; nothing here judges them slow.")}
        </p>

        <div className="mt-3 flex flex-wrap items-center gap-1">
          {codeButton("", t("All"), totals.rows)}
          {codeButton("any", t("With findings"), totals.withFindings, true)}
          {CODES.filter((c) => (totals.findings[c] ?? 0) > 0).map((c) => codeButton(c, c, totals.findings[c], true))}
          {codeButton("none", t("No findings"))}
        </div>

        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-left text-[11px]">
            <thead className="bg-surface-2 text-[10px] uppercase tracking-wide text-fg-dim">
              <tr>
                <th className="px-2 py-1.5 font-medium">{t("Interface")}</th>
                <th className="px-2 py-1.5 font-medium">{t("Subscriber")}</th>
                <th className="px-2 py-1.5 font-medium">{t("Chain")}</th>
                <th className="px-2 py-1.5 font-medium">{t("Findings")}</th>
                <th className="px-2 py-1.5 font-medium text-right">{t("Rules")}</th>
                <th className="px-2 py-1.5 font-medium text-right">{t("Frames")}</th>
                <th className="px-2 py-1.5" />
              </tr>
            </thead>
            <tbody>
              {page.sessions.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-2 py-6 text-center text-fg-dim">
                    {t("No policy chain matches this filter ({n} in the capture).", { n: totals.rows })}
                  </td>
                </tr>
              )}
              {page.sessions.map((row) => <Row key={row.id} row={row} onOpen={open} />)}
            </tbody>
          </table>
        </div>
        <div className="mt-3">
          <Pager offset={page.offset} limit={POLICY_WINDOW} total={page.matched} onChange={(o) => policy.setFilter(policy.code, o)} what={t("chains")} />
        </div>
      </section>

      {page.notVisible.length > 0 && (
        <section className="rounded-lg border border-dashed border-border bg-surface-1 p-4">
          <h3 className="text-xs font-semibold text-fg-dim">{t("Not visible in this capture")}</h3>
          <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[11px] text-fg-muted">
            {page.notVisible.slice(0, 20).map((line) => <li key={line}>{line}</li>)}
          </ul>
          {page.notVisible.length > 20 && (
            <p className="mt-1 text-[11px] text-fg-dim">{t("… and {n} more", { n: page.notVisible.length - 20 })}</p>
          )}
        </section>
      )}
    </div>
  );
}

function Row({ row, onOpen }: { row: PolicySessionRow; onOpen: (id: string, frame?: number) => void }) {
  return (
    <tr
      className={cn(
        "cursor-pointer border-t border-border align-top transition-colors hover:bg-surface-hover",
        row.findings.length > 0 && "bg-signal-red-bg/20",
      )}
      onClick={() => onOpen(row.id)}
    >
      <td className="px-2 py-1.5 font-mono text-fg">
        {INTERFACE_LABEL[row.interface] ?? row.interface}
        {row.kind === "pfcp" && <div className="text-[10px] text-fg-dim">{t("no Gx / N7 paired")}</div>}
      </td>
      <td className="px-2 py-1.5 font-mono text-fg-muted">{who(row) || <span className="text-fg-dim">—</span>}</td>
      <td className="px-2 py-1.5">
        <PolicyChain stages={row.chain} interfaceName={row.interface} onOpen={(frame) => onOpen(row.id, frame)} />
      </td>
      <td className="px-2 py-1.5">
        <div className="flex flex-wrap gap-1">
          {row.findings.length === 0 ? (
            <span className="text-fg-dim">—</span>
          ) : (
            row.findings.slice(0, 6).map((f, i) => (
              <FindingChip key={`${f.code}-${f.frames.join(",")}-${i}`} f={f} onOpen={(frame) => onOpen(row.id, frame)} />
            ))
          )}
          {row.findings.length > 6 && <span className="text-fg-dim">{t("+{n} more", { n: row.findings.length - 6 })}</span>}
        </div>
      </td>
      <td className="px-2 py-1.5 text-right font-mono tabular-nums text-fg-muted">{row.rules}</td>
      <td className="px-2 py-1.5 text-right font-mono tabular-nums text-fg-dim">{row.frames[0]}–{row.frames[1]}</td>
      <td className="px-2 py-1.5 text-right">
        <span className="inline-flex items-center gap-1 text-signal-cyan">
          {t("Ladder")}
          <ArrowUpRight className="h-3 w-3" />
        </span>
      </td>
    </tr>
  );
}

function Enforcement({ d }: { d: NonNullable<PolicyController["detail"]> }) {
  const e = d.enforcement;
  if (d.kind === "pfcp") return null;
  return (
    <p className="text-[11px] text-fg-muted">
      {e.pfcpSession
        ? t("Enforcement session {id}, paired by {evidence}.", { id: e.pfcpSession, evidence: e.joinedBy ?? "?" })
        : e.ambiguousWith.length > 0
          ? t("Enforcement is ambiguous between {ids}: {reason}", { ids: e.ambiguousWith.join(", "), reason: e.whyNot ?? "" })
          : t("Enforcement is not visible: {reason}", { reason: e.whyNot ?? "" })}
      {!d.startInCapture && <span className="ml-1 text-fg-dim">{t("The capture starts after this session did.")}</span>}
    </p>
  );
}

function Findings({
  findings, onOpen, onPacket, selectedFrame,
}: {
  findings: PolicyFinding[];
  onOpen: (frame: number) => void;
  onPacket: (frame: number) => void;
  selectedFrame: number | null;
}) {
  if (findings.length === 0) {
    return <p className="text-[11px] text-signal-mint">{t("No findings on this chain.")}</p>;
  }
  return (
    <div>
      <h3 className="text-xs font-semibold text-fg">{t("Findings")}</h3>
      <ul className="mt-1 space-y-1">
        {findings.map((f, i) => (
          <li key={`${f.code}-${f.frames.join(",")}-${i}`} className="flex flex-wrap items-center gap-2 rounded border border-signal-red-border bg-signal-red-bg/40 p-2 text-[11px]">
            <span className="font-mono font-bold text-signal-red" title={CODE_MEANING[f.code] ? t(CODE_MEANING[f.code]) : undefined}>{f.code}</span>
            <span className="min-w-0 flex-1 break-words text-fg-muted">{f.summary}</span>
            <span className="flex items-center gap-1">
              {f.frames.map((frame) => (
                <span key={frame} className="flex items-center gap-1">
                  <FrameButton frame={frame} label={t("Ladder")} onClick={onOpen} selected={selectedFrame === frame} />
                  <FrameButton frame={frame} label={t("Packet")} onClick={onPacket} />
                </span>
              ))}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function HopTable({
  title, hops, onOpen, selectedFrame,
}: {
  title: string;
  hops: PolicyHop[];
  onOpen: (frame: number) => void;
  selectedFrame: number | null;
}) {
  if (hops.length === 0) return null;
  return (
    <div>
      <h3 className="text-xs font-semibold text-fg">{title}</h3>
      <div className="mt-1 overflow-x-auto">
        <table className="w-full text-left text-[11px]">
          <thead className="bg-surface-2 text-[10px] uppercase tracking-wide text-fg-dim">
            <tr>
              <th className="px-2 py-1 font-medium">{t("Hop")}</th>
              <th className="px-2 py-1 font-medium">{t("Request / Answer")}</th>
              <th className="px-2 py-1 font-medium">{t("Result")}</th>
              <th className="px-2 py-1 text-right font-medium">{t("Latency")}</th>
            </tr>
          </thead>
          <tbody>
            {hops.map((h) => (
              <tr key={`${h.hop}-${h.requestFrame}`} className={cn("border-t border-border", h.outcome === "rejected" && "bg-signal-red-bg/30")}>
                <td className="px-2 py-1 font-mono text-fg-muted">{HOP_LABEL[h.hop] ? t(HOP_LABEL[h.hop]) : h.hop}</td>
                <td className="space-x-1 px-2 py-1">
                  <FrameButton frame={h.requestFrame} label={h.request} onClick={onOpen} selected={selectedFrame === h.requestFrame} />
                  {h.answerFrame !== null && h.answer ? (
                    <FrameButton frame={h.answerFrame} label={h.answer} onClick={onOpen} selected={selectedFrame === h.answerFrame} />
                  ) : (
                    <span className="text-signal-amber">{t("no answer")}</span>
                  )}
                </td>
                <td className={cn("px-2 py-1 font-mono", OUTCOME_STYLE[h.outcome])}>{t(h.outcome)}</td>
                <td className="px-2 py-1 text-right font-mono tabular-nums text-fg-muted">{fmtSeconds(h.seconds)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/** 規則帳本上每個階段的名稱（後端的 `stage` 值）。 */
const RULE_STAGE: Record<string, string> = {
  decided: "decided",
  answered: "answered",
  pushed: "pushed",
  enforced: "enforced",
  reported: "reported",
  removed: "removed",
};

const STAGE_DOT: Record<string, string> = {
  accepted: "border-signal-mint bg-signal-mint",
  rejected: "border-signal-red bg-signal-red",
  unanswered: "border-signal-amber bg-signal-amber",
};

function RuleLedger({
  rules, total, offset, onPage, onOpen, selectedFrame,
}: {
  rules: PolicyRule[];
  total: number;
  offset: number;
  onPage: (offset: number) => void;
  onOpen: (frame: number) => void;
  selectedFrame: number | null;
}) {
  if (total === 0) return null;
  return (
    <div>
      <h3 className="text-xs font-semibold text-fg">{t("Rules")}</h3>
      <p className="text-[11px] text-fg-dim">
        {t("Each rule is followed from decision to enforcement; a hollow dot is a stage the capture does not show for it.")}
      </p>
      <ul className="mt-1 space-y-1">
        {rules.map((r) => (
          <li key={`${r.kind}-${r.name}-${r.events[0]?.frame ?? 0}`} className="rounded border border-border bg-surface-2 p-2 text-[11px]">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono font-semibold text-fg">{r.name}</span>
              <span className="text-fg-dim">({r.kind})</span>
              <span className={cn("text-[10px]", r.n4 === "not-pushed" ? "font-semibold text-signal-red" : "text-fg-dim")}>
                {r.n4 === "linked"
                  ? t("on N4 via {via}", { via: r.linkedBy.join(", ") })
                  : r.n4 === "not-pushed"
                    ? t("never pushed to N4")
                    : r.n4 === "not-visible"
                      ? t("rule-level enforcement not visible on the wire")
                      : t("no PFCP session paired")}
              </span>
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-1">
              {r.events.map((e, i) => (
                <button
                  key={`${e.frame}-${e.stage}-${i}`}
                  type="button"
                  onClick={() => onOpen(e.frame)}
                  title={e.text || undefined}
                  className={cn(
                    "flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono transition-colors hover:border-signal-cyan",
                    selectedFrame === e.frame ? "border-signal-cyan-border bg-signal-cyan-bg" : "border-border bg-surface-1",
                  )}
                >
                  <span className={cn("inline-block h-2 w-2 rounded-full border", e.outcome ? STAGE_DOT[e.outcome] ?? "border-fg-dim" : "border-fg-dim bg-transparent")} />
                  {t(RULE_STAGE[e.stage] ?? e.stage)} #{e.frame}
                </button>
              ))}
            </div>
          </li>
        ))}
      </ul>
      <div className="mt-2">
        <Pager offset={offset} limit={RULES_WINDOW} total={total} onChange={onPage} what={t("rules")} />
      </div>
    </div>
  );
}
