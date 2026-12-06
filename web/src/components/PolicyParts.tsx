"use client";

import { t, useLang } from "../i18n";
import { ArrowRight, ChevronLeft, ChevronRight } from "lucide-react";
import { cn } from "@/lib/utils";
import type { PolicyStage, PolicyStatus } from "@/data/source";

/**
 * 政策鏈路與應用對應兩個畫面共用的小零件。**只排版，不判定** —— 每一段的狀態是後端
 * （`telcoladder/policyview.py`）算好的；這裡只決定它長什麼樣。
 */

export const STAGE_LABEL: Record<PolicyStage["stage"], string> = {
  decision: "Decision",
  push: "Pushed to N4",
  enforcement: "Enforcement",
};

/** 每一段的狀態怎麼畫：記號、文字色、框色。`not-visible`／`not-seen` 畫空心 —— 那是擷取檔的極限，不是網路的錯。 */
const STATUS_STYLE: Record<PolicyStatus, { mark: string; box: string; text: string }> = {
  ok: { mark: "✓", box: "border-signal-mint-border bg-signal-mint-bg", text: "text-signal-mint" },
  rejected: { mark: "✗", box: "border-signal-red-border bg-signal-red-bg", text: "text-signal-red" },
  unanswered: { mark: "⋯", box: "border-signal-amber-border bg-signal-amber-bg", text: "text-signal-amber" },
  "not-pushed": { mark: "✗", box: "border-signal-red-border bg-signal-red-bg", text: "text-signal-red" },
  mismatch: { mark: "≠", box: "border-signal-amber-border bg-signal-amber-bg", text: "text-signal-amber" },
  "not-visible": { mark: "○", box: "border-border border-dashed bg-surface-2", text: "text-fg-dim" },
  "not-seen": { mark: "○", box: "border-border border-dashed bg-surface-2", text: "text-fg-dim" },
};

export const STATUS_TEXT: Record<PolicyStatus, string> = {
  ok: "accepted",
  rejected: "rejected",
  unanswered: "no answer",
  "not-pushed": "never pushed",
  mismatch: "name differs",
  "not-visible": "not visible",
  "not-seen": "not seen",
};

/** 秒數：不到一秒用毫秒。這是一個數字，不是「過慢」的判定。 */
export function fmtSeconds(value: number | null): string {
  if (value === null) return "—";
  return value < 1 ? `${Math.round(value * 1000)} ms` : `${value.toFixed(2)} s`;
}

export const HOP_LABEL: Record<string, string> = {
  "ccr-cca": "CCR → CCA (Gx)",
  "rar-raa": "RAR → RAA (Gx)",
  "tsr-tsa": "TSR → TSA (Sd)",
  n7: "N7 request → response",
  n4: "N4 / Sx request → response",
  "decision-to-n4": "decision → first N4 request",
};

export const INTERFACE_LABEL: Record<string, string> = {
  gx: "Gx · PCRF",
  sd: "Sd · TDF",
  n7: "N7 · PCF",
  n4: "N4 / Sx",
};

/** 一段：框、記號、狀態、最慢一跳的數字。有封包可看時整格可以點。 */
export function StageBox({
  stage,
  roleLabel,
  onOpen,
  large = false,
}: {
  stage: PolicyStage;
  roleLabel: string;
  onOpen?: (frame: number) => void;
  large?: boolean;
}) {
  useLang();
  const style = STATUS_STYLE[stage.status];
  const frame = stage.frames[0];
  const clickable = onOpen !== undefined && frame !== undefined;
  const body = (
    <>
      <span className="flex items-center gap-1.5">
        <span className={cn("font-mono font-bold", style.text)} aria-hidden>{style.mark}</span>
        <span className="font-medium text-fg">{roleLabel}</span>
      </span>
      <span className={cn("block text-[10px]", style.text)}>
        {t(STATUS_TEXT[stage.status])}
        {stage.hops > 0 && <span className="text-fg-dim"> · {t("{n} hops", { n: stage.hops })}</span>}
        {stage.maxSeconds !== null && <span className="font-mono text-fg-muted"> · {t("slowest")} {fmtSeconds(stage.maxSeconds)}</span>}
      </span>
      {large && stage.why && <span className="mt-0.5 block text-[10px] leading-snug text-fg-dim">{stage.why}</span>}
    </>
  );
  const cls = cn(
    "rounded border px-2 py-1 text-left text-[11px] leading-tight",
    large ? "min-w-[170px]" : "min-w-[120px]",
    style.box,
    clickable && "transition-colors hover:border-signal-cyan",
  );
  return clickable ? (
    <button
      type="button"
      className={cls}
      title={stage.why ?? t("Open the ladder at frame {frame}", { frame })}
      onClick={(e) => {
        e.stopPropagation();
        onOpen!(frame);
      }}
    >
      {body}
    </button>
  ) : (
    <div className={cls} title={stage.why ?? undefined}>{body}</div>
  );
}

/** 用戶 → PCRF／PCF 決策 → 推到 N4 → PGW-U／UPF 生效：一眼看出哪一段斷了。 */
export function PolicyChain({
  stages,
  interfaceName,
  onOpen,
  large = false,
}: {
  stages: PolicyStage[];
  interfaceName: string;
  onOpen?: (frame: number) => void;
  large?: boolean;
}) {
  useLang();
  const decisionRole = interfaceName === "n7" ? "PCF" : interfaceName === "sd" ? "TDF" : interfaceName === "n4" ? "PCRF / PCF" : "PCRF";
  const roles: Record<PolicyStage["stage"], string> = {
    decision: t("Decision · {role}", { role: decisionRole }),
    push: t("Pushed to N4"),
    enforcement: t("Enforced · PGW-U / UPF"),
  };
  return (
    <div className="flex flex-wrap items-center gap-1">
      {stages.map((s, i) => (
        <div key={s.stage} className="flex items-center gap-1">
          {i > 0 && <ArrowRight className="h-3 w-3 text-fg-dim" aria-hidden />}
          <StageBox stage={s} roleLabel={roles[s.stage]} onOpen={onOpen} large={large} />
        </div>
      ))}
    </div>
  );
}

/** 視窗的換頁：「a–b / 總數」，與封包清單同一條規模紀律 —— 總數永遠說出來。 */
export function Pager({
  offset,
  limit,
  total,
  onChange,
  what,
}: {
  offset: number;
  limit: number;
  total: number;
  onChange: (offset: number) => void;
  what: string;
}) {
  useLang();
  if (total === 0) return null;
  const last = Math.min(offset + limit, total);
  const btn =
    "flex items-center gap-0.5 rounded border border-border bg-surface-2 px-2 py-1 text-[11px] text-fg-muted transition-colors hover:border-signal-cyan hover:text-signal-cyan disabled:cursor-not-allowed disabled:opacity-40";
  return (
    <div className="flex flex-wrap items-center gap-2 text-[11px] text-fg-dim" role="navigation" aria-label={what}>
      <button type="button" className={btn} disabled={offset <= 0} onClick={() => onChange(Math.max(0, offset - limit))}>
        <ChevronLeft className="h-3 w-3" />
        {t("Previous")}
      </button>
      <span className="font-mono tabular-nums">
        {t("{a}–{b} of {n} {what}", { a: offset + 1, b: last, n: total, what })}
      </span>
      <button type="button" className={btn} disabled={last >= total} onClick={() => onChange(offset + limit)}>
        {t("Next")}
        <ChevronRight className="h-3 w-3" />
      </button>
    </div>
  );
}

/** 一個封包按鈕：`#frame`。 */
export function FrameButton({
  frame,
  label,
  onClick,
  selected = false,
}: {
  frame: number;
  label?: string;
  onClick: (frame: number) => void;
  selected?: boolean;
}) {
  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        onClick(frame);
      }}
      className={cn(
        "rounded border px-1.5 py-0.5 font-mono text-[11px] transition-colors",
        selected
          ? "border-signal-cyan-border bg-signal-cyan-bg text-signal-cyan"
          : "border-border bg-surface-2 text-fg-muted hover:border-signal-cyan hover:text-signal-cyan",
      )}
    >
      {label ? `${label} ` : ""}#{frame}
    </button>
  );
}
