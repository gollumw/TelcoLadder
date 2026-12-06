"use client";

import { t, useLang } from "../i18n";
import { useRef } from "react";
import { AlertTriangle, FileUp, Loader2, X } from "lucide-react";
import { cn } from "@/lib/utils";
import { APP_WINDOW, type PolicyController } from "@/data/usePolicy";
import type { AppFinding, AppIdentifier } from "@/data/source";
import { FrameButton, Pager } from "./PolicyParts";

/**
 * 應用對應 —— 核心下發的名稱，DPI 自己的應用定義裡有沒有。
 *
 * 清單是使用者**在這個頁面裡選的本機檔案**（YAML 或 CSV）：瀏覽器讀進文字，交給這台機器上的
 * 程序（記憶體內，不落地、不送往任何別處）。比對與 A1–A6 的判定都在後端（`appmap`），這裡只排版。
 */

const CODES = ["A1", "A2", "A3", "A4", "A5", "A6"] as const;

const CODE_MEANING: Record<string, string> = {
  A1: "provisioned, but not in the list",
  A2: "equals a list entry after a named normalisation",
  A3: "in the list, but as another kind",
  A4: "in the list, not seen in this capture",
  A5: "also named by a rejection",
  A6: "contains a control or non-ASCII byte",
};

const VERDICT_STYLE: Record<string, string> = {
  ok: "text-signal-mint",
  A1: "text-signal-red font-semibold",
  A2: "text-signal-amber font-semibold",
  A3: "text-signal-amber font-semibold",
};

export function ApplicationsView({
  policy,
  onOpenSession,
  onViewInDataMining,
}: {
  policy: PolicyController;
  /** 打開那條政策鏈路的梯形圖，落在那一格。 */
  onOpenSession: (sessionId: string, frame: number) => void;
  onViewInDataMining: (frame: number) => void;
}) {
  useLang();
  const fileInput = useRef<HTMLInputElement>(null);
  const { app, appError } = policy;

  const pick = (file: File | undefined) => {
    if (!file) return;
    // 只在這個頁面裡讀；不上傳到任何地方。內容交給這台機器上的 telcoladder 程序比對。
    void file.text().then((text) => policy.chooseList(file.name, text));
    if (fileInput.current) fileInput.current.value = "";
  };

  const verdictButton = (value: string, label: string, count?: number) => (
    <button
      key={value || "all"}
      type="button"
      onClick={() => policy.setAppFilter(value, 0)}
      title={CODE_MEANING[value] ? t(CODE_MEANING[value]) : undefined}
      className={cn(
        "rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors",
        policy.appVerdict === value
          ? "border-signal-cyan-border bg-signal-cyan-bg text-signal-cyan"
          : "border-border bg-surface-2 text-fg-dim hover:border-border-focus hover:text-fg-muted",
      )}
    >
      {label}
      {count !== undefined && <span className="ml-1 font-mono tabular-nums">{count}</span>}
    </button>
  );

  const openIdentifier = (id: AppIdentifier, frame: number) => {
    const session = id.sessionIds[0];
    if (session) onOpenSession(session, frame);
    else onViewInDataMining(frame);
  };

  return (
    <div className="space-y-4">
      <section className="rounded-lg border border-border bg-surface-1 p-4">
        <h2 className="text-sm font-semibold text-fg">{t("Application mapping")}</h2>
        <p className="mt-1 text-[11px] text-fg-dim">
          {t("Do the names the core provisions - predefined rules, rule bases, ADC rules, application identifiers - exist in the DPI's own application list? Choose a YAML or CSV list from this computer (columns name, kind, dpi). The file is read in this page and compared by the telcoladder process on this machine; it is kept in memory only and is not sent anywhere.")}
        </p>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <input
            ref={fileInput}
            type="file"
            accept=".yaml,.yml,.csv"
            className="hidden"
            onChange={(e) => pick(e.target.files?.[0])}
            data-testid="app-list-input"
          />
          <button
            type="button"
            disabled={policy.listBusy}
            onClick={() => fileInput.current?.click()}
            className="flex items-center gap-1.5 rounded border border-border bg-surface-2 px-3 py-1.5 text-xs font-medium text-fg-muted transition-colors hover:border-signal-cyan hover:text-signal-cyan disabled:opacity-50"
          >
            {policy.listBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FileUp className="h-3.5 w-3.5" />}
            {app?.list ? t("Choose another list…") : t("Choose a list…")}
          </button>
          {app?.list && (
            <>
              <span className="font-mono text-[11px] text-fg-muted">
                {t("{source} · {n} entries", { source: app.list.source, n: app.list.entries })}
              </span>
              <button
                type="button"
                onClick={policy.clearList}
                className="flex items-center gap-1 rounded border border-border bg-surface-2 px-2 py-1 text-[11px] text-fg-dim transition-colors hover:border-signal-red hover:text-signal-red"
              >
                <X className="h-3 w-3" />
                {t("Forget the list")}
              </button>
            </>
          )}
        </div>

        {appError && (
          <div className="mt-3 rounded border border-signal-red-border bg-signal-red-bg p-3">
            <div className="flex items-center gap-2 text-signal-red-fg">
              <AlertTriangle className="h-4 w-4" />
              <span className="text-xs font-semibold">{t("The list could not be used")}</span>
            </div>
            <pre className="mt-1 whitespace-pre-wrap font-mono text-[11px] text-fg-muted">{appError}</pre>
          </div>
        )}
      </section>

      {!app && !appError ? (
        <div className="flex items-center gap-2 rounded-lg border border-border bg-surface-1 p-6 text-sm text-fg-muted">
          <Loader2 className="h-4 w-4 animate-spin text-signal-cyan" />
          {t("Reading the application identifiers…")}
        </div>
      ) : app ? (
        <section className="rounded-lg border border-border bg-surface-1 p-4">
          {app.matched === 0 && app.notSeenTotal === 0 && !policy.appVerdict ? (
            <p className="text-sm text-fg-muted">{t("No application identifier was provisioned in this capture.")}</p>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-xs font-semibold text-fg">
                  {app.list ? t("Result against {source}", { source: app.list.source }) : t("Identifiers provisioned in this capture")}
                </h3>
                {app.list && (
                  <span className="font-mono text-[11px] text-fg-dim">
                    {app.findingsTotal === 0 ? t("no findings") : t("{n} findings", { n: app.findingsTotal })}
                  </span>
                )}
              </div>
              {!app.list && (
                <p className="mt-1 text-[11px] text-fg-dim">{t("No list chosen yet, so nothing is compared. These are the names the core provisioned.")}</p>
              )}

              {app.list && (
                <div className="mt-3 flex flex-wrap items-center gap-1">
                  {verdictButton("", t("All"))}
                  {verdictButton("findings", t("With findings"))}
                  {CODES.filter((c) => (app.counts[c] ?? 0) > 0).map((c) => verdictButton(c, c, app.counts[c]))}
                  {verdictButton("ok", t("Matched"))}
                </div>
              )}

              <div className="mt-3 overflow-x-auto">
                <table className="w-full text-left text-[11px]">
                  <thead className="bg-surface-2 text-[10px] uppercase tracking-wide text-fg-dim">
                    <tr>
                      <th className="px-2 py-1.5 font-medium">{t("Identifier")}</th>
                      <th className="px-2 py-1.5 font-medium">{t("Kind")}</th>
                      <th className="px-2 py-1.5 font-medium">{t("Seen on")}</th>
                      {app.list && <th className="px-2 py-1.5 font-medium">{t("Result")}</th>}
                      {app.list && <th className="px-2 py-1.5 font-medium">{t("DPI application")}</th>}
                      <th className="px-2 py-1.5 font-medium">{t("Packets")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {app.identifiers.length === 0 && (
                      <tr>
                        <td colSpan={6} className="px-2 py-6 text-center text-fg-dim">{t("Nothing matches this filter.")}</td>
                      </tr>
                    )}
                    {app.identifiers.map((i) => (
                      <tr key={`${i.kind}-${i.name}`} className={cn("border-t border-border align-top", i.verdict && i.verdict !== "ok" && "bg-signal-red-bg/20")}>
                        <td className="px-2 py-1.5 font-mono text-fg" data-identifier>{i.name}</td>
                        <td className="px-2 py-1.5 font-mono text-fg-muted">{i.kind}</td>
                        <td className="px-2 py-1.5 font-mono text-fg-muted">{i.hops.join(", ")}</td>
                        {app.list && (
                          <td className={cn("px-2 py-1.5 font-mono", i.verdict ? VERDICT_STYLE[i.verdict] : "")}>
                            {[i.verdict ?? "", ...i.flags].filter(Boolean).join(" ")}
                            {i.verdict === "A2" && i.matchedEntry && (
                              <div className="text-[10px] font-normal text-fg-dim">
                                {t("nearest entry {entry} ({how})", { entry: i.matchedEntry.name, how: i.normalisedBy.join(", ") })}
                              </div>
                            )}
                          </td>
                        )}
                        {app.list && <td className="px-2 py-1.5 text-fg-muted">{i.matchedEntry?.dpi || <span className="text-fg-dim">—</span>}</td>}
                        <td className="space-x-1 px-2 py-1.5">
                          <FrameButton frame={i.firstFrame} label={t("Ladder")} onClick={(f) => openIdentifier(i, f)} />
                          <FrameButton frame={i.firstFrame} label={t("Packet")} onClick={onViewInDataMining} />
                          {i.frames.length > 1 && <span className="text-fg-dim">{t("+{n} more", { n: i.frames.length - 1 })}</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="mt-3">
                <Pager offset={app.offset} limit={APP_WINDOW} total={app.matched} onChange={(o) => policy.setAppFilter(policy.appVerdict, o)} what={t("identifiers")} />
              </div>

              {app.list && app.notSeen.length > 0 && (
                <div className="mt-4">
                  <h3 className="text-xs font-semibold text-fg">{t("In the list, not seen in this capture")}</h3>
                  <p className="text-[11px] text-fg-dim">{t("A capture holds the sessions it holds, not the network: these may be in use elsewhere.")}</p>
                  <ul className="mt-1 space-y-0.5 font-mono text-[11px] text-fg-muted">
                    {app.notSeen.map((e) => (
                      <li key={`${e.kind}-${e.name}-${e.line}`}>
                        <span className="text-signal-amber">A4</span> {e.name} <span className="text-fg-dim">({e.kind}, {t("line {line}", { line: e.line })})</span>
                      </li>
                    ))}
                  </ul>
                  {app.notSeenTotal > app.notSeen.length && (
                    <p className="mt-1 text-[11px] text-fg-dim">{t("… and {n} more", { n: app.notSeenTotal - app.notSeen.length })}</p>
                  )}
                </div>
              )}

              {app.list && app.findings.length > 0 && <FindingSummary findings={app.findings} total={app.findingsTotal} />}
            </>
          )}
        </section>
      ) : null}
    </div>
  );
}

function FindingSummary({ findings, total }: { findings: AppFinding[]; total: number }) {
  return (
    <div className="mt-4">
      <h3 className="text-xs font-semibold text-fg">{t("Findings")}</h3>
      <ul className="mt-1 space-y-1">
        {findings.map((f, i) => (
          <li key={`${f.code}-${f.identifier}-${i}`} className="rounded border border-border bg-surface-2 p-2 text-[11px] text-fg-muted">
            <span className="mr-2 font-mono font-bold text-signal-red" title={CODE_MEANING[f.code] ? t(CODE_MEANING[f.code]) : undefined}>{f.code}</span>
            {f.summary}
          </li>
        ))}
      </ul>
      {total > findings.length && <p className="mt-1 text-[11px] text-fg-dim">{t("… and {n} more", { n: total - findings.length })}</p>}
    </div>
  );
}
