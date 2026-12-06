"use client";

import { getLang, setLang, t, useLang } from "../i18n";
import { useEffect, useState } from "react";
import { Activity, AppWindow, FolderOpen, LayoutList, LayoutDashboard, Binary, Moon, Network, PhoneCall, ShieldCheck, Sun } from "lucide-react";
import { setTheme, useTheme } from "../theme";
import { TZ_OFFSETS, formatTzOffset, setTzOffset, useTzOffset } from "../timezone";
import { cn } from "@/lib/utils";
import { currentToken, type Dataset, type PacketPage } from "@/data/source";
import type { RawPacket } from "@/lib/types";
import { SessionAnalysisView } from "./SessionAnalysisView";
import { DataMiningView } from "./DataMiningView";
import { DiscoveredSessionsPanel } from "./DiscoveredSessionsPanel";
import { ExecutiveOverview } from "./ExecutiveOverview";
import { DiameterFlowsView } from "./DiameterFlowsView";
import { CallsView } from "./CallsView";
import { PolicyView } from "./PolicyView";
import { ApplicationsView } from "./ApplicationsView";
import type { PolicyController } from "@/data/usePolicy";

//: 三層，由淺入深：總覽（誰失敗、為什麼）→ 梯形圖（一個訂戶的信令時序）
//: → 封包（Wireshark 視圖）。2026-09-05 之前只有後兩層，而且落地在封包清單 ——
//: 對第一次打開這份檔的人，那是一面十六進位牆。
//: 第四個 `diameter`（2026-09-07）與梯形圖同一層、換一個座標系：不以訂戶為主軸，
//: 以 Session-Id／transaction／跳為單位 —— DRA 維運人員問的是那個問題。
//: 第五個 `calls`（2026-09-08）：與梯形圖同一層、換一個座標系 —— 不以訂戶為軸，
//: 以「誰打給誰」為軸。看 VoLTE 的人問的是那個問題。
//: **按鈕依使用順序排**：總覽 → 封包（Data Mining）→ 三種梯形圖視角。先看誰失敗，再看那一格
//: 封包，梯形圖是往下鑽的那一層 —— 按鈕順序跟著動線走，不跟著模式被加進來的先後。
//: 第六、七個 `policy`／`apps`（P4）：與 Diameter 同一層、換一個座標系 —— 以「一條政策鏈路」與
//: 「一個應用識別名稱」為單位，回答「PCRF／PCF 決定的事，PGW-U／UPF 有沒有照做、DPI 認不認得」。
type Mode = "overview" | "flow" | "calls" | "diameter" | "policy" | "apps" | "mining";

// **這裡是 GUI 與資料之間唯一的接縫（Phase 2 起）。**
// 移植進來時是 `const { … } = mockData`（靜態 import）。改成 prop 之後這個
// 元件「吃資料、不取資料」—— 底下 6 個 View 仍然是對四個陣列的純函式運算，
// Phase 3 換後端不會碰到它們。取資料與載入／失敗狀態由 `App.tsx` 負責。
export default function SessionAnalyzer({
  data,
  overview,
  overviewError,
  packetRows,
  packetTotals,
  onNeedRows,
  onApplyDisplayFilter,
  onRestrictToSupi,
  filterError,
  callFlow,
  onRequestCallFlow,
  ipsec,
  onRequestIpsec,
  calls,
  callsError,
  onRequestCalls,
  callLadder,
  onRequestCallLadder,
  diameterFlows,
  diameterFlowsError,
  onRequestDiameterFlows,
  diameterCallFlow,
  diameterDetail,
  onRequestDiameterCallFlow,
  policy,
  decodeAs,
  decodeAsError,
  decodeAsBusy,
  onApplyDecodeAs,
  treeByFrame,
  decodeNote,
  onLoadMermaid,
  onRequestTree,
}: {
  /** 政策鏈路與應用對應（`/policy`、`/appmap`）的取資料狀態。 */
  policy: PolicyController;
  data: Dataset;
  /** 首屏總覽（`/overview`，全母體）。null＝還在算。 */
  overview: import("@/data/source").Overview | null;
  overviewError: string | null;
  /** 已取到的封包，鍵是**篩選後的序位**（不是 frame 編號）。缺的鍵＝還沒取。 */
  packetRows: Record<number, RawPacket>;
  packetTotals: Omit<PacketPage, "rows" | "offset">;
  onNeedRows: (first: number, count: number) => void;
  onApplyDisplayFilter: (expr: string) => void;
  onRestrictToSupi: (supi: string | null) => void;
  filterError: string | null;
  /** 目前聚焦訂戶的梯形圖。null＝還沒取到。 */
  callFlow: import("@/data/source").CallFlow | null;
  onRequestCallFlow: (supi: string) => void;
  /** Gm 的 IPsec SA（`/ipsec`，全母體）。null＝還沒取。 */
  ipsec: import("@/data/source").Ipsec | null;
  onRequestIpsec: () => void;
  /** 通話清單（`/calls`，全母體）。null＝還沒取。 */
  calls: import("@/data/source").Calls | null;
  callsError: string | null;
  onRequestCalls: () => void;
  /** 目前打開那一通的梯形圖。null＝還沒取到。 */
  callLadder: import("@/data/source").CallFlow | null;
  /** `full`：完整端到端（H.248／Diameter／ENUM）。預設只有 SIP。 */
  onRequestCallLadder: (handle: string, full: boolean) => void;
  /** Diameter 流程表（`/diameter-flows`，全母體）。null＝還沒取。 */
  diameterFlows: import("@/data/source").DiameterFlows | null;
  diameterFlowsError: string | null;
  onRequestDiameterFlows: () => void;
  /** 目前打開那條 Diameter 流程的梯形圖。null＝還沒取到。 */
  diameterCallFlow: import("@/data/source").CallFlow | null;
  /** 打開那條流程的逐跳明細（表格那份不帶，見 source.ts 的規模說明）。null＝還沒取到。 */
  diameterDetail: import("@/data/source").DiameterFlowRow | null;
  onRequestDiameterCallFlow: (handle: string) => void;
  decodeAs: import("@/data/source").DecodeAsState;
  decodeAsError: string | null;
  decodeAsBusy: boolean;
  onApplyDecodeAs: (
    rules: string[],
    options?: { disabled?: string[]; promote?: string[] },
  ) => void;
  /** 已取到的解碼樹（懶載入）。沒有這一格的鍵＝還沒問過。 */
  treeByFrame?: Record<number, import("@/lib/types").ProtocolNode[] | null>;
  onRequestTree?: (frame: number) => void;
  /** 解碼樹少做了什麼（後端 `/decode` 的 note），原樣往下傳給 Data Mining。 */
  decodeNote?: string | null;
  /** 一個訂戶的 Mermaid 文字（後端產生）。沒有就不顯示「複製 Mermaid」。 */
  onLoadMermaid?: (supi: string) => Promise<string>;
}) {
  const lang = useLang();
  const theme = useTheme();
  const tz = useTzOffset();
  const { sessionIdentities, callFlowEvents, correlationEntries, rawPackets } = data;

  //: 這份檔真的有哪些協定（引擎供應的快篩清單）。**純 Diameter** 的擷取（DRA／HSS 側常見）直接落在
  //: Diameter 流程 —— 那才是這種檔要回答的問題。訂戶梯形圖分頁保留：純 Diameter
  //: 的檔也有訂戶層級的梯形圖；「通話」在沒有 SIP 時停用並說明，而不是隱藏。
  const isPureDiameter = data.protocolFilters.length > 0 && data.protocolFilters.every((p) => p.name === "diameter");
  const hasSip = data.protocolFilters.some((p) => p.name === "sip");
  // 總覽是家。封包清單仍然是資料母體，但它是第三層 —— 從總覽或梯形圖下鑽進去。
  const [mode, setMode] = useState<Mode>(() => (isPureDiameter ? "diameter" : "overview"));
  const [focusedSupi, setFocusedSupi] = useState<string | null>(null);
  const [displayFilter, setDisplayFilter] = useState("");
  const [onlySessionFilter, setOnlySessionFilter] = useState(false);
  const [selectedFrame, setSelectedFrame] = useState<number | null>(null);

  // 「聚焦某人」與「只看此 Session」是**兩個**變數：前者只是高亮，後者才
  // 真的縮小封包母體。所以送到後端的是兩者的合成 —— 只高亮時不縮母體，
  // 使用者才能「鎖定一個人但看周邊雜訊」（驗收清單的雙軌過濾那條）。
  const restrictTo = onlySessionFilter ? focusedSupi : null;
  useEffect(() => {
    onRestrictToSupi(restrictTo);
  }, [restrictTo, onRestrictToSupi]);

  // 切到某個訂戶才去要他的梯形圖 —— 整份擷取檔的訊息可能有幾十萬則。
  useEffect(() => {
    if (mode === "flow" && focusedSupi) onRequestCallFlow(focusedSupi);
  }, [mode, focusedSupi, onRequestCallFlow]);

  //: 封包清單要標出 ESP 屬於誰，所以進 Data Mining 時取一次 SA。
  useEffect(() => {
    if (mode === "mining" && ipsec === null) onRequestIpsec();
  }, [mode, ipsec, onRequestIpsec]);

  //: 通話視圖：進來才取清單；點了一通才取那通的梯形圖。
  const [callHandle, setCallHandle] = useState<string | null>(null);
  useEffect(() => {
    // 總覽的會話抽屜也列通話（2026-09-14），所以總覽一開就取 —— 與通話頁共用同一份快取。
    if (hasSip && (mode === "calls" || mode === "overview") && calls === null && !callsError) onRequestCalls();
  }, [hasSip, mode, calls, callsError, onRequestCalls]);
  //: 打開一通電話時一律從「只有 SIP」開始；完整端到端要使用者自己按。
  const [callFull, setCallFull] = useState(false);
  useEffect(() => {
    if (mode === "calls" && callHandle) onRequestCallLadder(callHandle, callFull);
  }, [mode, callHandle, callFull, onRequestCallLadder]);

  //: Diameter 視圖：進來才取表；點了一條才取那條的梯形圖。
  const [diameterHandle, setDiameterHandle] = useState<string | null>(null);
  useEffect(() => {
    if (mode === "diameter" && diameterFlows === null && !diameterFlowsError) onRequestDiameterFlows();
  }, [mode, diameterFlows, diameterFlowsError, onRequestDiameterFlows]);
  useEffect(() => {
    if (mode === "diameter" && diameterHandle) onRequestDiameterCallFlow(diameterHandle);
  }, [mode, diameterHandle, onRequestDiameterCallFlow]);

  //: 政策與應用視圖：進來才取。
  useEffect(() => {
    if (mode === "policy") policy.ensure();
    if (mode === "apps") policy.ensureApp();
  }, [mode, policy]);

  /**
   * 開另一份擷取檔 —— 回首頁，那裡才有真正的入口（拖放、選檔、貼路徑）。
   *
   * **2026-09-05 之前這顆按鈕是假的**：`setTimeout` 轉 0.9 秒假圈圈，然後打勾
   * 說「重新關聯了 N 個封包」，接著復原。它不上傳、不重新關聯、不送任何請求 ——
   * 從設計沙盒移植進來時留下的空殼，一直沒接上。**畫面宣稱成功而什麼都沒發生**，
   * 是這個專案最在意的那種缺陷，而且使用者完全沒有辦法察覺。
   *
   * 「重新關聯」不在這裡：改解碼規則會整份重跑，那是 Decode As 面板的事。
   * 一顆按鈕做一件說得出名字的事。
   *
   * 語言與 token 要帶著走：前者是使用者剛選的，後者在對外監聽模式下不帶就 403。
   */
  function handleOpenAnotherCapture() {
    const params = new URLSearchParams({ lang: getLang() });
    const token = currentToken();
    if (token) params.set("token", token);
    window.location.href = `/?${params}`;
  }

  function handleCorrelateSession(supi: string, frame: number) {
    setFocusedSupi(supi);
    setSelectedFrame(frame);
    setMode("flow");
  }

  /** 總覽 → 梯形圖：選中那個訂戶、選中那一格。與封包清單的「Correlate」同一條路。 */
  function handleOpenLadder(handle: string, frame: number) {
    handleCorrelateSession(handle, frame);
  }

  function handleBackToDataMining() {
    setMode("mining");
  }

  function handleViewInDataMining(frame: number) {
    // **過濾自癒。** 從梯形圖跳回來的那一格，很可能被目前的過濾條件藏著，
    // 少了這段回程會像沒反應。原本的做法是掃封包陣列判斷「這格還在嗎」，
    // 封包清單視窗化之後掃不到 —— 改成在跳的時候就把條件清掉，不用猜。
    setDisplayFilter("");
    onApplyDisplayFilter("");
    setOnlySessionFilter(false);
    setSelectedFrame(frame);
    setMode("mining");
  }

  return (
    <div className="min-h-screen bg-canvas text-fg">
      <div className="mx-auto max-w-[1400px] space-y-4 p-4 lg:p-6">
        <header className="rounded-lg border border-border bg-surface-1 p-4 shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Activity className="h-5 w-5 text-signal-cyan" />
              <h1 className="text-lg font-semibold tracking-tight text-fg">TelcoLadder</h1>
              <span className="text-xs text-fg-dim font-mono">5G Subscriber Session Correlation &amp; Call Flow Analyzer</span>
            </div>

            {/* 語言切換 —— 預設英文，選擇記在 localStorage，API 也跟著送標頭 */}
            <div className="flex items-center gap-1 text-[11px] text-fg-dim" aria-label={t("Language")}>
              {(["en", "zh_TW"] as const).map((code) => (
                <button
                  key={code}
                  type="button"
                  onClick={() => setLang(code)}
                  className={cn(
                    "rounded px-2 py-1 transition-colors",
                    lang === code ? "bg-surface-hover text-fg font-medium" : "hover:text-fg-muted",
                  )}
                >
                  {code === "en" ? "EN" : "中文"}
                </button>
              ))}
              {/* 主題切換 —— 與首頁共用 storage key（theme.ts），兩個畫面永遠同色系 */}
              <button
                type="button"
                onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
                title={theme === "dark" ? t("Switch to light theme") : t("Switch to dark theme")}
                aria-label={theme === "dark" ? t("Switch to light theme") : t("Switch to dark theme")}
                className="ml-1 rounded border border-border bg-surface-2 p-1.5 text-fg-muted hover:border-signal-cyan hover:text-signal-cyan transition-colors"
              >
                {theme === "dark" ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
              </button>
            </div>

            {/* Top-level mode switch */}
            <div className="flex rounded-lg border border-border bg-surface-2 p-0.5">
              <button
                type="button"
                onClick={() => setMode("overview")}
                className={cn(
                  "flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition-colors",
                  mode === "overview" ? "bg-signal-cyan-bg text-signal-cyan border border-signal-cyan-border shadow-sm" : "text-fg-dim hover:text-fg-muted",
                )}
              >
                <LayoutDashboard className="h-3.5 w-3.5" />
                {t("Overview")}
              </button>
              <button
                type="button"
                onClick={() => setMode("mining")}
                className={cn(
                  "flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition-colors",
                  mode === "mining" ? "bg-signal-cyan-bg text-signal-cyan border border-signal-cyan-border shadow-sm" : "text-fg-dim hover:text-fg-muted",
                )}
              >
                <Binary className="h-3.5 w-3.5" />
                {t("Packets")}
              </button>
              <button
                type="button"
                onClick={() => setMode("flow")}
                className={cn(
                  "flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition-colors",
                  mode === "flow" ? "bg-signal-cyan-bg text-signal-cyan border border-signal-cyan-border shadow-sm" : "text-fg-dim hover:text-fg-muted",
                )}
              >
                <LayoutList className="h-3.5 w-3.5" />
                {t("Call Flows")}
              </button>
              <button
                type="button"
                onClick={() => setMode("calls")}
                disabled={!hasSip}
                title={hasSip ? undefined : t("This capture has no SIP, so there are no calls to list")}
                className={cn(
                  "flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40",
                  mode === "calls" ? "bg-signal-cyan-bg text-signal-cyan border border-signal-cyan-border shadow-sm" : "text-fg-dim hover:text-fg-muted",
                )}
              >
                <PhoneCall className="h-3.5 w-3.5" />
                {t("Calls (VoLTE/VoWiFi)")}
              </button>
              <button
                type="button"
                onClick={() => setMode("policy")}
                className={cn(
                  "flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition-colors",
                  mode === "policy" ? "bg-signal-cyan-bg text-signal-cyan border border-signal-cyan-border shadow-sm" : "text-fg-dim hover:text-fg-muted",
                )}
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                {t("Policy")}
              </button>
              <button
                type="button"
                onClick={() => setMode("apps")}
                className={cn(
                  "flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition-colors",
                  mode === "apps" ? "bg-signal-cyan-bg text-signal-cyan border border-signal-cyan-border shadow-sm" : "text-fg-dim hover:text-fg-muted",
                )}
              >
                <AppWindow className="h-3.5 w-3.5" />
                {t("Applications")}
              </button>
              <button
                type="button"
                onClick={() => setMode("diameter")}
                className={cn(
                  "flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium transition-colors",
                  mode === "diameter" ? "bg-signal-cyan-bg text-signal-cyan border border-signal-cyan-border shadow-sm" : "text-fg-dim hover:text-fg-muted",
                )}
              >
                <Network className="h-3.5 w-3.5" />
                {t("Diameter")}
              </button>
            </div>
          </div>

          {/* 這一排原本還有一個「最近一小時／最近 24 小時」的時間範圍下拉。
              **它也是假的** —— `timeRange` 只被那個 select 自己讀寫，沒有接到任何
              查詢。而它比按鈕更糟：預設顯示「最近一小時」，等於在頁面上宣稱底下
              每個數字只涵蓋那一小時，於是「9 個失敗訊息」會被讀成「這一小時 9 個」。
              引擎確實有時間收窄（CLI 的 --since/--until，`/flows` 也收），但那條路
              只濾工作階段表，接上去會讓那張表與總覽的數字對不起來 —— 用一個新的
              矛盾去換掉一個謊，不划算。要做就是整頁一起收窄，那是另一件事。 */}
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleOpenAnotherCapture}
              className="flex items-center gap-1.5 rounded border border-border bg-surface-2 px-3 py-1 text-xs font-medium text-fg-muted hover:border-signal-cyan hover:text-signal-cyan transition-colors"
            >
              <FolderOpen className="h-3.5 w-3.5" />
              {t("Open another capture")}
            </button>
            <span className="text-xs text-fg-dim">
              {t("One capture per session. This page always covers the whole file.")}
            </span>
          </div>
        </header>

        {mode === "overview" ? (
          <div className="space-y-4">
            {/* 偵測到的會話放在總覽（2026-09-13 從 Data Mining 搬來）：「這份檔裡有誰」
                是第一眼的問題，不該藏在封包清單上面。清單來自全母體，不必等總覽算完。
                「在 Data Mining 過濾」會順便切過去 —— 留在總覽等於按了沒反應。 */}
            {/* 時區（2026-09-14）：通話起訖用哪個時區印。預設 UTC —— 見 `timezone.ts`。 */}
            <label className="flex items-center justify-end gap-2 text-[11px] text-fg-dim" title={t("Call start and end times are shown in this time zone. UTC by default, so a pasted time means the same instant on every machine.")}>
              {t("Time zone")}
              <select
                value={tz}
                onChange={(e) => setTzOffset(Number(e.target.value))}
                className="rounded border border-border bg-surface-2 px-2 py-1 font-mono text-[11px] text-fg-muted focus:border-signal-cyan focus:outline-none"
              >
                {TZ_OFFSETS.map((m) => (
                  <option key={m} value={m}>{formatTzOffset(m)}</option>
                ))}
              </select>
            </label>
            <DiscoveredSessionsPanel
              sessions={data.discoveredSessions}
              calls={hasSip ? (calls?.calls ?? null) : []}
              identities={sessionIdentities}
              baseEpoch={packetRows[0]?.epochMicroseconds ?? 0}
              focusedSupi={focusedSupi}
              onFilterSupi={(supi) => {
                setFocusedSupi(supi);
                setOnlySessionFilter(supi != null);
                setMode("mining");
              }}
              onJumpToSession={(supi) => {
                const frame = data.firstFrameBySupi[supi];
                if (frame !== undefined) handleCorrelateSession(supi, frame);
              }}
            />
            <ExecutiveOverview
              overview={overview}
              error={overviewError}
              onOpenLadder={handleOpenLadder}
              onOpenPacket={handleViewInDataMining}
            />
          </div>
        ) : mode === "calls" ? (
          <CallsView
            calls={calls}
            error={callsError}
            selected={callHandle}
            onSelect={(handle) => {
              setCallHandle(handle);
              setCallFull(false);
            }}
            callFlow={callLadder}
            fullEndToEnd={callFull}
            onToggleFullEndToEnd={() => setCallFull((v) => !v)}
            correlationEntries={correlationEntries}
            rawPackets={rawPackets}
            identities={sessionIdentities}
            selectedFrame={selectedFrame}
            onSelectFrame={setSelectedFrame}
            treeByFrame={treeByFrame}
            onRequestTree={onRequestTree}
            onViewInDataMining={handleViewInDataMining}
          />
        ) : mode === "diameter" ? (
          <DiameterFlowsView
            flows={diameterFlows}
            error={diameterFlowsError}
            selected={diameterHandle}
            onSelect={setDiameterHandle}
            callFlow={diameterCallFlow}
            detail={diameterDetail}
            correlationEntries={correlationEntries}
            rawPackets={rawPackets}
            identities={sessionIdentities}
            selectedFrame={selectedFrame}
            onSelectFrame={setSelectedFrame}
            treeByFrame={treeByFrame}
            onRequestTree={onRequestTree}
            onViewInDataMining={handleViewInDataMining}
          />
        ) : mode === "policy" ? (
          <PolicyView
            policy={policy}
            correlationEntries={correlationEntries}
            rawPackets={rawPackets}
            identities={sessionIdentities}
            selectedFrame={selectedFrame}
            onSelectFrame={setSelectedFrame}
            treeByFrame={treeByFrame}
            onRequestTree={onRequestTree}
            onViewInDataMining={handleViewInDataMining}
          />
        ) : mode === "apps" ? (
          <ApplicationsView
            policy={policy}
            onOpenSession={(id, frame) => {
              policy.open(id);
              setSelectedFrame(frame);
              setMode("policy");
            }}
            onViewInDataMining={handleViewInDataMining}
          />
        ) : mode === "mining" ? (
          <DataMiningView
            firstFrameBySupi={data.firstFrameBySupi}
            identities={sessionIdentities}
            identityKinds={data.identityKinds}
            protocolFilters={data.protocolFilters}
            nfMap={data.nfMap}
            correlationEntries={correlationEntries}
            displayFilter={displayFilter}
            onDisplayFilterChange={setDisplayFilter}
            focusedSupi={focusedSupi}
            onFocusSupi={setFocusedSupi}
            onlySessionFilter={onlySessionFilter}
            onOnlySessionFilterChange={setOnlySessionFilter}
            selectedFrame={selectedFrame}
            onSelectFrame={setSelectedFrame}
            packetRows={packetRows}
            packetTotals={packetTotals}
            onNeedRows={onNeedRows}
            onApplyDisplayFilter={onApplyDisplayFilter}
            filterError={filterError}
            decodeAs={decodeAs}
            decodeAsError={decodeAsError}
            decodeAsBusy={decodeAsBusy}
            onApplyDecodeAs={onApplyDecodeAs}
            treeByFrame={treeByFrame}
            decodeNote={decodeNote}
            onRequestTree={onRequestTree}
            onCorrelateSession={handleCorrelateSession}
            ipsec={ipsec}
            failuresFilter={overview?.failuresDisplayFilter ?? null}
          />
        ) : (
          <SessionAnalysisView
            supi={focusedSupi}
            subscriberLabel={data.discoveredSessions.find((s) => s.supi === focusedSupi)?.label}
            callFlowEvents={callFlow?.events ?? callFlowEvents}
            procedures={callFlow?.procedures ?? []}
            connections={callFlow?.connections ?? []}
            behaviors={callFlow?.behaviors ?? []}
            participants={callFlow?.participants ?? []}
            ladderIsWireView={callFlow?.wire ?? false}
            uncorrelatedDomains={callFlow?.uncorrelatedDomains ?? []}
            correlationEntries={correlationEntries}
            rawPackets={rawPackets}
            identities={sessionIdentities}
            selectedFrame={selectedFrame}
            onSelectFrame={setSelectedFrame}
            treeByFrame={treeByFrame}
            onRequestTree={onRequestTree}
            onBackToDataMining={handleBackToDataMining}
            onViewInDataMining={handleViewInDataMining}
            onLoadMermaid={onLoadMermaid && focusedSupi ? () => onLoadMermaid(focusedSupi) : undefined}
          />
        )}
      </div>
    </div>
  );
}
