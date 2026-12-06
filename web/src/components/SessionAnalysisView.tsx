"use client";

import { t, useLang } from "../i18n";
import { Fragment, useEffect, useMemo, useRef, useState, type MouseEvent as ReactMouseEvent, type PointerEvent as ReactPointerEvent } from "react";
import { Smartphone, RadioTower, ShieldCheck, KeyRound, GitBranch, Router, Boxes, HelpCircle, ExternalLink, ArrowLeft, ZoomIn, ZoomOut, Copy, Download, Settings, type LucideIcon } from "lucide-react";
import { cn } from "@/lib/utils";
import { CATEGORY_LABEL, CATEGORY_ORDER, procedureName } from "@/lib/procedureLabels";
import { CHAIN_STEP_LABEL, INTENT_LABEL, LATENCY_LABEL } from "@/lib/behaviorLabels";
import { isSlow, useKpiThresholds } from "@/lib/kpiThresholds";
import { SettingsModal } from "./SettingsModal";
import { ProtocolTree } from "./ProtocolTree";
import { Pager } from "./PolicyParts";
import type { BehaviorRecord, CallFlowEvent, CorrelationEntry, ProtocolNode, RawPacket, SessionIdentity, TelecomDomain } from "@/lib/types";
import type { CallFlowParticipant, CallFlowProcedure, PolicyChipPage, RadioConnection } from "@/data/source";

/**
 * 泳道**樣式**表。注意這不是泳道清單 —— 清單由資料決定。
 *
 * 移植過來時這是一張封閉的 6 個網元的表，型別是 `NetworkNode` 這個
 * union。真實的 5G 核網不只六個：`nf.py` 的 `PARTICIPANT_ORDER` 有 16 個
 * （SCP／UDM／UDR／PCF／NRF／NSSF／CHF…），而且角色推不出來時參與者
 * 就是一個 IP 位址。
 *
 * 這個落差原本會靜默出錯：`laneX` 對查不到的節點回 `Math.max(i, 0)`，
 * 也就是 **0 號泳道**。於是一則送往 UDM 的訊息會被畫成送往 UE ——
 * 箭頭畫得出來，圖看起來完全合理。
 */
// `hex` 一律是 `var(--lane-*)`（globals.css 深淺各一組值）。**必須經
// style={{...}} 使用** —— SVG 的 presentation attribute（`fill="var(…)"`）
// 不解析 var()，寫在屬性上的症狀是整條泳道變黑而 console 一個字都不說。
const LANE_STYLE: Record<string, { icon: LucideIcon; hex: string; text: string }> = {
  UE: { icon: Smartphone, hex: "var(--lane-ue)", text: "text-signal-cyan" },
  gNB: { icon: RadioTower, hex: "var(--lane-gnb)", text: "text-purple-400" },
  AMF: { icon: ShieldCheck, hex: "var(--lane-amf)", text: "text-signal-mint" },
  AUSF: { icon: KeyRound, hex: "var(--lane-ausf)", text: "text-teal-400" },
  SMF: { icon: GitBranch, hex: "var(--lane-smf)", text: "text-signal-amber" },
  UPF: { icon: Router, hex: "var(--lane-upf)", text: "text-signal-red" },
};

/** 認得出角色但沒配色的網元（SCP／UDM／PCF…）。 */
const KNOWN_FALLBACK = { icon: Boxes, hex: "var(--lane-known)", text: "text-indigo-400" };
/** 連角色都推不出來 —— 泳道標題會是 IP。**長得不一樣是刻意的。** */
const UNKNOWN_FALLBACK = { icon: HelpCircle, hex: "var(--lane-unknown)", text: "text-fg-dim" };

interface Lane {
  id: string;
  label: string;
  /** 這條泳道屬於哪個收合組，而那一組有兩條以上（`CallFlowParticipant.group`）。一條一組時不填。 */
  group?: string;
  /** true＝這條是整組收起來的那一條（`AMF ×11`）；false／未填＝一台主機一條。 */
  collapsed?: boolean;
  /** 副標：主機名（短形）或位址。與 `label` 相同時不畫。 */
  sub?: string;
  /** 滑過泳道標題時的完整說明（完整主機名、或「中繼，轉送多個 Origin-Host」）。 */
  title?: string;
  icon: LucideIcon;
  hex: string;
  text: string;
}

/**
 * 泳道 id → 可安全放進 `url(#…)` 的 SVG id。
 *
 * 角色推不出來時泳道 id 是 IP 位址（`10.0.0.7`）或 IPv6（含冒號）。
 * 直接串進 `url(#arrow-10.0.0.7)` 在部分瀏覽器會解析失敗 —— 而失敗的
 * 樣子是**箭頭尖端不見了**，線還在，看起來像設計如此。
 */
function markerId(laneId: string): string {
  return `arrow-${laneId.replace(/[^A-Za-z0-9_-]/g, "_")}`;
}

/** `mme01.epc.mnc001.mcc001.3gppnetwork.org` → `mme01`；IP 原樣。 */
function shortHost(value: string): string {
  return value.includes(".") && !/^\d+\.\d+\.\d+\.\d+$/.test(value) ? value.split(".")[0] : value;
}

function laneFor(p: CallFlowParticipant): Lane {
  const style = LANE_STYLE[p.id] ?? (p.known ? KNOWN_FALLBACK : UNKNOWN_FALLBACK);
  // 副標只在它帶來新資訊時畫：主機名（Diameter 視圖給的、不含糊的那個），
  // 否則是位址 —— 而位址與標題相同（角色推不出來時標題就是 IP）就不重複。
  // **中繼刻意不冒用主機名**：它轉送別人的 Origin-Host，用過好幾個；顯示位址，
  // 並在 title 講明（`diameterflows.py` 檔頭）。
  let sub: string | undefined;
  let title: string | undefined;
  if (p.host) {
    sub = shortHost(p.host);
    title = p.address && p.address !== p.host ? `${p.host} (${p.address})` : p.host;
  } else if (p.address && p.address !== p.id) {
    sub = p.address;
    title = p.ambiguous ? `${p.address} - relay: forwards several Origin-Hosts unchanged` : p.address;
  }
  return { id: p.id, label: p.id, sub, title, ...style };
}

const DOMAIN_TABS: Array<{ id: TelecomDomain | "ALL"; label: string }> = [
  { id: "ALL", label: "All Domains" },
  { id: "ACCESS_N1_N2", label: "Access & Mobility (N1/N2)" },
  { id: "CORE_SBI", label: "Core Control (SBI N11/N12)" },
  { id: "USER_PLANE_N4_N3", label: "User Plane & Tunnel (N4/N3)" },
  { id: "CORE_DIAMETER", label: "Diameter (S6a/Cx/Gx)" },
  { id: "ACCESS_S1_EPS", label: "Access & Mobility (S1-MME)" },
  { id: "BEARER_S11_S5S8", label: "Bearer (S11/S5-S8)" },
  { id: "IMS_SIP", label: "IMS (SIP Gm/Mw)" },
  { id: "IMS_MEDIA_CONTROL", label: "Media control (H.248)" },
  { id: "IMS_ENUM", label: "ENUM (DNS)" },
  { id: "SGS_CSFB_SMS", label: "SGs (CSFB/SMS)" },
];

//: 一個分頁也收別的 domain。SGs 是 4G 接取流程的 CS 那一半（combined attach／TAU 的位置更新、CSFB 的
//: Paging）—— 讀 S1-MME 的人要在同一頁看到它；它自己也有一頁。
const ALSO_IN_TAB: Partial<Record<TelecomDomain, TelecomDomain[]>> = { ACCESS_S1_EPS: ["SGS_CSFB_SMS"] };

function inTab(tab: TelecomDomain, domain: TelecomDomain | undefined): boolean {
  return domain === tab || (domain !== undefined && (ALSO_IN_TAB[tab] ?? []).includes(domain));
}

//: 程序與類別的畫面標籤在 `@/lib/procedureLabels` —— 總覽也用同一張（2026-09-13）。

//: 世代標籤（`procedures.TAXONOMY` 的 family）。5G／4G／IMS／Diameter 是專有名詞，不翻；
//: 只有 interworking 與 other 走 `t()`。順序就是畫面上組的順序。
//: **沒有「Diameter」這個世代**（2026-09-12 移除）：Diameter 的段要嘛屬於某個場景，
//: 要嘛是 4G 的 HSS 觸發。分類的軸是用戶的場景，不是協定。
const FAMILY_LABEL: Record<string, string> = { "5g": "5G", "4g": "4G", ims: "IMS" };
const FAMILY_ORDER = ["5g", "4g", "interworking", "ims", "other"];

//: 5G 註冊型別（`nas5gs.REGISTRATION_TYPES` 的 slug）→ 短標籤。查無此值原樣顯示。
const REGISTRATION_TYPE_LABEL: Record<string, string> = {
  "initial-registration": "initial",
  "mobility-registration-updating": "mobility update",
  "periodic-registration-updating": "periodic",
  "emergency-registration": "emergency",
  "snpn-onboarding-registration": "SNPN onboarding",
  "disaster-roaming-mobility-registration-updating": "disaster roaming mobility update",
  "disaster-roaming-initial-registration": "disaster roaming initial",
};

//: 同世代、同**類別**的段是一組（2026-09-13 起）。結局與方向收在組裡，不再各自一顆晶片 ——
//: 不收的話面板上晶片一長串，同一個行為因結局或方向不同被拆開，讀的人得自己歸類。
//: **組是視圖，段是事實**：點開仍是逐段晶片，依 kind、方向、觸發與註冊型別分列。
type ProcedureGroup = {
  key: string;
  family: string;
  category: string;
  members: CallFlowProcedure[];
};

//: 組的外框取組裡**最嚴重**的結局 —— 失敗要在沒點進去之前就看得出來，那是這條選擇列的重點。
const OUTCOME_SEVERITY = ["failure", "incomplete", "cancelled", "ended-by-user", "success"];

//: 未選中時的外框色 —— **結局要在沒點進去之前就看得出來**，那是這條
//: 選擇列的重點:一眼掃過去知道哪一段掛了。
const OUTCOME_STYLE: Record<string, string> = {
  success: "border-border bg-surface-2 text-fg-dim hover:border-border-focus hover:text-fg-muted transition-colors",
  failure: "border-signal-red-border bg-signal-red-bg text-signal-red hover:border-signal-red shadow-sm font-semibold transition-colors",
  incomplete: "border-signal-amber-border bg-signal-amber-bg text-signal-amber hover:border-signal-amber font-medium transition-colors",
  // 一方自己結束的通話（忙線、拒接、取消）：不紅、不綠 —— 中性。
  "ended-by-user": "border-border bg-surface-2 text-fg-muted hover:border-border-focus transition-colors",
  // 被取消的換手：有人喊停，不是網路故障 —— 同樣中性。
  cancelled: "border-border bg-surface-2 text-fg-muted hover:border-border-focus transition-colors",
};

//: 結局的符號。**incomplete 用 ⋯ 不用 ✗** —— 「沒等到結局」與「失敗」
//: 是兩件事，混用會把截斷的擷取報成網路故障。
const OUTCOME_MARK: Record<string, string> = {
  success: "✓",
  failure: "✗",
  incomplete: "⋯",
  "ended-by-user": "○",
  cancelled: "⊘",
};

const STATUS_TEXT: Record<CallFlowEvent["status"], string> = {
  SUCCESS: "text-signal-mint font-medium",
  ERROR: "text-signal-red font-semibold",
  INFO: "text-fg-dim",
};

const ERROR_HEX = "var(--ladder-error)";
const ERROR_BG = "var(--ladder-error-bg)";

//: 梯形圖的放大倍率。**只是倍率** —— 2026-09-11 之前 >1 同時把解碼面板擠到下方，
//: 使用者想看清楚箭頭就得失去左圖右表；現在版面由 `wide` 決定（Domain 列右側那顆鈕）。
const ZOOM_LEVELS = [0.6, 0.75, 0.9, 1, 1.15, 1.35, 1.6] as const;

const LANE_GAP = 150;
const LANE_MARGIN = 70;
const ROW_HEIGHT = 50;
const TOP_PAD = 60;
//: 泳道標頭的高度：標題在 y=20／24、副標在 y=33，生命線從 TOP_PAD-20 起。標頭另畫一張
//: `sticky` 的 SVG，捲動長 trace 時網元名稱留在面板頂端；主圖從這個 y 開始裁，兩張疊起來
//: 與原本一張逐像素相同。
const HEADER_H = TOP_PAD - 20;

/**
 * 泳道的 x 座標。**找不到回 null，不回 0 號泳道。**
 *
 * 原本是 `Math.max(i, 0)` —— 查不到就畫在第一條線上。那會讓一則送往
 * 未知網元的訊息看起來是送給 UE 的，而且沒有任何徵兆。呼叫端拿到 null
 * 就不畫那支箭，並在圖上把它算進「未顯示」。
 */
function laneX(lanes: Lane[], id: string): number | null {
  const i = lanes.findIndex((l) => l.id === id);
  return i < 0 ? null : LANE_MARGIN + i * LANE_GAP;
}

/**
 * 箭頭上的字太長時截斷。
 *
 * SBI 的訊息名是完整的 URL，帶查詢字串時很長
 * （`GET /nudm-sdm/v2/imsi-…?dnn=internet&single-nssai=%7B%22sst%22%3A1…`）。
 * 照畫會橫跨整張圖、蓋掉別的箭頭，而且那串百分比編碼沒有人在讀。
 *
 * **保留的是尾巴而不是頭**，當標籤帶 `▸` 時：那個分隔號後面是 NAS 訊息名
 * （`PDU session establishment request`），那才是使用者要找的東西；前面的
 * HTTP 路徑截掉還看得出是哪個服務。完整字串放 `<title>`，滑過去就有。
 */
function shortenLabel(label: string, maxChars: number): string {
  if (label.length <= maxChars) return label;
  const marker = " ▸ ";
  const cut = label.lastIndexOf(marker);
  if (cut > 0) {
    const tail = label.slice(cut + marker.length);
    const room = maxChars - tail.length - marker.length - 1;
    if (room > 8) return `${label.slice(0, room)}…${marker}${tail}`;
    // 尾巴自己就超長 —— 那時保尾巴，前面整段丟掉。
    return `…${marker}${tail.slice(0, Math.max(maxChars - 2, 8))}`;
  }
  return `${label.slice(0, maxChars - 1)}…`;
}

function formatUncaptured(value: string | undefined): string {
  return value ?? "Uncaptured / N/A";
}

// Projection view: Data Mining is the packet母體; this component is what you
// land on after drilling into one user's SUPI, scoped to just their events.
export function SessionAnalysisView({
  supi,
  subscriberLabel,
  callFlowEvents,
  procedures,
  connections = [],
  behaviors = [],
  participants,
  ladderIsWireView,
  uncorrelatedDomains,
  correlationEntries,
  rawPackets,
  identities,
  selectedFrame,
  onSelectFrame,
  treeByFrame,
  onRequestTree,
  onBackToDataMining,
  onViewInDataMining,
  backLabel,
  onLoadMermaid,
  onLoadPolicyRules,
}: {
  supi: string | null;
  /** `supi` 給人看的形式（沒有 SUPI 的訂戶是 `5G-S-TMSI …`）。 */
  subscriberLabel?: string;
  /** 回上一層的按鈕文字。Diameter 視圖把這張圖嵌在流程表底下，回去的地方不是
   *  Data Mining —— 按鈕寫錯地方，使用者會以為自己迷路了。 */
  backLabel?: string;
  callFlowEvents: CallFlowEvent[];
  /** 這個訂戶的程序段（`telcoladder/procedures.py`）。空陣列＝未切段
   *  （範例資料就是空的 —— 切段是引擎對真實訊息序列的判讀）。 */
  procedures: CallFlowProcedure[];
  /** 一次次無線連線（`/callflow` 的 `connections`）。沒有就不顯示「依無線連線」。 */
  connections?: RadioConnection[];
  /** 行為膠囊（`/callflow` 的 `behaviors`）：意圖、結局、時延拆解、失敗的前置鏈。沒有就不顯示卡片與燈號。 */
  behaviors?: BehaviorRecord[];
  /** 這張圖有哪些參與者，**已依 `nf.PARTICIPANT_ORDER` 排好**。
   *  由後端給是刻意的 —— 讓前端自己湊網元順序等於兩邊各維護一份，一定漂移。 */
  participants: CallFlowParticipant[];
  /** true＝照封包路徑畫（SBI 夾帶的 NAS 會顯示成 AMF→SCP→SMF）。
   *  **必須讓使用者看得到**，否則他會以為工具把 NAS 解錯了。 */
  ladderIsWireView: boolean;
  /** 這份擷取檔裡有、但接不到這位訂戶身上的領域。空的 Domain 分頁靠它
   *  分辨「這裡沒有」與「有，但我們接不上這個人」。 */
  uncorrelatedDomains: TelecomDomain[];
  correlationEntries: CorrelationEntry[];
  rawPackets: RawPacket[];
  identities: SessionIdentity[];
  selectedFrame: number | null;
  treeByFrame?: Record<number, ProtocolNode[] | null>;
  onRequestTree?: (frame: number) => void;
  onSelectFrame: (frame: number) => void;
  onBackToDataMining: () => void;
  onViewInDataMining: (frame: number) => void;
  /** 這個訂戶的 Mermaid 文字（後端用 CLI 同一個繪製產生）。沒有就不顯示「複製 Mermaid」。 */
  onLoadMermaid?: () => Promise<string>;
  /** 一則政策訊息的規則標記，一個視窗（`/policy-rules`）。梯形圖列只帶前幾個，其餘一頁一頁取。 */
  onLoadPolicyRules?: (frame: number, offset: number) => Promise<PolicyChipPage>;
}) {
  useLang(); // 換語言時重新渲染 —— t() 讀的是模組層級的狀態
  const [domain, setDomain] = useState<TelecomDomain | "ALL">("ALL");
  //: 選中的程序（`startFrame`，唯一）。null ＝ 全部，也就是切段前的行為。
  const [activeProcedure, setActiveProcedure] = useState<number | null>(null);
  //: 選中的**組**（`ProcedureGroup.key`）。與 `activeProcedure` 互斥：點段清組、點組清段。
  const [activeGroup, setActiveGroup] = useState<string | null>(null);
  //: 展開成逐段晶片的組。預設全部收合 —— 97 顆晶片就是這樣來的。
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(() => new Set());
  const [hover, setHover] = useState<{ frame: number; x: number; y: number } | null>(null);
  //: 梯形圖的放大倍率（見 ZOOM_LEVELS）。
  const [zoom, setZoom] = useState<number>(1);
  //: 版面：全寬（梯形圖吃滿外殼、解碼面板停到下方 —— 多看幾條泳道）或左圖右表
  //: （逐則對照）。與 zoom 脫鉤。
  const [wide, setWide] = useState(false);
  const [activePduSessionId, setActivePduSessionId] = useState<number | null>(null);
  //: 只看失敗與停滯（`slow`＝間隔超過引擎的 SLOW_GAP，1 秒）。這是**視角**不是範圍：
  //: 疊在程序與 Domain 之後。幾百則訊息裡找那兩支紅箭，靠的就是這個。
  const [onlyAnomalies, setOnlyAnomalies] = useState(false);
  //: 梯形圖的可捲面板（下面的 max-h）。跳到選中的事件時捲的是它，不是整頁。
  const ladderBoxRef = useRef<HTMLDivElement>(null);
  //: 按住拖曳平移面板。手勢記在 ref 裡（不重繪）；移動超過 4 px 才算拖曳，而拖曳
  //: 結束的那一下點擊要吃掉（`onClickCapture`），不然放開時會誤選手指下的事件。
  const drag = useRef({ active: false, moved: false, x: 0, y: 0, left: 0, top: 0 });
  const [dragging, setDragging] = useState(false);
  //: 展開成一台一條的網元（組名）。**預設全部收合**：核網網元常在
  //: 好幾個位址上，不收的話泳道數跟著位址數膨脹。只收核網 —— 後端的組已經讓手機與基地台一台一組。
  const [expandedNfs, setExpandedNfs] = useState<Set<string>>(() => new Set());
  //: 程序面板的分組軸：場景類別（既有）或誰開的這一段（無線側／核網）。
  const [panelAxis, setPanelAxis] = useState<"category" | "side" | "connection">("category");
  //: 選中的無線連線（`RadioConnection.index`）。與段、組互斥 —— 選了別的就清掉。
  const [activeConnection, setActiveConnection] = useState<number | null>(null);
  //: ⚙️ KPI 閾值設定面板（`SettingsModal`）。
  const [settingsOpen, setSettingsOpen] = useState(false);
  //: 程序面板「只看失敗與過慢」：只列有問題的段與連線。梯形圖本身不受影響 —— 那是「只看異常」的工作。
  const [onlyProblems, setOnlyProblems] = useState(false);
  //: 使用者設的「過慢」閾值（存在瀏覽器）。後端只給每筆行為要比的數字（`kpi`）。
  const thresholds = useKpiThresholds();
  //: 選了一段時，同一段時間裡**不屬於這段**的訊息要不要淡色顯示。預設不顯示 —— 只聚焦這一次行為。
  const [showInterleaved, setShowInterleaved] = useState(false);
  //: 「複製 Mermaid」的結果提示，**來自剪貼簿寫入的結果**。滑鼠離開按鈕就收回 —— 不用計時器
  //: 收（`tests/test_web_assets.py`：計時器推動的狀態只會讓畫面宣稱做完了）。null＝還沒按。
  const [copyState, setCopyState] = useState<"copied" | "failed" | null>(null);
  //: 剪貼簿被拒時改把文字攤出來讓人自己複製。**瀏覽器拒絕寫剪貼簿是真實情況**：嵌入式瀏覽器
  //: 預設拒絕（實測 `clipboard-write: denied`），`serve --host` 對外監聽時也不是安全環境、根本沒有這個 API。
  //: 那時只回「複製失敗」等於沒給東西。null＝不需要攤出來。
  const [mermaidText, setMermaidText] = useState<string | null>(null);
  const mermaidBoxRef = useRef<HTMLTextAreaElement>(null);

  async function copyMermaid() {
    if (!onLoadMermaid) return;
    let text: string;
    try {
      text = await onLoadMermaid();
    } catch {
      setCopyState("failed");
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      setCopyState("copied");
      setMermaidText(null);
      return;
    } catch {
      // 退一步：舊的 execCommand 在部分拒絕 Clipboard API 的環境仍可用。
      const area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(area);
      setCopyState(ok ? "copied" : "failed");
      // 兩條路都失敗：把文字攤在工具列下面、全選好，按 Cmd/Ctrl+C 就是自己複製。
      setMermaidText(ok ? null : text);
    }
  }

  useEffect(() => {
    // 攤出來的那一刻就全選 —— 使用者只剩按複製鍵這一步。
    if (mermaidText !== null) mermaidBoxRef.current?.select();
  }, [mermaidText]);

  /** 匯出畫面上的梯形圖。顏色是 CSS 變數（`style={{…}}`），離開頁面就解不出來 ——
   *  所以逐元素把算好的顏色與字型寫回屬性，匯出的檔在任何檢視器裡都長得一樣。 */
  function exportSvg() {
    const svgs = Array.from(ladderBoxRef.current?.querySelectorAll("svg") ?? []);
    const source = svgs.sort((a, b) => b.querySelectorAll("*").length - a.querySelectorAll("*").length)[0];
    if (!source) return;
    const clone = source.cloneNode(true) as SVGSVGElement;
    const from = [source, ...Array.from(source.querySelectorAll("*"))];
    const to = [clone, ...Array.from(clone.querySelectorAll("*"))];
    from.forEach((el, i) => {
      const cs = getComputedStyle(el);
      const target = to[i] as SVGElement;
      for (const prop of ["fill", "stroke", "stroke-width", "stroke-dasharray", "opacity", "font-size", "font-family", "font-weight"]) {
        const value = cs.getPropertyValue(prop);
        if (value) target.setAttribute(prop, value);
      }
      target.removeAttribute("style");
    });
    clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
    const blob = new Blob([new XMLSerializer().serializeToString(clone)], { type: "image/svg+xml" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `ladder-${(subscriberLabel ?? supi ?? "flow").replace(/[^\w.-]+/g, "_")}.svg`;
    a.click();
    URL.revokeObjectURL(url);
  }
  const onLadderPointerDown = (e: ReactPointerEvent<HTMLDivElement>) => {
    const box = ladderBoxRef.current;
    if (e.button !== 0 || !box) return;
    drag.current = { active: true, moved: false, x: e.clientX, y: e.clientY, left: box.scrollLeft, top: box.scrollTop };
    // **這裡不抓指標。** 按下就 `setPointerCapture` 的話，放開時的 click 會被瀏覽器改送到
    // 這個容器（Pointer Events：click 的目標是 pointerdown 與 pointerup 目標的共同祖先，
    // 而被抓住時 pointerup 的目標就是抓的人）—— 箭頭上的 onClick 永遠收不到，點事件
    // 選不到、右邊的解碼面板停在第一格。等真的拖超過門檻才抓（下面的 move）。
    setDragging(true);
  };
  const onLadderPointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    const d = drag.current;
    const box = ladderBoxRef.current;
    if (!d.active || !box) return;
    const dx = e.clientX - d.x;
    const dy = e.clientY - d.y;
    if (!d.moved && Math.abs(dx) + Math.abs(dy) < 4) return;
    if (!d.moved) {
      try {
        box.setPointerCapture(e.pointerId); // 拖出面板也繼續平移
      } catch {
        // 合成的指標事件沒有真的指標可抓 —— 拖曳照樣做，只是離開面板就停。
      }
    }
    d.moved = true;
    box.scrollLeft = d.left - dx;
    box.scrollTop = d.top - dy;
  };
  const onLadderPointerUp = (e: ReactPointerEvent<HTMLDivElement>) => {
    const box = ladderBoxRef.current;
    if (box?.hasPointerCapture(e.pointerId)) box.releasePointerCapture(e.pointerId);
    drag.current.active = false;
    setDragging(false);
  };
  const onLadderClickCapture = (e: ReactMouseEvent<HTMLDivElement>) => {
    if (drag.current.moved) {
      e.stopPropagation();
      e.preventDefault();
      drag.current.moved = false;
    }
  };

  const identity = supi ? identities.find((i) => i.supi === supi) : undefined;
  const isMidStream = identity?.captureStatus === "mid-stream";

  const supiEvents = useMemo(() => (supi ? callFlowEvents.filter((e) => e.supi === supi) : []), [callFlowEvents, supi]);

  //: 這個訂戶的事件實際落在哪些 Domain。
  //
  //: **拿它來決定顯示哪些分頁鈕** —— 2026-08-24 起有七個 domain，而任何一份
  //: 擷取檔通常只用到兩三個。算的是 `supiEvents`（這位訂戶的全部）而不是
  //: `filteredEvents`：後者已經被 Domain 過濾過，**用它會讓分頁按到自己消失**。
  const presentDomains = useMemo(
    () => new Set(supiEvents.map((e) => e.domain).filter(Boolean)),
    [supiEvents],
  );

  //: 行為膠囊依開始格號查（後端 `behavior.py` 一段一筆）。慢不慢在這裡依使用者設的閾值判。
  const recordByStart = useMemo(() => new Map(behaviors.map((r) => [r.startFrame, r])), [behaviors]);
  const recordSlow = (r: BehaviorRecord | null | undefined) => Boolean(r && isSlow(r.kpi, thresholds));
  const procedureIsProblem = (p: CallFlowProcedure) => p.outcome === "failure" || recordSlow(recordByStart.get(p.startFrame));
  const visibleProcedures = onlyProblems ? procedures.filter(procedureIsProblem) : procedures;
  const intentName = (r: BehaviorRecord) => t(INTENT_LABEL[r.intentLabel] ?? r.intentLabel);
  //: 膠囊燈號：失敗紅；過慢、未完成、被取消黃；成功綠；沒有任何行為灰。
  const lamp = (outcome: string | null | undefined, slow: boolean) =>
    outcome === "failure" ? "🔴" : slow || outcome === "incomplete" || outcome === "cancelled" ? "🟡" : outcome ? "🟢" : "⚪";

  //: 選中的那一段。`startFrame` 當識別碼 —— 一個訂戶不可能有兩段同時開始。
  const current = useMemo(
    () => procedures.find((p) => p.startFrame === activeProcedure) ?? null,
    [procedures, activeProcedure],
  );

  const groups = useMemo<ProcedureGroup[]>(() => {
    const byKey = new Map<string, ProcedureGroup>();
    for (const p of visibleProcedures) {
      const key = `${p.family}|${p.category}`;
      const found = byKey.get(key);
      if (found) found.members.push(p);
      else byKey.set(key, { key, family: p.family, category: p.category, members: [p] });
    }
    const rank = (order: string[], value: string) => {
      const i = order.indexOf(value);
      return i < 0 ? order.length : i;
    };
    const hasFailure = (g: ProcedureGroup) => Number(g.members.some((p) => p.outcome === "failure"));
    // 世代 → 有失敗的優先 → 類別的固定順序 → 先發生的在前。類別順序固定，讀的人記得住位置。
    return [...byKey.values()].sort(
      (a, b) =>
        rank(FAMILY_ORDER, a.family) - rank(FAMILY_ORDER, b.family)
        || hasFailure(b) - hasFailure(a)
        || rank(CATEGORY_ORDER, a.category) - rank(CATEGORY_ORDER, b.category)
        || a.members[0].startFrame - b.members[0].startFrame,
    );
  }, [visibleProcedures]);
  //: 看推導出來的 `currentGroup`（與 `current` 同一個理由：換訂戶時 key 可能不在新的組裡）。
  const currentGroup = useMemo(() => groups.find((g) => g.key === activeGroup) ?? null, [groups, activeGroup]);
  const durationText = (s: number) => (s < 1 ? `${Math.round(s * 1000)}ms` : `${s.toFixed(2)}s`);
  const segmentChip = (p: CallFlowProcedure) => (
    <button
      key={p.startFrame}
      type="button"
      onClick={() => {
        setActiveProcedure(p.startFrame);
        setActiveGroup(null);
      }}
      title={
        // 完整資訊放 title —— 按鈕上只留一眼看得懂的部分。
        [
          `frame ${p.startFrame}–${p.endFrame}`,
          t("{n} messages", { n: p.messages }),
          p.failures ? t("{n} failed", { n: p.failures }) : null,
          p.cause ? `cause：${p.cause}` : null,
          p.firstFailure ? t("first failure: {cause}", { cause: p.firstFailure }) : null,
          p.note || null,
        ].filter(Boolean).join("\n")
      }
      className={cn(
        "rounded border px-2 py-1 text-[11px] font-medium transition-colors",
        current?.startFrame === p.startFrame
          ? "border-signal-cyan-border bg-signal-cyan-bg text-signal-cyan shadow-sm"
          : OUTCOME_STYLE[p.outcome],
      )}
    >
      <span>{procedureName(p)}</span>
      {p.pduSessionId && <span className="ml-1 opacity-70">#{p.pduSessionId}</span>}
      {p.dnn && <span className="ml-1 opacity-70">({p.dnn})</span>}
      <span className="ml-1.5 opacity-70">{OUTCOME_MARK[p.outcome]}</span>
      {/* 失敗的 cause 直接寫在晶片上（2026-09-14）—— 不必滑過去才看得到。太長就截斷，全文仍在 title。 */}
      {p.outcome === "failure" && p.cause && (
        <span className="ml-1 inline-block max-w-[16rem] truncate align-bottom">{p.cause}</span>
      )}
      <span className="ml-1 tabular-nums opacity-60">{durationText(p.durationS)}</span>
      {recordSlow(recordByStart.get(p.startFrame)) && <span className="ml-1 font-semibold text-signal-amber">{t("SLOW")}</span>}
    </button>
  );
  const familyLabel = (family: string) =>
    FAMILY_LABEL[family] ?? (family === "interworking" ? t("4G/5G interworking") : family === "other" ? t("Other") : family);

  //: **一則訊息屬於哪一段看成員，不看格號範圍**（2026-09-15）。同一段時間裡同一個訂戶的其他訊息
  //: （另一個 PDU session、Diameter、交錯的程序）落在範圍內，照範圍過濾就混進來 —— 讀的人以為
  //: 「選了還是全部展開」。後端沒給成員（舊後端）才退回範圍。
  const inRange = (e: CallFlowEvent, p: CallFlowProcedure) => e.frameNumber >= p.startFrame && e.frameNumber <= p.endFrame;
  const belongs = (e: CallFlowEvent, p: CallFlowProcedure) =>
    e.procedureStart !== undefined ? e.procedureStart === p.startFrame : inRange(e, p);
  const currentConnection = connections.find((c) => c.index === activeConnection) ?? null;
  const connectionSlow = (c: RadioConnection) => behaviors.some((r) => r.connection === c.index && recordSlow(r));
  const visibleConnections = onlyProblems ? connections.filter((c) => c.outcome === "failure" || connectionSlow(c)) : connections;

  //: **子分類：同一種行為意圖收成一顆晶片**。不收的話「依觸發側」與「依無線連線」
  //: 會排出一長串一模一樣的晶片，讀的人要自己一顆顆看哪個有問題。收起來之後，
  //: **有問題的那一組預設就是展開的** —— 摺疊是為了讓失敗與過慢跳出來，不是把它們一起藏起來。
  const intentOf = (p: CallFlowProcedure) => recordByStart.get(p.startFrame)?.intentLabel ?? p.kind;
  const intentText = (intent: string, fallbackKind: string) =>
    INTENT_LABEL[intent] ? t(INTENT_LABEL[intent]) : procedureName({ kind: fallbackKind });
  const groupByKey = <T,>(items: T[], key: (x: T) => string): [string, T[]][] => {
    const map = new Map<string, T[]>();
    for (const item of items) map.set(key(item), [...(map.get(key(item)) ?? []), item]);
    return [...map.entries()];
  };
  //: 展開狀態是**相對於預設**的：有問題的組預設展開，點一下收起；沒問題的組預設收起，點一下展開。
  //: 存「被點過的組」而不是「展開的組」—— 否則閾值一改，原本自動展開的組會停在使用者沒選過的狀態。
  const toggleGroup = (key: string) =>
    setExpandedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  const isExpanded = (key: string, auto: boolean) => auto !== expandedGroups.has(key);
  //: 子分類的晶片：意圖 · 幾次 · 結局分布 · 過慢幾次。**點它只管展開收合** —— 選哪一段仍然是點裡面那一顆，
  //: 兩件事混在同一顆按鈕上會讓「我只是想看看」變成「我改了畫面範圍」。
  const subGroupChip = (key: string, label: string, list: CallFlowProcedure[], problem: boolean) => {
    const counts = OUTCOME_SEVERITY
      .map((o) => [o, list.filter((p) => p.outcome === o).length] as const)
      .filter(([, n]) => n > 0);
    const slow = list.filter((p) => recordSlow(recordByStart.get(p.startFrame))).length;
    return (
      <button
        key={key}
        type="button"
        onClick={() => toggleGroup(key)}
        title={t("{n} segment(s) in this group", { n: list.length })}
        className={cn("rounded border px-2 py-1 text-[11px] font-medium transition-colors", OUTCOME_STYLE[counts[0][0]])}
      >
        <span>{label}</span>
        <span className="ml-1 tabular-nums opacity-70">×{list.length}</span>
        {counts.map(([o, n]) => (
          <span key={o} className="ml-1.5 tabular-nums opacity-70">{OUTCOME_MARK[o]}{n}</span>
        ))}
        {slow > 0 && <span className="ml-1 font-semibold text-signal-amber">{t("SLOW")} {slow}</span>}
        <span className="ml-1 opacity-60">{isExpanded(key, problem) ? "▾" : "▸"}</span>
      </button>
    );
  };
  //: 一次連線的膠囊：[燈號] #n 意圖 · 結果或 cause · 耗時。意圖是這次連線第一筆行為的；結果取最嚴重的。
  const connectionChip = (c: RadioConnection) => (
    <button
      key={c.index}
      type="button"
      onClick={() => {
        setActiveProcedure(null);
        setActiveGroup(null);
        setActiveConnection(c.index);
      }}
      title={t("Frames {a}–{b}. From the InitialUEMessage the base station sent to the release completion.", { a: c.startFrame, b: c.endFrame })}
      className={cn(
        "rounded border px-2 py-1 text-[11px] font-medium transition-colors",
        currentConnection?.index === c.index
          ? "border-signal-cyan-border bg-signal-cyan-bg text-signal-cyan shadow-sm"
          : "border-border bg-surface-2 text-fg-muted hover:border-border-focus",
      )}
    >
      {behaviors.length > 0 && <span className="mr-1">{lamp(c.outcome, connectionSlow(c))}</span>}
      <span className="tabular-nums">#{c.index}</span>
      <span className="mx-1 opacity-40">·</span>
      <span>
        {c.intentLabel
          ? t(INTENT_LABEL[c.intentLabel] ?? c.intentLabel)
          : c.kinds.length > 0 ? c.kinds.map((k) => procedureName({ kind: k })).join("、") : t("no procedure")}
      </span>
      {c.outcome === "failure" && c.cause ? (
        <span className="ml-1 inline-block max-w-[14rem] truncate align-bottom text-signal-red">{c.cause}</span>
      ) : c.outcome ? (
        <span className="ml-1 opacity-70">{t(c.outcome)}</span>
      ) : null}
      {behaviors.length > 0 && <span className="ml-1 tabular-nums opacity-60">{durationText(c.durationS)}</span>}
      {connectionSlow(c) && <span className="ml-1 font-semibold text-signal-amber">{t("SLOW")}</span>}
      <span className="ml-1.5 tabular-nums opacity-60">{t("{n} msgs", { n: c.messages })}</span>
      {!c.released && <span className="ml-1 text-signal-amber">{t("no release seen")}</span>}
    </button>
  );
  useEffect(() => {
    if (activeProcedure !== null || activeGroup !== null) setActiveConnection(null);
  }, [activeProcedure, activeGroup]);
  const scoped = (events: CallFlowEvent[]) => {
    // **一次無線連線**：只看這一次連線自己的訊息（後端依邊界標好的 `connection`）。
    if (currentConnection) return events.filter((e) => e.connection === currentConnection.index);
    const picked = current ? [current] : currentGroup ? currentGroup.members : null;
    if (!picked) return events;
    return events.filter((e) => picked.some((p) => (showInterleaved ? inRange(e, p) : belongs(e, p))));
  };
  //: 範圍裡有、但不屬於選中那幾段的訊息數 —— 隱藏了要講出來。
  const interleavedCount = useMemo(() => {
    const picked = current ? [current] : currentGroup ? currentGroup.members : null;
    if (!picked) return 0;
    return supiEvents.filter((e) => picked.some((p) => inRange(e, p)) && !picked.some((p) => belongs(e, p))).length;
  }, [supiEvents, current, currentGroup]);

  const filteredEvents = useMemo(() => {
    // **程序先於 Domain。** 選了程序就是「只看這一段」，Domain 是那一段
    // 之內的再過濾 —— 反過來（Domain 先）在畫面上是同一個結果，但語意
    // 不同:程序是範圍，Domain 是視角。
    let events = scoped(supiEvents);
    events = domain === "ALL" ? events : events.filter((e) => inTab(domain, e.domain));
    return onlyAnomalies ? events.filter((e) => e.status === "ERROR" || e.slow) : events;
  }, [supiEvents, domain, current, currentGroup, onlyAnomalies, showInterleaved, currentConnection]);

  //: 開關藏掉了幾則 —— 要講，不然圖上的空白像「這段沒有訊息」。
  const hiddenByAnomalyFilter = useMemo(() => {
    if (!onlyAnomalies) return 0;
    let events = scoped(supiEvents);
    if (domain !== "ALL") events = events.filter((e) => inTab(domain, e.domain));
    return events.length - filteredEvents.length;
  }, [onlyAnomalies, supiEvents, current, currentGroup, domain, filteredEvents, showInterleaved, currentConnection]);

  // 泳道 = 這批事件實際碰到的參與者，順序沿用後端排好的。
  // **切 Domain 時泳道會動態增減**，因為 filteredEvents 變了。
  //: 收合：同組的參與者畫成一條，排在那一組**第一個成員**原本的位置 —— 參與者順序是後端依
  //: `nf.PARTICIPANT_ORDER` 排好的，收合只併不排。事件順序完全不動（`filteredEvents` 不經過這裡）。
  const groupMembers = useMemo(() => {
    const m = new Map<string, CallFlowParticipant[]>();
    for (const p of participants) {
      const g = p.group ?? p.id;
      m.set(g, [...(m.get(g) ?? []), p]);
    }
    return m;
  }, [participants]);
  const collapsibleGroups = useMemo(
    () => [...groupMembers.entries()].filter(([, members]) => members.length > 1).map(([g]) => g),
    [groupMembers],
  );
  const { allLanes, nodeToLane } = useMemo(() => {
    const lanes: Lane[] = [];
    const map = new Map<string, string>();
    const byGroup = new Map<string, Lane>();
    for (const p of participants) {
      const g = p.group ?? p.id;
      const members = groupMembers.get(g) ?? [p];
      if (members.length < 2 || expandedNfs.has(g)) {
        const lane: Lane = { ...laneFor(p), ...(members.length > 1 ? { group: g } : {}) };
        lanes.push(lane);
        map.set(p.id, lane.id);
        continue;
      }
      let lane = byGroup.get(g);
      if (!lane) {
        const base = laneFor(p);
        const style = LANE_STYLE[g];
        lane = {
          ...base,
          ...(style ?? {}),
          id: `nf:${g}`,
          label: `${g} ×${members.length}`,
          sub: undefined,
          title: members.map((m) => m.address ?? m.id).join(", "),
          group: g,
          collapsed: true,
        };
        byGroup.set(g, lane);
        lanes.push(lane);
      }
      map.set(p.id, lane.id);
    }
    return { allLanes: lanes, nodeToLane: map };
  }, [participants, groupMembers, expandedNfs]);
  //: 事件的 from/to 是一台主機一條的泳道 id；畫的時候換成它目前所在的那一條。
  const laneOf = (node: string) => nodeToLane.get(node) ?? node;
  const toggleNf = (group: string) =>
    setExpandedNfs((prev) => {
      const next = new Set(prev);
      if (next.has(group)) next.delete(group);
      else next.add(group);
      return next;
    });
  const activeLanes = useMemo(() => {
    if (filteredEvents.length === 0) return allLanes;
    const ids = new Set<string>();
    filteredEvents.forEach((e) => {
      ids.add(nodeToLane.get(e.fromNode) ?? e.fromNode);
      ids.add(nodeToLane.get(e.toNode) ?? e.toNode);
    });
    return allLanes.filter((l) => ids.has(l.id));
  }, [filteredEvents, allLanes, nodeToLane]);

  // 兩端有一邊排不進泳道的事件。理論上不該發生（泳道就是從事件推出來的），
  // 但**如果發生了要說出來**而不是把箭頭畫到第一條線上。
  const undrawable = filteredEvents.filter(
    (e) => laneX(activeLanes, laneOf(e.fromNode)) === null || laneX(activeLanes, laneOf(e.toNode)) === null,
  ).length;

  const selectedEvent = filteredEvents.find((e) => e.frameNumber === selectedFrame) ?? filteredEvents[0] ?? null;

  //: 右側兩張卡（前置鏈、時延拆解）看哪一筆行為：選了段就是那一段；選了連線就是那次連線裡第一筆失敗或過慢的；
  //: 否則是選中事件所屬、失敗或過慢（或帶換手／通話時延）的那一筆。都沒有就不顯示 —— 不挑一筆看起來像樣的。
  const focusRecord: BehaviorRecord | null = (() => {
    if (current) return recordByStart.get(current.startFrame) ?? null;
    const frame = selectedEvent?.frameNumber ?? null;
    const pool = currentConnection
      ? behaviors.filter((r) => r.connection === currentConnection.index)
      : frame === null ? [] : behaviors.filter((r) => r.memberFrames.includes(frame));
    return pool.find((r) => r.outcome === "failure") ?? pool.find((r) => recordSlow(r))
      ?? (currentConnection ? null : pool.find((r) => Object.keys(r.latencyBreakdown).some((k) => k !== "registration_s")) ?? null);
  })();
  const focusLatency = focusRecord ? Object.entries(focusRecord.latencyBreakdown) : [];
  const focusLimit = focusRecord?.kpi ? (thresholds as unknown as Record<string, number>)[focusRecord.kpi.threshold] : undefined;
  const selectedPacket = selectedEvent ? rawPackets.find((p) => p.frameNumber === selectedEvent.frameNumber) ?? null : null;

  // 解碼樹優先用資料自帶的（mock 有），沒有才看懶載入結果。**依事件的 frame 編號要，
  // 不等 `selectedPacket`** —— 後者來自封包清單的載入視窗，一份上千則事件的 trace 捲到
  // 後段時，那些格根本不在視窗裡，樹就永遠不會被要。Data Mining 修過同一件事。
  const selectedFrameNumber = selectedEvent?.frameNumber ?? null;
  const selectedTree =
    selectedPacket?.decodeTree ??
    (selectedFrameNumber !== null ? (treeByFrame?.[selectedFrameNumber] ?? undefined) : undefined);

  useEffect(() => {
    if (selectedFrameNumber !== null && !selectedPacket?.decodeTree) onRequestTree?.(selectedFrameNumber);
  }, [selectedFrameNumber, selectedPacket, onRequestTree]);

  // **選中的事件要在面板裡看得到。** 梯形圖是視窗大小的可捲面板，而總覽的
  // 「跳到失敗那一則」與封包清單的點選都只改 `selectedFrame` —— 上千則事件的
  // trace 有好幾萬 px 高，不捲過去等於沒跳。`inline: "nearest"`
  // 順便把橫向捲到那支箭頭；選中的事件不在目前的篩選裡就沒有列，什麼都不做。
  useEffect(() => {
    if (selectedFrame === null) return;
    const row = ladderBoxRef.current?.querySelector<SVGGElement>(`g[data-frame="${selectedFrame}"]`);
    row?.scrollIntoView({ block: "center", inline: "nearest", behavior: "smooth" });
  }, [selectedFrame, filteredEvents]);
  const hoveredPacket = hover ? rawPackets.find((p) => p.frameNumber === hover.frame) ?? null : null;

  const rowOffset = isMidStream ? 1 : 0;
  // 下限是為了泳道少的時候版面不要縮成一小條；**不是**為了把圖撐滿面板
  // （那正是原本 `width="100%"` 造成放大的原因）。
  const width = Math.max(
    720,
    LANE_MARGIN * 2 + Math.max(activeLanes.length - 1, 1) * LANE_GAP,
  );
  const height = TOP_PAD + Math.max(filteredEvents.length + rowOffset, 1) * ROW_HEIGHT + 20;

  //: 全寬時解碼面板讓位到最下方。以前由 `zoom > 1` 推導，現在是使用者的選擇。
  const expanded = wide;

  const sessionEntries = supi ? correlationEntries.filter((e) => e.supi === supi) : [];
  const activeSession = sessionEntries.find((e) => e.pduSessionId === activePduSessionId) ?? sessionEntries[0];

  const backButton = (
    <button
      type="button"
      onClick={onBackToDataMining}
      className="flex items-center gap-1.5 rounded border border-border bg-surface-2 px-2.5 py-1.5 text-xs font-medium text-fg-muted hover:border-signal-cyan hover:text-signal-cyan transition-colors"
    >
      <ArrowLeft className="h-3.5 w-3.5" />
      {backLabel ?? t("Back to Data Mining (all packets)")}
    </button>
  );

  if (!supi || supiEvents.length === 0) {
    return (
      <div className="space-y-4">
        <div className="flex items-center justify-between">{backButton}</div>
        <div className="rounded-lg border border-border bg-surface-1 p-10 text-center">
          <p className="text-sm text-fg-dim">{t("No subscriber selected yet.")}</p>
          <p className="mt-1 text-xs text-fg-dim">{t("Click \"Correlate\" on a row in the Data Mining packet list, or pick one of the discovered sessions.")}</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {settingsOpen && <SettingsModal onClose={() => setSettingsOpen(false)} />}
      <div className="flex flex-wrap items-center justify-between gap-2">
        {backButton}
        <span className="font-mono text-xs text-fg-dim">
          {t("Analysing: ")}<span className="text-fg font-medium">{subscriberLabel ?? supi}</span>
          {isMidStream && <span className="ml-2 rounded-full border border-signal-amber-border bg-signal-amber-bg px-2 py-0.5 text-[11px] text-signal-amber">Mid-stream</span>}
        </span>
      </div>

      <div className={expanded ? "space-y-4" : "grid grid-cols-1 gap-4 xl:grid-cols-5"}>
        <section className={cn("rounded-lg border border-border bg-surface-1 p-4", !expanded && "xl:col-span-3")}>
          <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-fg">
              {t("Call Flow Ladder Diagram")}
              {/* 寬到要橫向捲的時候，使用者得知道右邊還有東西。 */}
              {filteredEvents.length > 0 && (
                <span className="ml-2 font-mono text-[11px] font-normal text-fg-dim">
                  {t("{n} lanes · {m} events", { n: String(activeLanes.length), m: String(filteredEvents.length) })}
                </span>
              )}
            </h2>
            <div className="flex items-center gap-1">
              <button
                type="button"
                title={t("Zoom out")}
                aria-label={t("Zoom out")}
                disabled={zoom <= ZOOM_LEVELS[0]}
                onClick={() => setZoom((z) => ZOOM_LEVELS[Math.max(ZOOM_LEVELS.indexOf(z as (typeof ZOOM_LEVELS)[number]) - 1, 0)])}
                className="rounded border border-border bg-surface-2 p-1 text-fg-muted hover:border-signal-cyan hover:text-signal-cyan disabled:opacity-40 transition-colors"
              >
                <ZoomOut className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                title={t("Reset zoom")}
                onClick={() => setZoom(1)}
                className="min-w-[3.5rem] rounded border border-border bg-surface-2 px-2 py-1 text-[11px] font-medium tabular-nums text-fg-muted hover:border-signal-cyan hover:text-signal-cyan transition-colors"
              >
                {Math.round(zoom * 100)}%
              </button>
              <button
                type="button"
                title={t("Zoom in")}
                aria-label={t("Zoom in")}
                disabled={zoom >= ZOOM_LEVELS[ZOOM_LEVELS.length - 1]}
                onClick={() => setZoom((z) => ZOOM_LEVELS[Math.min(ZOOM_LEVELS.indexOf(z as (typeof ZOOM_LEVELS)[number]) + 1, ZOOM_LEVELS.length - 1)])}
                className="rounded border border-border bg-surface-2 p-1 text-fg-muted hover:border-signal-cyan hover:text-signal-cyan disabled:opacity-40 transition-colors"
              >
                <ZoomIn className="h-3.5 w-3.5" />
              </button>
              {onLoadMermaid && (
                <button
                  type="button"
                  onClick={() => void copyMermaid()}
                  onMouseLeave={() => setCopyState(null)}
                  title={t("Same text as telcoladder analyze -o flow.mmd for this subscriber")}
                  className="ml-1 inline-flex items-center gap-1 rounded border border-border bg-surface-2 px-2 py-1 text-[11px] font-medium text-fg-muted hover:border-signal-cyan hover:text-signal-cyan transition-colors"
                >
                  <Copy className="h-3.5 w-3.5" />
                  {copyState === "copied" ? t("Copied!") : copyState === "failed" ? t("Copy failed") : t("Copy Mermaid")}
                </button>
              )}
              <button
                type="button"
                onClick={exportSvg}
                title={t("Download the ladder as it is drawn now")}
                className="inline-flex items-center gap-1 rounded border border-border bg-surface-2 px-2 py-1 text-[11px] font-medium text-fg-muted hover:border-signal-cyan hover:text-signal-cyan transition-colors"
              >
                <Download className="h-3.5 w-3.5" />
                {t("Export SVG")}
              </button>
              <button
                type="button"
                onClick={() => setSettingsOpen(true)}
                title={t("KPI thresholds")}
                aria-label={t("KPI thresholds")}
                className="rounded border border-border bg-surface-2 p-1 text-fg-muted hover:border-signal-cyan hover:text-signal-cyan transition-colors"
              >
                <Settings className="h-3.5 w-3.5" />
              </button>
              {collapsibleGroups.length > 0 && (
                <button
                  type="button"
                  onClick={() => setExpandedNfs(expandedNfs.size > 0 ? new Set() : new Set(collapsibleGroups))}
                  title={t("Network functions on several addresses are drawn as one lane; click a lane name to show its addresses")}
                  className="inline-flex items-center gap-1 rounded border border-border bg-surface-2 px-2 py-1 text-[11px] font-medium text-fg-muted hover:border-signal-cyan hover:text-signal-cyan transition-colors"
                >
                  {expandedNfs.size > 0 ? t("Collapse network functions") : t("Expand all network functions")}
                </button>
              )}
              <span className="ml-1 hidden text-[11px] text-fg-dim lg:inline">
                {expanded ? (
                  t("Inspector docked below")
                ) : (
                  <>
                    <span className="hidden xl:inline">{t("Inspector follows at the side")}</span>
                    {/* 格線在 xl（1280 px）以下塌成單欄，檢查器排在整張圖之後 —— 要講。
                        1200 px 的視窗：檢查器在整張圖下面，畫面上沒有任何一句話。 */}
                    <span className="xl:hidden">{t("Inspector is below the ladder (window narrower than 1280 px)")}</span>
                  </>
                )}
              </span>
            </div>
          </div>
          {mermaidText !== null && (
            <div className="mb-2 rounded border border-signal-amber-border bg-signal-amber-bg p-2">
              <div className="mb-1 flex items-center justify-between gap-2 text-[11px] text-signal-amber-fg">
                <span>{t("This browser refused clipboard access. The Mermaid text is selected below - press Cmd/Ctrl+C.")}</span>
                <button type="button" onClick={() => setMermaidText(null)} className="rounded px-1.5 text-fg-dim hover:text-fg">
                  {t("Close")}
                </button>
              </div>
              <textarea
                ref={mermaidBoxRef}
                readOnly
                value={mermaidText}
                className="h-40 w-full resize-y rounded border border-border bg-surface-1 p-2 font-mono text-[11px] text-fg"
              />
            </div>
          )}

          {/* **模式必須講出來。** wire 模式下 SBI 夾帶的 NAS 會畫成
              AMF→SCP→SMF（那是它實際走的路），不知道模式的人會以為工具
              把 NAS 解錯了。 */}
          <p className="mb-3 text-[11px] text-fg-dim">
            {ladderIsWireView
              ? t("Drawn along the actual packet path - NAS carried over SBI appears between AMF↔SCP↔SMF, not UE↔AMF. For the protocol-semantic view, open with --flow.")
              : t("Drawn by protocol semantics - NAS appears UE↔AMF, the gNB is treated as a transparent relay.")}
          </p>

          {undrawable > 0 && (
            // 理論上不該發生（泳道就是從事件推出來的）。發生了要說，
            // 不要讓那幾支箭默默不見。
            <p className="mb-3 rounded border border-signal-amber-border bg-signal-amber-bg px-2 py-1 text-[11px] text-signal-amber">
              {t("⚠ {n} event(s) have endpoints that fit no lane and were not drawn (the capture does contain them)", { n: undrawable })}
            </p>
          )}

          {/* 程序切段 —— 一段一個有結局的程序。
              沒有這一條，一份長擷取裡同一個人的三次註冊會攤在同一條梯形圖上，
              而工程師問的是程序級的問題（「第二次為什麼失敗」）。 */}
          {procedures.length > 0 && (
            <div className="mb-3 rounded border border-border bg-surface-2/60 p-2.5">
              <div className="mb-1.5 flex items-center gap-2 text-[11px] text-fg-dim">
                <span className="font-medium text-fg-muted">{t("Procedures")}</span>
                <span>{t("{n} segment(s)", { n: procedures.length })}</span>
                {behaviors.length > 0 && (
                  <button
                    type="button"
                    aria-pressed={onlyProblems}
                    onClick={() => setOnlyProblems((v) => !v)}
                    className={cn(
                      "ml-auto rounded border px-2 py-0.5 transition-colors",
                      onlyProblems
                        ? "border-signal-red-border bg-signal-red-bg text-signal-red"
                        : "border-border bg-surface-2 text-fg-dim hover:text-fg-muted",
                    )}
                  >
                    {t("Failed & slow only")}
                  </button>
                )}
                <span className={cn("inline-flex overflow-hidden rounded border border-border text-[11px]", behaviors.length === 0 && "ml-auto")}>
                  {(
                    [
                      ["category", t("By scenario")],
                      ["side", t("By who started it")],
                      ...(connections.length > 0 ? [["connection", t("By radio connection")] as const] : []),
                    ] as ReadonlyArray<readonly ["category" | "side" | "connection", string]>
                  ).map(([axis, label]) => (
                    <button
                      key={axis}
                      type="button"
                      aria-pressed={panelAxis === axis}
                      onClick={() => setPanelAxis(axis)}
                      className={cn(
                        "px-2 py-0.5 transition-colors",
                        panelAxis === axis ? "bg-signal-cyan-bg text-signal-cyan" : "bg-surface-2 text-fg-dim hover:text-fg-muted",
                      )}
                    >
                      {label}
                    </button>
                  ))}
                </span>
              </div>
              <div className="flex flex-wrap gap-1">
                <button
                  type="button"
                  onClick={() => { setActiveProcedure(null); setActiveGroup(null); setActiveConnection(null); }}
                  className={cn(
                    "rounded border px-2 py-1 text-[11px] font-medium transition-colors",
                    // **看 `current` 不看 `activeProcedure`** —— 兩者在換訂戶時會分家:
                    // `activeProcedure` 存的是 frame 編號，換人之後那個編號不在新訂戶
                    // 的段裡，`current` 於是變 null（畫面顯示全部），而 `activeProcedure`
                    // 還留著舊值。用後者判斷的話**沒有任何按鈕會亮**，畫面顯示全部卻
                    // 說不出自己在顯示什麼。
                    //
                    // 目前這個分家走不到 —— 切回 Data Mining 會讓整個 view unmount，
                    // state 跟著沒了（實測換人後正確亮「全部」）。但那是**副作用**，
                    // 不是保證:哪天在這個畫面裡加一個訂戶切換器（NSA 有），
                    // 它就會靜默壞掉。看推導出來的 `current` 則與 unmount 無關。
                    current === null && currentGroup === null && currentConnection === null
                      ? "border-signal-cyan-border bg-signal-cyan-bg text-signal-cyan"
                      : "border-border bg-surface-2 text-fg-dim hover:border-border-focus hover:text-fg-muted",
                  )}
                >
                  {t("All ({n} events)", { n: supiEvents.length })}
                </button>
                {panelAxis === "category" && groups.map((g) => {
                  const single = g.members.length === 1;
                  const expanded = expandedGroups.has(g.key);
                  const active = single ? current?.startFrame === g.members[0].startFrame : currentGroup?.key === g.key;
                  const failed = g.members.reduce((n, p) => n + p.failures, 0);
                  const causes = g.members.map((p) => p.cause).filter((c): c is string => Boolean(c));
                  const commonCause = causes.length > 0 && causes.every((c) => c === causes[0]) ? causes[0] : null;
                  // 結局分布收在同一顆晶片裡（✗1 ✓14 ⊘7），依嚴重程度排；外框取最嚴重的那個。
                  const counts = OUTCOME_SEVERITY
                    .map((o) => [o, g.members.filter((p) => p.outcome === o).length] as const)
                    .filter(([, n]) => n > 0);
                  const worst = counts[0][0];
                  return (
                    <span key={g.key} className="inline-flex items-stretch">
                      <button
                        type="button"
                        onClick={() => {
                          // 一段的組就是那一段：直接選段，cause 那一行才會出來。
                          if (single) {
                            setActiveProcedure(g.members[0].startFrame);
                            setActiveGroup(null);
                          } else {
                            setActiveGroup(g.key);
                            setActiveProcedure(null);
                          }
                        }}
                        title={[
                          t("{n} segment(s) in this group", { n: g.members.length }),
                          failed ? t("{n} failed", { n: failed }) : null,
                          commonCause ? t("common cause: {cause}", { cause: commonCause }) : null,
                        ].filter(Boolean).join("\n")}
                        className={cn(
                          "rounded border px-2 py-1 text-[11px] font-medium transition-colors",
                          !single && "rounded-r-none",
                          active ? "border-signal-cyan-border bg-signal-cyan-bg text-signal-cyan shadow-sm" : OUTCOME_STYLE[worst],
                        )}
                      >
                        <span className="opacity-60">{familyLabel(g.family)}</span>
                        <span className="mx-1 opacity-40">·</span>
                        {/* 單段的組直接叫那一段的名字（比類別具體）；多段才叫類別。 */}
                        <span>{single ? procedureName(g.members[0]) : t(CATEGORY_LABEL[g.category] ?? g.category)}</span>
                        {counts.map(([o, n]) => (
                          <span key={o} className="ml-1.5 tabular-nums opacity-70">
                            {OUTCOME_MARK[o]}{single ? "" : n}
                          </span>
                        ))}
                        {single && (
                          <span className="ml-1 tabular-nums opacity-60">{durationText(g.members[0].durationS)}</span>
                        )}
                        {g.members.some((p) => recordSlow(recordByStart.get(p.startFrame))) && (
                          <span className="ml-1 font-semibold text-signal-amber">{t("SLOW")}</span>
                        )}
                        {/* 失敗的 cause 寫在晶片表面（2026-09-14）：單段就是那一段的 cause；多段只在每一次失敗
                            都是同一個 cause 時才寫 —— 不同的 cause 挑一個寫出來就是在猜，那時留在展開後的逐段晶片上。 */}
                        {(single ? g.members[0].outcome === "failure" && g.members[0].cause : failed > 0 && commonCause) && (
                          <span className="ml-1.5 inline-block max-w-[16rem] truncate align-bottom">
                            {single ? g.members[0].cause : commonCause}
                          </span>
                        )}
                      </button>
                      {!single && (
                        <button
                          type="button"
                          title={expanded ? t("Hide the segments") : t("Show the segments")}
                          aria-label={expanded ? t("Hide the segments") : t("Show the segments")}
                          onClick={() =>
                            setExpandedGroups((prev) => {
                              const next = new Set(prev);
                              if (next.has(g.key)) next.delete(g.key);
                              else next.add(g.key);
                              return next;
                            })
                          }
                          className={cn(
                            "rounded-r border border-l-0 px-1.5 text-[11px] transition-colors",
                            active ? "border-signal-cyan-border bg-signal-cyan-bg text-signal-cyan" : OUTCOME_STYLE[worst],
                          )}
                        >
                          {expanded ? "▾" : "▸"}
                        </button>
                      )}
                    </span>
                  );
                })}
              </div>
              {/* 展開的組：逐段晶片，**依 kind、方向、觸發與註冊型別分列** —— 同一個類別裡的
                  「換手 EPS→5GS」與「系統內換手」要看得出是兩種。 */}
              {/* 依無線連線：每一次基地台發起的連線一顆晶片 —— 從 InitialUEMessage 到釋放完成，裡面做了哪些事一眼看完。 */}
              {panelAxis === "connection" && (() => {
                // 同一種意圖的連線收成一顆子分類晶片（「被呼叫的服務請求 ×10 ✓10」），展開才逐次列出。
                // 有失敗、過慢或沒看到釋放的那一組預設展開，並排在最前面。
                const subs = groupByKey(visibleConnections, (c) => c.intentLabel ?? "")
                  .map(([intent, list]) => ({
                    intent,
                    list,
                    key: `conn:${intent}`,
                    problem: list.some((c) => c.outcome === "failure" || connectionSlow(c) || !c.released),
                  }))
                  .sort((a, b) => Number(b.problem) - Number(a.problem) || a.list[0].index - b.list[0].index);
                return (
                  <div className="mt-1.5 border-l-2 border-border pl-2">
                    <div className="flex flex-wrap items-center gap-1">
                      <span className="mr-1 text-[10px] uppercase tracking-wide text-fg-dim">
                        {t("Radio connections")} · {visibleConnections.length}
                      </span>
                      {subs.map((s) => {
                        const outcomes = OUTCOME_SEVERITY
                          .map((o) => [o, s.list.filter((c) => c.outcome === o).length] as const)
                          .filter(([, n]) => n > 0);
                        const slow = s.list.filter(connectionSlow).length;
                        const unreleased = s.list.filter((c) => !c.released).length;
                        return (
                          <button
                            key={s.key}
                            type="button"
                            onClick={() => toggleGroup(s.key)}
                            title={t("{n} connection(s) in this group", { n: s.list.length })}
                            className={cn(
                              "rounded border px-2 py-1 text-[11px] font-medium transition-colors",
                              outcomes.length > 0 ? OUTCOME_STYLE[outcomes[0][0]] : "border-border bg-surface-2 text-fg-dim",
                            )}
                          >
                            {behaviors.length > 0 && <span className="mr-1">{lamp(outcomes[0]?.[0] ?? null, slow > 0)}</span>}
                            <span>
                              {s.intent
                                ? t(INTENT_LABEL[s.intent] ?? s.intent)
                                : s.list[0].kinds.length > 0
                                  ? s.list[0].kinds.map((k) => procedureName({ kind: k })).join("、")
                                  : t("no procedure")}
                            </span>
                            <span className="ml-1 tabular-nums opacity-70">×{s.list.length}</span>
                            {outcomes.map(([o, n]) => (
                              <span key={o} className="ml-1.5 tabular-nums opacity-70">{OUTCOME_MARK[o]}{n}</span>
                            ))}
                            {slow > 0 && <span className="ml-1 font-semibold text-signal-amber">{t("SLOW")} {slow}</span>}
                            {unreleased > 0 && <span className="ml-1 text-signal-amber">{t("no release seen")} {unreleased}</span>}
                            <span className="ml-1 opacity-60">{isExpanded(s.key, s.problem) ? "▾" : "▸"}</span>
                          </button>
                        );
                      })}
                    </div>
                    {subs.filter((s) => isExpanded(s.key, s.problem)).map((s) => (
                      <div key={s.key} className="mt-1 flex flex-wrap items-center gap-1 border-l border-border pl-2">
                        {/* 有問題的排最前面，其餘照發生順序（`sort` 穩定）。 */}
                        {[...s.list]
                          .sort((a, b) =>
                            Number(b.outcome === "failure" || connectionSlow(b) || !b.released)
                            - Number(a.outcome === "failure" || connectionSlow(a) || !a.released))
                          .map(connectionChip)}
                      </div>
                    ))}
                  </div>
                );
              })()}
              {/* 依觸發側：無線側＝手機或基地台開的段；核網＝其他。每一側再依行為意圖收成子分類，
                  有問題的那一組預設展開 —— 20 顆一字排開時，讀的人分不出哪一顆要看。 */}
              {panelAxis === "side" &&
                ([["radio", t("Radio side (UE, base station)")], ["core", t("Core network")], [null, t("Starter not identified")]] as const).map(([side, label]) => {
                  const members = visibleProcedures
                    .filter((p) => (p.initiatorSide ?? null) === side)
                    .sort((a, b) => a.startFrame - b.startFrame);
                  if (members.length === 0) return null;
                  const subs = groupByKey(members, intentOf)
                    .map(([intent, list]) => ({
                      intent,
                      list,
                      key: `side:${side}:${intent}`,
                      problem: list.some((p) => p.outcome === "failure" || recordSlow(recordByStart.get(p.startFrame))),
                    }))
                    .sort((a, b) => Number(b.problem) - Number(a.problem) || a.list[0].startFrame - b.list[0].startFrame);
                  return (
                    <div key={String(side)} className="mt-1.5 border-l-2 border-border pl-2">
                      <div className="flex flex-wrap items-center gap-1">
                        <span className="mr-1 text-[10px] uppercase tracking-wide text-fg-dim">
                          {label} · {members.length}
                        </span>
                        {subs.map((s) => subGroupChip(s.key, intentText(s.intent, s.list[0].kind), s.list, s.problem))}
                      </div>
                      {subs.filter((s) => isExpanded(s.key, s.problem)).map((s) => (
                        <div key={s.key} className="mt-1 flex flex-wrap items-center gap-1 border-l border-border pl-2">
                          {/* 失敗的段排最前面，其餘照發生順序（`sort` 穩定）。 */}
                          {[...s.list].sort((a, b) => Number(b.outcome === "failure") - Number(a.outcome === "failure")).map(segmentChip)}
                        </div>
                      ))}
                    </div>
                  );
                })}
              {panelAxis === "category" && groups.filter((g) => g.members.length > 1 && expandedGroups.has(g.key)).map((g) => {
                const variants = new Map<string, CallFlowProcedure[]>();
                for (const p of g.members) {
                  const key = `${p.kind}|${p.direction ?? ""}|${p.trigger ?? ""}|${p.registrationType ?? ""}`;
                  variants.set(key, [...(variants.get(key) ?? []), p]);
                }
                return [...variants.entries()].map(([key, members]) => {
                  const first = members[0];
                  const regType = first.registrationType
                    ? t(REGISTRATION_TYPE_LABEL[first.registrationType] ?? first.registrationType)
                    : null;
                  return (
                    <div key={`${g.key}|${key}`} className="mt-1.5 flex flex-wrap items-center gap-1 border-l-2 border-border pl-2">
                      <span className="mr-1 text-[10px] uppercase tracking-wide text-fg-dim">
                        {procedureName(first)}{regType ? ` (${regType})` : ""}
                      </span>
                      {/* 失敗的段排最前面，其餘照發生順序（`sort` 穩定）。 */}
                      {[...members].sort((a, b) => Number(b.outcome === "failure") - Number(a.outcome === "failure")).map(segmentChip)}
                    </div>
                  );
                });
              })}
              {currentConnection && (
                <p className="mt-2 text-[11px] text-fg-dim">
                  {t("Showing only radio connection #{n}: {m} message(s). Messages between two connections, such as the Paging that starts the next one, belong to none.", { n: currentConnection.index, m: currentConnection.messages })}
                </p>
              )}
              {(current || currentGroup) && (
                // 聚焦的是**這幾段自己的訊息**。範圍裡還有別的訊息時講出來，並給一個淡色顯示的開關。
                <p className="mt-2 flex flex-wrap items-center gap-2 text-[11px] text-fg-dim">
                  <span>
                    {t("Showing only this segment's own messages: {n}", {
                      n: supiEvents.filter((e) => (current ? [current] : currentGroup!.members).some((p) => belongs(e, p))).length,
                    })}
                  </span>
                  {interleavedCount > 0 && (
                    <label className="inline-flex items-center gap-1">
                      <input type="checkbox" checked={showInterleaved} onChange={(e) => setShowInterleaved(e.target.checked)} className="h-3 w-3 accent-signal-cyan" />
                      {t("Show {n} other message(s) from the same time, dimmed", { n: interleavedCount })}
                    </label>
                  )}
                </p>
              )}
              {current?.cause && (
                // **失敗要在段的層級講一次。** 箭頭上的 cause 只在那一列;
                // 選了這一段就該一眼知道它為什麼掛，不必自己找哪支箭是紅的。
                <p className="mt-2 text-[11px] text-signal-red">
                  ⚠ {current.cause}
                  {current.firstFailure && (
                    <span className="ml-2 text-signal-amber">{t("First failure: ")}{current.firstFailure}</span>
                  )}
                </p>
              )}
              {current?.note && (
                <p className="mt-1 text-[11px] text-fg-dim">{current.note}</p>
              )}
              {currentGroup && !current && (
                // 選了一組：講這組有幾段、幾段失敗、共同的 cause（全部相同才講）。
                <p className="mt-2 text-[11px] text-fg-dim">
                  {t("{n} segments · {f} failed", {
                    n: currentGroup.members.length,
                    f: currentGroup.members.filter((p) => p.outcome === "failure").length,
                  })}
                  {(() => {
                    const causes = currentGroup.members.map((p) => p.cause).filter((c): c is string => Boolean(c));
                    return causes.length > 0 && causes.every((c) => c === causes[0])
                      ? <span className="ml-2 text-signal-red">⚠ {causes[0]}</span>
                      : null;
                  })()}
                </p>
              )}
            </div>
          )}

          {/* Domain Filter Toolbar */}
          {/* **只顯示這份擷取檔真的有的分頁。** 2026-08-24 起有七個 domain
              （5G 三個 ＋ Diameter ＋ 4G 兩個 ＋ IMS），而任何一份擷取檔通常
              只用到兩三個 —— 全部列出來的話，使用者要在四個永遠是空的鈕裡面
              找那兩個有東西的。這與 `DataMiningView` 那兩份寫死清單改成由引擎
              供應是同一個判斷：**畫面只該列真的存在的東西**（§10）。 */}
          <div className="mb-3 flex flex-wrap items-center gap-1">
            {DOMAIN_TABS.filter(
              (tab) => tab.id === "ALL" || presentDomains.has(tab.id)
                || (ALSO_IN_TAB[tab.id] ?? []).some((also) => presentDomains.has(also)),
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setDomain(tab.id)}
                className={cn(
                  "rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors",
                  domain === tab.id
                    ? "border-signal-cyan-border bg-signal-cyan-bg text-signal-cyan"
                    : "border-border bg-surface-2 text-fg-dim hover:border-border-focus hover:text-fg-muted",
                )}
              >
                {tab.label}
              </button>
            ))}
            {/* 兩種看法：全寬（多看幾條泳道，解碼面板停到下方）與左圖右表（逐則對照）。
                與 zoom 脫鉤 —— zoom 只是倍率。 */}
            <button
              type="button"
              onClick={() => setWide((v) => !v)}
              title={wide ? t("Ladder on the left, inspector on the right") : t("Give the ladder the full width; the inspector docks below")}
              className={cn(
                "ml-auto rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors",
                wide
                  ? "border-signal-cyan-border bg-signal-cyan-bg text-signal-cyan"
                  : "border-border bg-surface-2 text-fg-dim hover:border-border-focus hover:text-fg-muted",
              )}
            >
              {wide ? t("Side by side") : t("Wide ladder")}
            </button>
            <button
              type="button"
              onClick={() => setOnlyAnomalies((v) => !v)}
              title={t("Show only failed messages and gaps longer than 1 s (the engine's slow-gap threshold)")}
              className={cn(
                "rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors",
                onlyAnomalies
                  ? "border-signal-red-border bg-signal-red-bg text-signal-red"
                  : "border-border bg-surface-2 text-fg-dim hover:border-border-focus hover:text-fg-muted",
              )}
            >
              {t("Anomalies & stalls only")}
              {onlyAnomalies && hiddenByAnomalyFilter > 0 && (
                <span className="ml-1 opacity-70">{t("({n} hidden)", { n: hiddenByAnomalyFilter })}</span>
              )}
            </button>
          </div>
          <p className="mb-2 text-xs text-fg-dim">{t("Click any signalling event to drive the Decode Inspector below; hover to preview the packet's capture metadata.")}</p>

          {/* **面板是視窗大小的，不是頁面長度的。** 事件上千則的 trace
              每則 50 px 就有好幾萬 px 高，泳道一多也比視窗寬。沒有 max-h 時水平捲軸在整張圖下面、xl 以下的檢查器排在整張圖之後 ——
              兩個症狀使用者都叫「跑版」。兩軸都在這個 div 裡捲，捲軸永遠在眼前。 */}
          <div
            ref={ladderBoxRef}
            className={cn("relative max-h-[calc(100vh-11rem)] overflow-auto select-none", dragging ? "cursor-grabbing" : "cursor-grab")}
            onPointerDown={onLadderPointerDown}
            onPointerMove={onLadderPointerMove}
            onPointerUp={onLadderPointerUp}
            onPointerCancel={onLadderPointerUp}
            onClickCapture={onLadderClickCapture}
          >
            {filteredEvents.length === 0 ? (
              // 「這裡沒有」與「有，但我們接不上這個人」是兩件完全不同的事。
              // 前者讓人放心，後者是一條該去追的線索。
              domain !== "ALL" && uncorrelatedDomains.includes(domain) ? (
                <p className="py-10 text-center text-xs leading-relaxed text-signal-amber">
                  {t("This capture has messages in this domain, but ")}
                  <strong className="font-semibold">{t("none of them carries both the domain and this subscriber's identifier")}</strong>
                  {t(", so they cannot be shown to belong to them - it does not mean the subscriber has no such flow.")}
                </p>
              ) : (
                <p className="py-10 text-center text-xs text-fg-dim">{t("No signalling events in this domain")}</p>
              )
            ) : (
              // **不用 `width="100%"`。** 那會把 viewBox 拉伸到容器寬度：
              // 泳道少的時候 viewBox 很窄，在寬面板裡就被放大好幾倍 ——
              // 字級、線寬、間距全部跟著爆掉。
              // 改成畫在它自己的尺寸上，容器已經有 overflow-x-auto 會捲。
              <>
              {/* **網元名稱固定在面板頂端。** 上千則事件的 trace 有幾萬 px 高，捲到中段就
                  看不出哪條生命線是哪個網元 —— 只剩箭頭，不知道誰打給誰。標頭跟著橫向捲
                  （同一個捲動容器、同一個寬度與縮放），只有縱向黏住。底色必須不透明，否則
                  底下捲過去的箭頭會透出來。 */}
              <svg
                viewBox={`0 0 ${width} ${HEADER_H}`}
                width={Math.round(width * zoom)}
                height={Math.round(HEADER_H * zoom)}
                className="sticky top-0 z-10 block max-w-none"
              >
                <rect x={0} y={0} width={width} height={HEADER_H} style={{ fill: "rgb(var(--surface-1))" }} />
                {activeLanes.map((lane, i) => {
                  const x = LANE_MARGIN + i * LANE_GAP;
                  // 屬於多位址網元的泳道可以點：收合的那條點了展開，展開後任一條點了收回。
                  const group = lane.group;
                  const hint = group
                    ? lane.collapsed
                      ? t("{n} addresses - click to show each: {list}", { n: groupMembers.get(group)?.length ?? 0, list: lane.title ?? "" })
                      : t("Click to draw {nf} as one lane again", { nf: group })
                    : lane.title;
                  return (
                    <g
                      key={lane.id}
                      onClick={group ? () => toggleNf(group) : undefined}
                      className={group ? "cursor-pointer" : undefined}
                    >
                      {hint && <title>{hint}</title>}
                      <text x={x} y={lane.sub ? 20 : 24} textAnchor="middle" style={{ fill: lane.hex }} fontSize={13} fontWeight={600} fontFamily="ui-monospace, monospace" textDecoration={group ? "underline dotted" : undefined}>
                        {lane.label}
                      </text>
                      {/* 副標：主機名或位址。放在標題與生命線起點之間。 */}
                      {lane.sub && (
                        <text x={x} y={33} textAnchor="middle" style={{ fill: "rgb(var(--fg-dim))" }} fontSize={9.5} fontFamily="ui-monospace, monospace">
                          {lane.sub}
                        </text>
                      )}
                    </g>
                  );
                })}
                <line x1={0} y1={HEADER_H - 0.5} x2={width} y2={HEADER_H - 0.5} style={{ stroke: "var(--ladder-lifeline)" }} strokeWidth={1} />
              </svg>
              <svg
                viewBox={`0 ${HEADER_H} ${width} ${height - HEADER_H}`}
                width={Math.round(width * zoom)}
                height={Math.round((height - HEADER_H) * zoom)}
                className="block max-w-none"
                role="img"
                aria-label="5G SA call flow ladder diagram"
              >
                <defs>
                  {activeLanes.map((lane) => (
                    <marker key={lane.id} id={markerId(lane.id)} markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                      <path d="M0,0 L8,4 L0,8 Z" style={{ fill: lane.hex }} />
                    </marker>
                  ))}
                  <marker id="arrow-error" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                    <path d="M0,0 L8,4 L0,8 Z" style={{ fill: ERROR_HEX }} />
                  </marker>
                </defs>

                {/* **列底紋。** 梯形圖最難讀的地方是「這支箭跟左邊那個時間戳
                    是不是同一列」—— 一張圖十幾二十列，眼睛在寬度上會跑掉。
                    交替底紋是這類圖表最有效的一招，而且它不加任何顏色語意，
                    純粹幫眼睛對齊。 */}
                {filteredEvents.map((_, i) => (
                  i % 2 === 1 ? (
                    <rect
                      key={`band-${i}`}
                      x={0}
                      y={TOP_PAD + (i + rowOffset) * ROW_HEIGHT - ROW_HEIGHT / 2}
                      width={width}
                      height={ROW_HEIGHT}
                      style={{ fill: "var(--ladder-band)" }}
                    />
                  ) : null
                ))}

                {activeLanes.map((lane, i) => {
                  const x = LANE_MARGIN + i * LANE_GAP;
                  return (
                    <g key={lane.id}>
                      {lane.title && <title>{lane.title}</title>}
                      <line x1={x} y1={TOP_PAD - 20} x2={x} y2={height - 10} style={{ stroke: "var(--ladder-lifeline)" }} strokeWidth={1} />
                    </g>
                  );
                })}

                {isMidStream && (
                  <g>
                    <rect
                      x={LANE_MARGIN - 40}
                      y={TOP_PAD - 14}
                      width={Math.max((activeLanes.length - 1) * LANE_GAP + 80, 120)}
                      height={28}
                      fill="none"
                      style={{ stroke: "var(--ladder-midstream)" }}
                      strokeDasharray="4 3"
                      rx={4}
                    />
                    <text
                      x={LANE_MARGIN + ((activeLanes.length - 1) * LANE_GAP) / 2}
                      y={TOP_PAD + 4}
                      textAnchor="middle"
                      fontSize={10.5}
                      style={{ fill: "var(--ladder-midstream)" }}
                      className="select-none font-mono"
                    >
                      {t("[ Pre-established session - no Registration/Attach captured ]")}
                    </text>
                  </g>
                )}

                {filteredEvents.map((event, i) => {
                  const y = TOP_PAD + (i + rowOffset) * ROW_HEIGHT;
                  const fromLane = laneOf(event.fromNode);
                  const toLane = laneOf(event.toNode);
                  const fromX = laneX(activeLanes, fromLane);
                  const toX = laneX(activeLanes, toLane);
                  // 排不進泳道就**不畫**。畫在 0 號泳道會變成一支指向 UE 的
                  // 假箭頭，而上面的 `undrawable` 會把它算進去並顯示出來。
                  if (fromX === null || toX === null) return null;
                  //: 兩端收在同一條泳道（同一個網元的兩個位址，或對照表說是同一台）：畫成回到自己的弧線，
                  //: 字放右邊。原本會畫成長度零的線，箭頭與字疊在生命線上。
                  const selfLoop = fromLane === toLane;
                  const labelX = selfLoop ? fromX + 34 : (fromX + toX) / 2;
                  const isSelected = event.frameNumber === selectedEvent?.frameNumber;
                  const isError = event.status === "ERROR";
                  const lineColor = isError
                    ? ERROR_HEX
                    : (activeLanes.find((l) => l.id === toLane)?.hex ?? UNKNOWN_FALLBACK.hex);

                  return (
                    <g
                      key={event.id}
                      data-frame={event.frameNumber}
                      className="cursor-pointer"
                      opacity={
                        showInterleaved && (current || currentGroup) && !(current ? [current] : currentGroup!.members).some((p) => belongs(event, p))
                          ? 0.3
                          : isSelected || isError ? 1 : 0.85
                      }
                      onClick={() => onSelectFrame(event.frameNumber)}
                      onMouseEnter={(e) => setHover({ frame: event.frameNumber, x: e.clientX, y: e.clientY })}
                      onMouseMove={(e) => setHover({ frame: event.frameNumber, x: e.clientX, y: e.clientY })}
                      onMouseLeave={() => setHover(null)}
                    >
                      <rect
                        x={Math.min(fromX, toX) - 6}
                        y={y - 18}
                        width={selfLoop ? 200 : Math.max(Math.abs(toX - fromX) + 12, 20)}
                        height={isError ? 30 : 20}
                        style={{ fill: isError ? ERROR_BG : isSelected ? "var(--ladder-selected-bg)" : "transparent" }}
                        rx={4}
                      />
                      {selfLoop ? (
                        <path
                          d={`M ${fromX} ${y - 6} h 26 v 12 h -24`}
                          fill="none"
                          style={{ stroke: lineColor }}
                          strokeWidth={isError ? 3 : isSelected ? 2.5 : 1.5}
                          markerEnd={isError ? "url(#arrow-error)" : `url(#${markerId(toLane)})`}
                        >
                          <title>{t("Within {nf}: {from} → {to}", { nf: activeLanes.find((l) => l.id === toLane)?.group ?? toLane, from: event.fromNode, to: event.toNode })}</title>
                        </path>
                      ) : (
                        <line
                          x1={fromX}
                          y1={y}
                          x2={toX}
                          y2={y}
                          style={{ stroke: lineColor }}
                          strokeWidth={isError ? 3 : isSelected ? 2.5 : 1.5}
                          markerEnd={isError ? "url(#arrow-error)" : `url(#${markerId(toLane)})`}
                        />
                      )}
                      <text
                        x={labelX}
                        y={y - 4}
                        textAnchor={selfLoop ? "start" : "middle"}
                        fontSize={11}
                        fontWeight={isError ? 700 : 400}
                        style={{ fill: isError ? "var(--ladder-error-label)" : isSelected ? "var(--ladder-label-selected)" : "var(--ladder-label)" }}
                        className="select-none font-mono"
                      >
                        <title>{event.messageName}</title>
                        {shortenLabel(
                          event.messageName,
                          Math.max(
                            Math.floor(
                              (selfLoop ? width - labelX - 16 : 2 * Math.min((fromX + toX) / 2, width - (fromX + toX) / 2) - 16) / 6.9,
                            ),
                            18,
                          ),
                        )}
                      </text>
                      {isError && event.causeText && (
                        <text x={labelX} y={y + 11} textAnchor={selfLoop ? "start" : "middle"} fontSize={10} style={{ fill: "var(--ladder-error-sub)" }} fontWeight={600} className="select-none font-mono">
                          ⚠ {event.causeText}
                        </text>
                      )}
                      <text x={LANE_MARGIN + (activeLanes.length - 1) * LANE_GAP + 14} y={y + 4} fontSize={10} style={{ fill: "rgb(var(--fg-dim))" }} className="select-none font-mono">
                        {event.interfaceName}
                        {/* 這則訊息帶著幾個規則／應用／決策標記（點選後在右側列出，一頁一頁）。 */}
                        {event.policy && (
                          <tspan style={{ fill: "var(--ladder-label-selected)" }} fontWeight={700}>
                            {"  ◆"}{event.policy.total}
                          </tspan>
                        )}
                        {/* **只標超過門檻的**。每一列都標等於沒有標 ——
                            這一欄要一眼就看得出「哪裡卡住了」。3GPP 的 timer
                            逾時是秒級的，隔了兩秒才回應多半不是網路慢。 */}
                        {event.slow && event.deltaSeconds !== undefined && (
                          <tspan style={{ fill: "var(--ladder-slow)" }} fontWeight={700}>
                            {"  +"}{event.deltaSeconds.toFixed(2)}s
                          </tspan>
                        )}
                      </text>
                    </g>
                  );
                })}
              </svg>
              </>
            )}

            {hover && hoveredPacket && (
              <div
                className="pointer-events-none fixed z-50 w-64 rounded border border-border bg-surface-1/95 p-2.5 text-[11px] shadow-2xl backdrop-blur-sm"
                style={{ left: hover.x + 14, top: hover.y + 14 }}
              >
                <p className="mb-1 font-mono text-signal-cyan font-medium">Frame #{hoveredPacket.frameNumber}</p>
                <p className="text-fg-dim font-mono">{hoveredPacket.timestamp}</p>
                <p className="text-fg-muted font-mono">
                  {t("Protocol: ")}<span className="text-signal-cyan font-medium">{hoveredPacket.protocol}</span> · {hoveredPacket.length} bytes
                </p>
                <p className="truncate text-fg-dim font-mono">
                  {hoveredPacket.srcPort ? `${hoveredPacket.srcIp}:${hoveredPacket.srcPort}` : hoveredPacket.srcIp} → {hoveredPacket.dstPort ? `${hoveredPacket.dstIp}:${hoveredPacket.dstPort}` : hoveredPacket.dstIp}
                </p>
              </div>
            )}
          </div>
        </section>

        {/* ≤1 時 sticky 跟捲（`self-start` 必要 —— grid 預設拉伸高度，
            拉伸的元素沒有 sticky 空間可言）；>1 時它就是頁尾的全寬面板。 */}
        <section
          className={cn(
            "rounded-lg border border-border bg-surface-1 p-4",
            !expanded && "xl:col-span-2 xl:sticky xl:top-4 self-start xl:max-h-[calc(100vh-2rem)] xl:overflow-y-auto",
          )}
        >
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-fg">
              {t("Protocol Decode & IE Inspector")}
              {selectedEvent && <span className="ml-2 font-normal text-fg-dim font-mono">— {selectedEvent.messageName}</span>}
            </h2>
            {selectedEvent && (
              <button
                type="button"
                onClick={() => onViewInDataMining(selectedEvent.frameNumber)}
                className="flex items-center gap-1.5 rounded border border-border bg-surface-2 px-2.5 py-1 text-[11px] text-fg-muted hover:border-signal-cyan hover:text-signal-cyan transition-colors"
              >
                <ExternalLink className="h-3 w-3" />
                {t("View this packet in Data Mining")}
              </button>
            )}
          </div>
          {/* **失敗前發生了什麼**：開段 → 核網轉折點 → 第一則失敗 → 最後一則失敗。點一個節點，梯形圖捲到那一格。 */}
          {focusRecord && focusRecord.causalChain.length > 0 && (
            <div className="mb-3 rounded border border-signal-red-border bg-signal-red-bg p-2 text-[11px]">
              <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-signal-red">{t("What led to this failure")} · {intentName(focusRecord)}</span>
                <button
                  type="button"
                  onClick={() => onSelectFrame(focusRecord.causalChain[0].frame)}
                  className="rounded border border-border bg-surface-1 px-2 py-0.5 text-fg-muted hover:border-signal-cyan hover:text-signal-cyan"
                >
                  {t("Rewind to the start")}
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-1">
                {focusRecord.causalChain.map((node, i) => (
                  <Fragment key={`${node.step}-${node.frame}`}>
                    {i > 0 && <span className="text-fg-dim">➔</span>}
                    <button
                      type="button"
                      onClick={() => onSelectFrame(node.frame)}
                      title={[
                        t(CHAIN_STEP_LABEL[node.step] ?? node.step),
                        node.label,
                        `${node.roleFrom} → ${node.roleTo}`,
                        ...Object.entries(node.keyParameters).map(([k, v]) => `${k}: ${v}`),
                      ].join("\n")}
                      className={cn(
                        "rounded border px-1.5 py-0.5 font-mono",
                        selectedEvent?.frameNumber === node.frame
                          ? "border-signal-cyan-border bg-signal-cyan-bg text-signal-cyan"
                          : "border-border bg-surface-1 text-fg-muted hover:border-signal-cyan",
                      )}
                    >
                      {node.step.endsWith("failure") ? "💥" : "📍"} #{node.frame} {shortenLabel(node.label, 30)}
                    </button>
                  </Fragment>
                ))}
              </div>
              <p className="mt-1.5 text-fg-dim">
                {t("Order within the same segment, not proven causation: the capture shows timing, not why a network function decided.")}
              </p>
            </div>
          )}
          {/* **時延拆解**：只列量到的里程碑。超過使用者設的閾值就標過慢（⚙️ 可調）。 */}
          {focusRecord && focusLatency.length > 0 && (
            <div className="mb-3 rounded border border-border bg-surface-2 p-2 text-[11px]">
              <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-fg-muted">{t("Latency breakdown")} · {intentName(focusRecord)}</span>
                {focusRecord.kpi && focusLimit !== undefined && (
                  <span className={cn("tabular-nums", recordSlow(focusRecord) ? "font-semibold text-signal-amber" : "text-fg-dim")}>
                    {recordSlow(focusRecord) ? `${t("SLOW")} ` : ""}{durationText(focusRecord.kpi.value)} / {focusLimit}s
                  </span>
                )}
              </div>
              {focusLatency.map(([key, value]) => {
                const widest = Math.max(...focusLatency.map(([, v]) => v), 0.001);
                return (
                  <div key={key} className="mb-1">
                    <div className="flex justify-between gap-2">
                      <span className="text-fg-dim">{t(LATENCY_LABEL[key] ?? key)}</span>
                      <span className="tabular-nums text-fg">{durationText(value)}</span>
                    </div>
                    <div className="h-1.5 rounded bg-surface-1">
                      <div
                        className={cn("h-1.5 rounded", recordSlow(focusRecord) ? "bg-signal-amber" : "bg-signal-cyan")}
                        style={{ width: `${Math.max(2, (value / widest) * 100)}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
          <div className="rounded border border-border bg-surface-2 p-3">
            {/* **事件的事實與封包的事實要分開把關。**
                `selectedPacket` 來自 `rawPackets`，那是封包清單的**載入視窗**
                （前幾百列）。整份擷取檔動輒幾千格，所以視窗外的事件永遠配不到
                封包 —— 原本兩者綁在同一個條件上，症狀是使用者點了梯形圖上的
                事件，右邊卻寫著「選一個信令事件」。他明明選了。
                參考點、身分來源、協定堆疊、cause 全部來自**事件**，視窗載到哪
                跟它們無關，所以照常顯示；只有協定徽章、frame 編號與解碼樹要等
                封包。 */}
            {selectedEvent ? (
              <>
                <div className="mb-2 flex flex-wrap items-center gap-2 font-mono text-[11px] text-fg-dim">
                  {selectedPacket && (
                    <span className="rounded bg-signal-cyan-bg px-1.5 py-0.5 text-signal-cyan border border-signal-cyan-border">{selectedPacket.protocol}</span>
                  )}
                  <span>Frame #{selectedEvent.frameNumber}</span>
                  <span className={cn(STATUS_TEXT[selectedEvent.status])}>{selectedEvent.status}</span>
                  <span className="text-fg-dim">· {selectedEvent.interfaceName}</span>
                  {/* 這一格裡實際疊了哪些協定。`selectedPacket.protocol` 是
                      tshark 的欄位、只講最外層 —— NGAP 內嵌的 NAS 要靠這個
                      才看得見，而那是「這則訊息算誰的」的依據。 */}
                  {selectedEvent.protocolStack && (
                    <span className="text-fg-dim">· {selectedEvent.protocolStack}</span>
                  )}
                  {/* **身分是跟誰借的。** 這是本工具「講得出依據」與「只是猜」
                      的分界 —— 沒有它，使用者無法反駁工具的歸戶判斷。 */}
                  {selectedEvent.identitySource && (
                    <span className="text-signal-cyan" title={t("This message has no UE ID of its own; its identity is borrowed from the carrier")}>
                      {t("· identity from {carrier} carrier", { carrier: selectedEvent.identitySource })}
                    </span>
                  )}
                  {/* **這次釋放是誰先開口的。** 空口掉線與核網踢人是兩條完全不同的
                      排查路徑，而 label 裡看不出方向 —— 這是線路事實，adapter 讀的。 */}
                  {selectedEvent.releaseInitiator && (
                    <span className="text-signal-amber">
                      {selectedEvent.releaseInitiator === "ran"
                        ? t("· release requested by the RAN")
                        : t("· release ordered by the core")}
                    </span>
                  )}
                  {selectedEvent.rrcEstablishmentCause && (
                    <span className="text-fg-dim">
                      {t("· RRC cause {cause}", { cause: selectedEvent.rrcEstablishmentCause })}
                    </span>
                  )}
                  {selectedEvent.causeText && <span className="text-signal-red font-semibold">· {selectedEvent.causeText}</span>}
                </div>
                {/* **Diameter 的逐則路由事實。** 線路上誰對誰（箭頭）與訊息自己宣稱的
                    Origin-Host → Destination-Host 在有 DRA 的網路裡本來就不同；End-to-End
                    是「這是同一則」的身分、Hop-by-Hop 是這一腿的配對（RFC 6733 §6.2）。
                    帶 Route-Record 的就是中繼送出的那一腿（§6.7.1）。 */}
                {selectedEvent.endToEndId && (
                  <div className="mb-2 rounded border border-border bg-surface-1 p-2 font-mono text-[11px] leading-relaxed text-fg-muted">
                    <p>
                      <span className="text-fg-dim">{t("Message says: ")}</span>
                      <span title={selectedEvent.originHost}>{selectedEvent.originHost ? shortHost(selectedEvent.originHost) : "?"}</span>
                      {" → "}
                      <span title={selectedEvent.destinationHost}>{selectedEvent.destinationHost ? shortHost(selectedEvent.destinationHost) : t("(answer: no Destination-Host)")}</span>
                    </p>
                    <p>
                      <span className="text-fg-dim">End-to-End </span>{selectedEvent.endToEndId}
                      <span className="ml-3 text-fg-dim">Hop-by-Hop </span>{selectedEvent.hopByHopId ?? "—"}
                    </p>
                    {selectedEvent.routeRecord && (
                      <p className="text-signal-cyan" title={selectedEvent.routeRecord}>
                        Route-Record {shortHost(selectedEvent.routeRecord)} · {t("this leg was forwarded by a relay")}
                      </p>
                    )}
                  </div>
                )}
                {/* **失敗的白話與常見根因。**
                    上面那一行是出處（名稱、號碼、規範、條號），這一塊才是
                    「實際發生了什麼」與「現場最常見的原因」—— 而它原本從來
                    沒有出現在瀏覽器上：後端送的是一條 fallback 鏈，而出處
                    永遠有值，所以白話永遠取不到（T-LADDER-CAUSE）。
                    CLI 的 summarize 一直印得出來，兩個表面因此不一致。 */}
                {selectedEvent.policy && (
                  <PolicyMarksPanel
                    key={selectedEvent.frameNumber}
                    frame={selectedEvent.frameNumber}
                    marks={selectedEvent.policy}
                    onLoad={onLoadPolicyRules}
                  />
                )}
                {selectedEvent.causeExplanation && (
                  <div className="mb-2 rounded border border-signal-red-border bg-signal-red-bg p-2 text-[11px] leading-relaxed text-fg-muted">
                    <p>{selectedEvent.causeExplanation}</p>
                    {selectedEvent.causeCommon && selectedEvent.causeCommon.length > 0 && (
                      <>
                        <p className="mt-1.5 font-semibold text-fg-dim">{t("Most common root causes")}</p>
                        <ul className="mt-0.5 list-disc space-y-0.5 pl-4">
                          {selectedEvent.causeCommon.map((cause) => (
                            <li key={cause}>{cause}</li>
                          ))}
                        </ul>
                      </>
                    )}
                  </div>
                )}
                {selectedTree ? (
                  <ProtocolTree nodes={selectedTree} selectedId={selectedEvent.status === "ERROR" ? selectedEvent.causeNodeId : undefined} />
                ) : (
                  // 樹依 frame 編號懶載入，不再受封包清單視窗限制 —— 原本「這一格在視窗外，
                  // 請去 Data Mining 捲到它」那句話已經不會成立，所以只剩「還沒載入」一種。
                  <div className="p-3 text-xs text-fg-dim font-mono">{t("Decode tree not loaded yet")}</div>
                )}
              </>
            ) : (
              <p className="py-6 text-center text-xs text-fg-dim">{t("Select a signalling event to view its decode")}</p>
            )}
          </div>
        </section>
      </div>

      <section className="rounded-lg border border-border bg-surface-1 p-4">
        <h2 className="mb-2 text-sm font-semibold text-fg">{t("Correlation State Matrix")}</h2>
        {sessionEntries.length === 0 ? (
          <p className="py-6 text-center text-xs text-fg-dim">{t("This subscriber established no PDU session; there is no correlation data to show (rejected at registration, during signalling).")}</p>
        ) : (
          <>
            {sessionEntries.length > 1 && (
              <div className="mb-3 flex flex-wrap gap-1">
                {sessionEntries.map((e) => (
                  <button
                    key={e.pduSessionId}
                    type="button"
                    onClick={() => setActivePduSessionId(e.pduSessionId)}
                    className={cn(
                      "rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors",
                      (activeSession?.pduSessionId ?? sessionEntries[0].pduSessionId) === e.pduSessionId
                        ? "border-signal-cyan-border bg-signal-cyan-bg text-signal-cyan"
                        : "border-border bg-surface-2 text-fg-dim hover:border-border-focus hover:text-fg-muted",
                    )}
                  >
                    Session #{e.pduSessionId}（{e.dnn}）
                  </button>
                ))}
              </div>
            )}
            {activeSession && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="text-fg-dim font-mono border-b border-border">
                      <th className="pb-2 pr-2 font-medium">{t("Field")}</th>
                      <th className="pb-2 pr-2 font-medium">{t("Value")}</th>
                      <th className="pb-2 font-medium">{t("Source interface")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/50">
                    <MatrixRow label="SUPI" value={activeSession.supi} source={activeSession.sourceInterfaces.supi ?? "—"} />
                    {/* 5G-GUTI 那一列已移除（T-GUTI-UI）：沒有任何 adapter 把 GUTI 併進
                        PDU session 矩陣，那一列永遠是 N/A —— 一個永遠空白的欄位在冒充
                        一個能力。5G-S-TMSI 現在是訂戶身分（抽屜與標題），不是矩陣的一格。 */}
                    <MatrixRow label="PDU Session ID" value={String(activeSession.pduSessionId)} source={activeSession.sourceInterfaces.pduSessionId ?? "—"} />
                    {/* 每一格都走同一個「沒觀測到就說沒觀測到」的處理。
                        原本只有 GUTI 這樣做（mid-stream 擷取沒看到指派），
                        其餘欄位在型別上是必填 —— 接真實資料後那個假設不成立：
                        一份只擷取到 N2 的檔案本來就不會有 UE IP。 */}
                    <MatrixRow
                      label="S-NSSAI (SST/SD)"
                      value={
                        activeSession.sNssai
                          ? `SST ${activeSession.sNssai.sst}${activeSession.sNssai.sd ? ` / SD ${activeSession.sNssai.sd}` : ""}`
                          : formatUncaptured(undefined)
                      }
                      source={activeSession.sourceInterfaces.sNssai ?? "—"}
                      uncaptured={!activeSession.sNssai}
                    />
                    <MatrixRow
                      label="DNN"
                      value={formatUncaptured(activeSession.dnn)}
                      source={activeSession.sourceInterfaces.dnn ?? "—"}
                      uncaptured={!activeSession.dnn}
                    />
                    <MatrixRow
                      label="UE IP"
                      value={formatUncaptured(activeSession.ueIp)}
                      source={activeSession.sourceInterfaces.ueIp ?? "—"}
                      uncaptured={!activeSession.ueIp}
                    />
                    <MatrixRow
                      label="UPF N3 TEID"
                      value={formatUncaptured(activeSession.upfN3Teid)}
                      source={activeSession.sourceInterfaces.upfN3Teid ?? "—"}
                      uncaptured={!activeSession.upfN3Teid}
                    />
                    {/* N4 實際配發的值，與上一列 NGAP 承諾的並排 —— 兩者相等是 N2 沒騙人的
                        證據；只抓 N2 的檔沒有這一格（不是漏接，是檔案裡沒有 PFCP）。
                        寫法各照 Wireshark 自己的窗格：NGAP 是 `00:00:c8:58`，PFCP 是 `0x0000c858`。 */}
                    <MatrixRow
                      label="UPF N3 TEID (N4 observed)"
                      value={formatUncaptured(activeSession.upfN3TeidObserved)}
                      source={activeSession.sourceInterfaces.upfN3TeidObserved ?? "—"}
                      uncaptured={!activeSession.upfN3TeidObserved}
                    />
                    <MatrixRow
                      label="gNB N3 TEID"
                      value={formatUncaptured(activeSession.gnbN3Teid)}
                      source={activeSession.sourceInterfaces.gnbN3Teid ?? "—"}
                      uncaptured={!activeSession.gnbN3Teid}
                    />
                    {/* 隧道上看到的 G-PDU 數 —— 計數，不是 KPI（沒有吞吐、沒有遺失率）。 */}
                    <MatrixRow
                      label="N3 G-PDUs (uplink / downlink)"
                      value={
                        activeSession.n3UplinkPackets === undefined && activeSession.n3DownlinkPackets === undefined
                          ? formatUncaptured(undefined)
                          : `${activeSession.n3UplinkPackets ?? 0} / ${activeSession.n3DownlinkPackets ?? 0}`
                      }
                      source={activeSession.sourceInterfaces.n3DownlinkPackets ?? activeSession.sourceInterfaces.n3UplinkPackets ?? "—"}
                      uncaptured={activeSession.n3UplinkPackets === undefined && activeSession.n3DownlinkPackets === undefined}
                    />
                    <MatrixRow
                      label="QFI / 5QI"
                      value={
                        activeSession.qosFlowId === undefined && activeSession.fiveQi === undefined
                          ? formatUncaptured(undefined)
                          : `QFI ${activeSession.qosFlowId ?? "—"} / 5QI ${activeSession.fiveQi ?? "—"}`
                      }
                      source={activeSession.sourceInterfaces.qosFlowId ?? "—"}
                      uncaptured={activeSession.qosFlowId === undefined && activeSession.fiveQi === undefined}
                    />
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </section>
    </div>
  );
}

function MatrixRow({ label, value, source, uncaptured }: { label: string; value: string; source: string; uncaptured?: boolean }) {
  return (
    <tr>
      <td className="py-1.5 pr-2 text-fg-dim font-mono">{label}</td>
      <td className={cn("py-1.5 pr-2 font-mono tabular-nums", uncaptured ? "italic text-fg-dim" : "text-fg")}>{value}</td>
      <td className="py-1.5 text-fg-dim font-mono">{source}</td>
    </tr>
  );
}


const CHIP_STYLE: Record<string, string> = {
  install: "border-signal-mint-border bg-signal-mint-bg text-signal-mint",
  activate: "border-signal-mint-border bg-signal-mint-bg text-signal-mint",
  remove: "border-signal-amber-border bg-signal-amber-bg text-signal-amber",
  deactivate: "border-signal-amber-border bg-signal-amber-bg text-signal-amber",
  report: "border-signal-cyan-border bg-signal-cyan-bg text-signal-cyan",
  application: "border-border bg-surface-1 text-fg-muted",
};

const CHIP_ACTION: Record<string, string> = {
  install: "install",
  activate: "activate",
  remove: "remove",
  deactivate: "deactivate",
  report: "report",
  application: "application",
};

/**
 * 一則政策訊息帶的規則／應用／決策標記。梯形圖的事件只帶前幾個；超過就一頁一頁向後端要
 * （與封包清單同一條規模紀律 —— 一個決策可以一次裝上任意多條規則，不能全塞進一個畫面）。
 */
function PolicyMarksPanel({
  frame,
  marks,
  onLoad,
}: {
  frame: number;
  marks: NonNullable<CallFlowEvent["policy"]>;
  onLoad?: (frame: number, offset: number) => Promise<PolicyChipPage>;
}) {
  const WINDOW = 50;
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<PolicyChipPage | null>(null);
  const [failed, setFailed] = useState(false);
  const paged = marks.total > marks.chips.length && onLoad !== undefined;
  useEffect(() => {
    if (!paged) return;
    let cancelled = false;
    setFailed(false);
    onLoad!(frame, offset)
      .then((p) => {
        if (!cancelled) setPage(p);
      })
      .catch(() => {
        if (!cancelled) setFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, [paged, onLoad, frame, offset]);
  const chips = paged && page && page.offset === offset ? page.chips : marks.chips;
  return (
    <div className="mb-2 rounded border border-border bg-surface-1 p-2 text-[11px]" data-testid="policy-marks">
      <p className="font-semibold text-fg-dim">{t("Rules, applications and decisions in this message ({n})", { n: marks.total })}</p>
      <div className="mt-1 flex flex-wrap gap-1">
        {chips.map((chip, i) => (
          <span
            key={`${chip.action}-${chip.name}-${i}`}
            className={cn("rounded border px-1.5 py-0.5 font-mono", CHIP_STYLE[chip.action] ?? CHIP_STYLE.application)}
            title={[chip.kind, chip.app && `app ${chip.app}`, chip.status, chip.failure && `failure ${chip.failure}`].filter(Boolean).join(" · ")}
          >
            {t(CHIP_ACTION[chip.action] ?? "application")} {chip.name}
            {chip.app && <span className="opacity-70"> · {chip.app}</span>}
            {chip.status && <span className="opacity-70"> · {chip.status}{chip.failure ? ` ${chip.failure}` : ""}</span>}
          </span>
        ))}
      </div>
      {paged && (
        <div className="mt-2">
          <Pager offset={offset} limit={WINDOW} total={marks.total} onChange={setOffset} what={t("marks")} />
          {failed && <p className="mt-1 text-signal-amber">{t("The next window could not be loaded.")}</p>}
        </div>
      )}
    </div>
  );
}
