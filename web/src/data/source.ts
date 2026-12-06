/**
 * 資料來源介面 —— GUI 與後端之間唯一的接縫。
 *
 * 移植進來的時候，`SessionAnalyzer.tsx:15` 是這樣：
 *
 *     const { sessionIdentities, … } = mockData;   // 靜態 import
 *
 * 那一行是整個 GUI 與資料之間**唯一的耦合點** —— 底下 6 個元件與
 * `lib/utils.ts` 全是對那四個陣列的純函式運算。所以「換資料來源」不需要
 * 改元件，只需要換掉那一行拿到的東西。
 *
 * 這個檔就是那一行的替代品。
 *
 * ## 為什麼是 async
 *
 * `mockSource` 本來是同步的（編譯期常數），但 `apiSource` 一定要打 HTTP。
 * 介面統一成 async，代價是呼叫端要處理載入中／失敗兩個狀態 —— 那本來就
 * 該處理：大的真實 pcap 光是索引與解剖就要好一陣子，
 * 假裝資料立刻就緒才是說謊。
 *
 * ## 為什麼元件不自己 fetch
 *
 * `SessionAnalyzer` 保持「吃資料、不取資料」。載入／失敗／空狀態由外層的
 * `App` 負責。這樣元件仍然可以用假資料單獨測試，而且 Phase 3 換後端時
 * 不會碰到任何一個 View。
 */

import type {
  CallFlowEvent,
  CorrelationEntry,
  RawPacket,
  SessionIdentity,
  TelecomDomain,
} from "@/lib/types";
import type { DiscoveredSession } from "@/lib/utils";

/**
 * 封包清單的一頁。
 *
 * `offset` / `matched` 都是**篩選後**的序位與總數 —— 不是檔案裡的 frame 編號，
 * 也不是索引到的總格數。三個是不同的東西（後端 `index_json` 的註解講的是
 * 同一件事），混用的症狀是捲軸長度與內容對不上。
 */
export interface PacketPage {
  offset: number;
  rows: RawPacket[];
  /** 符合目前條件的總列數。捲軸的高度由它決定。 */
  matched: number;
  /** 已索引的格數。索引還在跑時它會一直長。 */
  indexed: number;
  /** 檔案裡真正的封包數。**可以是 null** —— capinfos 取不到時就是，
   *  這時不要在任何一側編一個分母出來。 */
  total: number | null;
  /** 索引撞到後端上限而截斷。撞到就要講，不能只顯示前面那些。 */
  truncated: boolean;
  /** 這個 tshark 沒給 Info 欄。整欄空白時要說出是這個原因，
   *  而不是讓人以為這份擷取檔沒有資料。 */
  infoUnavailable: boolean;
}

/**
 * 一次分析的完整結果。
 *
 * 形狀刻意等同 `lib/types.ts` 的 `MockDataset` —— 那個型別是 mock 階段
 * 想清楚的資料契約，Phase 3 起它就是**後端要產出的形狀**，引擎往這裡補，
 * 不是反過來讓介面遷就既有的 API。
 *
 * 不直接沿用 `MockDataset` 這個名字是因為它已經不只是 mock；但也不改
 * `lib/types.ts`，那個檔仍與 TelcoShark-Sandbox 逐位元組相同（見 PORTED.json）。
 */
/**
 * 一個 IP 的網元判定：角色與**判定依據**（工具講得出依據，使用者才反駁得了）。
 * `role` 為空字串代表**判不出、但有互斥證據**（`/identities` 的 `nf_contradictions`）：
 * 畫面顯示裸位址，`basis` 說明是哪兩個角色互斥。
 */
export interface NfMapEntry {
  role: string;
  basis: string;
}

export interface Dataset {
  sessionIdentities: SessionIdentity[];
  /**
   * IP → 網元角色（`/identities` 的 `nf_map`，引擎的 `resolve_roles_with_basis`）。
   * **判不出的 IP 不在表裡** —— 顯示裸 IP，不猜（標錯比不標糟）。
   */
  nfMap: Record<string, NfMapEntry>;
  callFlowEvents: CallFlowEvent[];
  correlationEntries: CorrelationEntry[];
  /**
   * 第一頁封包。**這不是全部** —— 其餘由 `loadPacketPage` 依捲動位置補。
   *
   * 名字沿用 mock 階段的 `rawPackets` 是刻意的：`lib/types.ts` 那份契約
   * 沒有改，改的是「誰負責把它填滿」。
   */
  rawPackets: RawPacket[];
  /** 第一頁連帶回來的總數與狀態。 */
  page: PacketPage;
  /**
   * 全母體的訂戶清單。
   *
   * **不可以由 `rawPackets` 就地聚合** —— 那只有一個視窗（幾百格），
   * 聚合出來會少報用戶，而且少得毫無徵兆：抽屜寫著「偵測到 2 個活躍會話」，
   * 看起來就像這份擷取檔只有兩個人。
   */
  discoveredSessions: DiscoveredSession[];
  /**
   * 每個訂戶最早出現在哪一格。
   *
   * 抽屜的「直達 Call Flow」與身分搜尋的「前往 Session Analysis」都要跳到
   * 某一格。原本的做法是 `packets.find(p => p.correlatedSupi === supi)` ——
   * 封包清單視窗化之後那個 find 只掃得到當前視窗，跳不到的人就靜默沒反應。
   */
  firstFrameBySupi: Record<string, number>;
  /**
   * 這份擷取檔裡**看得到有、但看不進去**的東西。
   *
   * `ciphered`：Security Mode Command 之後的 NAS 是加密的，只看得到它的
   * NGAP 載體。`protectedSuci`：SUCI 以 ECIES 保護，SUPI 原理上取不出來。
   *
   * **一定要呈現。** 引擎算得出來、CLI 也印了（`⚠ 另有 N 則 NAS 訊息已加密`），
   * 但 GUI 若不說，畫面就給出一個「一切都在這裡」的假象 —— 而程序切段讓
   * 那個假象更強:它列出一份乾淨的程序清單，讀起來像完整交代。
   * `unknown-dnn` fixture 就是這個情境:PDU 建立被拒，但整段加密看不到，
   * 畫面只顯示「註冊 ✓」。
   */
  invisible: { ciphered: number; protectedSuci: number };
  /**
   * 工具為了讀懂這份擷取檔自己多做的事，一行一則、每則都講依據。
   *
   * **一定要呈現。** 自動調整解碼方式而不告訴使用者，等於讓他無法反駁
   * 工具的判斷 —— 而工具的判斷會錯。空陣列代表預設解碼就夠了。
   */
  autoDecode: string[];
  /**
   * 這份擷取檔裡**真的有**的協定，連同各自的 display filter。
   *
   * 原本是 `DataMiningView` 裡一份寫死的四個 5G 協定清單，還自帶
   * 「SBI 其實要打 http2」這種對照。Diameter adapter 落地之後它就過期了 ——
   * 而症狀是**封包清單上看得到 Diameter，卻沒有任何一個快篩鈕點得出來**。
   *
   * 現在由後端依 adapter 自己宣告的 `DISPLAY_FILTER` 產生（`/flows`）。
   * 加一個 adapter 不必再改前端；沒有那個協定的擷取檔也不會出現空鈕。
   */
  protocolFilters: ProtocolFilter[];
  /**
   * 這份擷取檔裡**真的有**的身分類別，以及每個值屬於哪個訂戶。
   *
   * 同一個教訓的另一半：身分搜尋的下拉選單原本寫死五個 5G 類別
   * （含一個永遠是 N/A 的 5G-GUTI），於是 Diameter 的 IMPI／IMPU／Session-Id
   * 抽得出來卻搜不到。
   *
   * `supis` 由引擎給 —— 「這個 IMPI 屬於誰」是關聯的結果，前端拿身分清單
   * 自己湊等於在瀏覽器裡重寫一次 union-find。
   */
  identityKinds: IdentityKind[];
}

/** 一個協定的快篩鈕。`filter` 是 adapter 自己宣告的 tshark display filter。 */
export interface ProtocolFilter {
  name: string;
  label: string;
  filter: string;
}

/** 一個身分類別，以及這份擷取檔裡它的值。 */
export interface IdentityKind {
  kind: string;
  label: string;
  values: Array<{ value: string; raw: string; supis: string[] }>;
}

/** 梯形圖的一條泳道。順序由後端依 `nf.PARTICIPANT_ORDER` 排好。 */
export interface CallFlowParticipant {
  /** 網元角色（`AMF`）。**推不出角色時是 IP 位址** —— 那時 `known` 為 false。 */
  id: string;
  known: boolean;
  /** 線路位址（裸匯出時是主機名本身）。泳道副標用。 */
  address?: string;
  /** Diameter 視圖才有：這個位址從頭到尾只用過的那一個 Origin-Host。
   *  **中繼用過好幾個，那時是 null 而 `ambiguous` 為 true** —— 挑一個就是猜，
   *  而猜錯的樣子是 DRA 那條泳道與 MME 合併、圖看起來完全合理。 */
  host?: string | null;
  ambiguous?: boolean;
  /** 預設收合組（後端 `lanes.lane_group`）：核網同名網元的多個位址同一組，手機與基地台一台一組。
   *  **只影響顯示** —— 泳道 id 與事件的 from/to 仍是一台一條。舊後端沒有這欄時一條一組。 */
  group?: string;
}

/** 一段程序 —— 一次註冊、一次 PDU 建立。xDR 的一列。
 *
 *  **只帶邊界與結局，不帶訊息** —— 事件在 `CallFlow.events` 裡，畫面依
 *  frame 範圍過濾。兩邊各存一份訊息會漂移，而且白白多送一份。 */
export interface CallFlowProcedure {
  kind: string;
  outcome: "success" | "failure" | "incomplete" | "ended-by-user" | "cancelled";
  /** 終端 cause（最後一則失敗的）。 */
  cause: string | null;
  /** 起因（第一則失敗的）。**只在與終端不同時才有** —— ki-mismatch 的終端
   *  cause 是零資訊量的「協定錯誤」，起因才是「SQN 不同步」。 */
  firstFailure: string | null;
  pduSessionId: string | null;
  startFrame: number;
  endFrame: number;
  messages: number;
  failures: number;
  durationS: number;
  /** 「落在擷取結尾附近，可能只是截到一半」之類的但書。空字串＝沒有。 */
  note: string;
  /** 世代（5g／4g／interworking／ims／diameter／other）與類別（`procedures.TAXONOMY`）。 */
  family: string;
  category: string;
  /** 5G 註冊的型別（`nas5gs.REGISTRATION_TYPES` 的 slug）；非註冊段 null。 */
  registrationType: string | null;
  /** 方向（`procedures.DIRECTIONS`）：跨系統的換手與移動才有，其餘 null。**有方向就是互通世代。** */
  direction?: string | null;
  /** 觸發者（`procedures.TRIGGERS`）：只有 service request 有（`ue`／`network`），其餘 null。 */
  trigger?: string | null;
  /** 線路上唯一的 DNN／APN。沒帶或不唯一是 null。 */
  dnn?: string | null;
  /** 誰開的這一段（後端 `procedures` 看開段訊息的送出者）：`radio`（手機或基地台）／`core`；判不出是 null。 */
  initiatorSide?: string | null;
}

/** 一次無線連線：基地台發起的 InitialUEMessage 到釋放完成（後端 `connections.py`）。 */
export interface RadioConnection {
  index: number;
  startFrame: number;
  endFrame: number;
  messages: number;
  /** false＝擷取裡沒看到這次連線的釋放完成。 */
  released: boolean;
  /** 這次連線裡開頭的程序種類，依先後、不重複。 */
  kinds: string[];
  /** 膠囊的意圖（第一筆行為的）、結局（最嚴重的）、第一筆失敗的 cause。沒有行為時是 null。 */
  intentLabel: string | null;
  outcome: string | null;
  cause: string | null;
  durationS: number;
}

/** 一個訂戶的梯形圖資料。 */
export interface CallFlow {
  events: CallFlowEvent[];
  /** 這個訂戶的程序段，依起始 frame 排序。
   *
   *  少了它，一份長擷取裡同一個人的三次註冊會攤在同一條梯形圖上 ——
   *  而工程師問的是程序級的問題。 */
  procedures: CallFlowProcedure[];
  participants: CallFlowParticipant[];
  /** true＝照封包路徑畫；false＝照協定語意畫（NAS 畫在 UE↔AMF）。 */
  wire: boolean;
  /** 這份擷取檔裡有、但接不到這位訂戶身上的領域。 */
  uncorrelatedDomains: TelecomDomain[];
  /** 只在通話梯形圖上有：這一次是不是完整端到端、多接了幾則、哪幾格沒有依據接上。 */
  endToEnd?: { full: boolean; related: Record<string, number>; unattributedFrames: number[] };
  /** 一次次無線連線。沒有 N2／S1 連線的擷取是空陣列。 */
  connections?: RadioConnection[];
  /** 行為膠囊（後端 `behavior.py`）：意圖、結局、時延拆解、失敗的前置鏈。 */
  behaviors?: import("@/lib/types").BehaviorRecord[];
}

// ── Gm 的 IPsec（2026-09-08）──────────────────────────────────────────
//
// **這一層回答「這條 ESP 是誰的」，不回答「內容是什麼」。** IK/CK 是 USIM 從 K
// 與 RAND 算出來的，從來不上線；唯一能從擷取檔拿到金鑰的位置是 Cx 的
// Multimedia-Auth Answer（AVP 625／626），那是另一支介面。畫面要把這個界線
// 講清楚 —— 一個說「解不開」的工具，與一個默默給不出東西的工具，是兩件事。

export interface SecurityAssociation {
  spi: number;
  spiHex: string;
  /** 送往這條 SA 的端點。 */
  sender: string;
  /** 配發這個 SPI 的端點（流量的收方）。 */
  receiver: string;
  port: number | null;
  /** 加密演算法。`null` 代表宣告裡沒講。 */
  ealg: string | null;
  alg: string | null;
  /** 宣告它的那一格。 */
  frame: number;
  subscriber: string | null;
  /** **只有明講 `ealg=null` 時才是 true。** 沒宣告演算法不算可讀。 */
  readable: boolean;
  espFrames: number;
}

export interface Ipsec {
  present: boolean;
  associations: SecurityAssociation[];
  espTotal: number;
  /** 線路上有、但沒有任何註冊宣告過的 SPI。常見原因是註冊在擷取開始前就完成了。 */
  unmatchedSpis: number[];
  unmatchedFrames: number;
}

// ── 通話（2026-09-08）─────────────────────────────────────────────────
//
// 看 VoLTE 的人問的是「誰打給誰、通了沒、講多久、誰掛的」，而梯形圖與工作
// 階段表都以訂戶為軸。**全部由後端算**（`/api/<sid>/calls`，`telcoladder/calls.py`）：
// 結局與 KPI 沿用 `procedures` 的判定，這裡只排版。

export interface CallRow {
  /** 把手：`c:3`，`loadCallLadder` 吃這個。 */
  id: string;
  flowId: number;
  /** 主叫的原始位址（INVITE 的 `From`）。**這一端才是關聯鍵。** */
  caller: string | null;
  /** 主叫門號。**位址沒宣告是電話號碼時是 null** —— IMSI 推導的 IMPU
   *  user part 是一串數字卻不是號碼，硬給會被拿去撥。 */
  callerMsisdn: string | null;
  /** 這個號碼是從哪裡來的：`p-asserted-identity`（網路認證後斷言，RFC 3325）
   *  或 `from`（主叫自己填的）。**兩者可信度不同**，所以號碼旁邊要說得出
   *  是哪一種；判不出號碼時是 null。 */
  callerMsisdnSource: "p-asserted-identity" | "from" | null;
  /** 斷言出現在哪一格 —— 使用者要回去看原文時靠這個。 */
  callerMsisdnFrame: number | null;
  /** 網路斷言的主叫身分原文（`P-Asserted-Identity`）。 */
  callerAsserted: string | null;
  /** 主叫要求的隱私（`Privacy: id`＝來電號碼隱藏）。**與「網路不知道號碼」
   *  是兩件事**：網路斷言了，只是被叫看不到。 */
  callerPrivacy: string | null;
  /** 被叫的原始位址（`Request-URI` 或 `To`）。**只是事實，不是關聯鍵。** */
  callee: string | null;
  calleeMsisdn: string | null;
  subscriber: string | null;
  outcome: "success" | "failure" | "incomplete" | "ended-by-user" | "cancelled";
  cause: string | null;
  /** INVITE 的最終回應碼（200／486／487／503…）。沒等到就是 null。 */
  finalStatus: number | null;
  /** 撥出到第一個 180／183。沒量到是 null，**不是 0**。 */
  ringS: number | null;
  /** 撥出到 200 OK。 */
  answerS: number | null;
  /** 200 OK 到 BYE。沒接通就是 null。 */
  talkS: number | null;
  /** `caller` | `callee` —— 誰掛的（BYE 的 From tag 比對；CANCEL 永遠是主叫）。 */
  releasedBy: string | null;
  messages: number;
  failures: number;
  startFrame: number;
  endFrame: number;
  startTs: number;
  /** 第一則與最後一則 SIP 的絕對時間（epoch 秒）。**0 是「沒有絕對時間」的哨兵值。** */
  absStart: number;
  absEnd: number;
  durationS: number;
  /** 兩端各自宣告的接取（`volte`／`vonr`／`vowifi`）。沒宣告是 null，不猜。 */
  callerAccess: string | null;
  calleeAccess: string | null;
  note: string;
  /** B2BUA 每換一次 Call-ID 就是一腿；ICID 相同而且時間重疊的腿是同一通。 */
  legs: number;
  icid: string | null;
  /** 比對 HSS／計費用的**國際**號碼（不含 `+`）。本地形式不補國碼，所以可能是 null。 */
  callerNumber: string | null;
  calleeNumber: string | null;
  /** 完整端到端會多接上幾則（H.248／Diameter／ENUM）。梯形圖預設不含。 */
  related: { megaco: number; diameter: number; enum: number } | null;
  /** 通話期間沒有依據接上任何人的 Diameter（多半是請求沒被抓到的答覆）。 */
  unattributed: number | null;
}

// ── 政策鏈路與應用對應（P4）──────────────────────────────────────────
//
// **全部由後端算**（`/api/<sid>/policy`、`/appmap`，`telcoladder/policyview.py`）：判定在
// `policychain`／`appmap`，這裡只有形狀。畫面只排版；沒有任何一個數字或一個「斷了」是瀏覽器算的。
// 每一份清單都是視窗（offset／limit）加總數 —— 與封包清單同一條規模紀律。

/** 一段的狀態。`ok` 之外都是要看的；`not-visible` 是這份擷取的極限，不是網路的錯，畫面畫成空心。 */
export type PolicyStatus = "ok" | "rejected" | "unanswered" | "not-pushed" | "mismatch" | "not-visible" | "not-seen";

export interface PolicyStage {
  stage: "decision" | "push" | "enforcement";
  status: PolicyStatus;
  /** 點下去要看的封包（斷在哪、被誰拒絕）。沒有就是空陣列。 */
  frames: number[];
  hops: number;
  /** 這一段最慢的一跳（秒）。沒有跳是 null。這是一個數字，不是「過慢」的判定。 */
  maxSeconds: number | null;
  /** 為什麼看不到（`not-visible`／`not-seen` 才有）。 */
  why: string | null;
}

export interface PolicyFinding {
  code: "C1" | "C2" | "C3" | "C4" | "C5" | "C6";
  frames: number[];
  summary: string;
  session: string;
  /** 只在單條明細才有（規則名、兩邊的位元組、cause 表名稱…）。 */
  detail?: Record<string, unknown>;
}

export interface PolicySessionRow {
  id: string;
  interface: string;
  kind: "policy" | "pfcp";
  supi: string | null;
  ueIpv4: string | null;
  apn: string | null;
  frames: [number, number];
  pairedWith: string | null;
  rules: number;
  chain: PolicyStage[];
  findings: PolicyFinding[];
}

export interface PolicyPage {
  present: boolean;
  totals: { sessions: number; pfcpSessions: number; rows: number; withFindings: number; findings: Record<string, number> };
  matched: number;
  offset: number;
  limit: number;
  code: string;
  sessions: PolicySessionRow[];
  notVisible: string[];
  applicationList: { source: string; entries: number } | null;
}

export interface PolicyHop {
  hop: string;
  requestFrame: number;
  answerFrame: number | null;
  request: string;
  answer: string | null;
  seconds: number | null;
  outcome: "accepted" | "rejected" | "unanswered";
}

export interface PolicyRuleEvent {
  stage: string;
  hop: string;
  frame: number;
  outcome: string | null;
  text: string;
}

export interface PolicyRule {
  name: string;
  kind: string;
  n4: string;
  linkedBy: string[];
  events: PolicyRuleEvent[];
}

export interface PolicySessionDetail {
  kind: "policy" | "pfcp";
  id: string;
  interface: string;
  supi: string | null;
  ueIpv4: string | null;
  apn: string | null;
  frames: [number, number];
  startInCapture: boolean;
  enforcement: { pfcpSession: string | null; joinedBy: string | null; ambiguousWith: string[]; whyNot: string | null };
  chain: PolicyStage[];
  hops: PolicyHop[];
  n4Hops: PolicyHop[];
  findings: PolicyFinding[];
  rulesTotal: number;
  rulesOffset: number;
  rules: PolicyRule[];
  notVisible: string[];
}

export interface PolicyChipPage {
  total: number;
  offset: number;
  chips: import("@/lib/types").PolicyChip[];
}

export interface AppIdentifier {
  name: string;
  kind: string;
  hops: string[];
  firstFrame: number;
  frames: number[];
  sessions: number;
  sessionIds: string[];
  /** `ok`、`A1`、`A2`、`A3`；沒選清單時是 null（只列出擷取檔供應了什麼）。 */
  verdict: string | null;
  flags: string[];
  matchedEntry: { name: string; kind: string; dpi: string; line: number } | null;
  normalisedBy: string[];
}

export interface AppFinding {
  code: "A1" | "A2" | "A3" | "A4" | "A5" | "A6";
  identifier: string;
  kind: string;
  hops?: string[];
  firstFrame?: number;
  sessionIds?: string[];
  listLine?: number;
  summary: string;
}

export interface AppMapResult {
  list: { source: string; entries: number } | null;
  findingsTotal: number;
  counts: Record<string, number>;
  matched: number;
  offset: number;
  identifiers: AppIdentifier[];
  notSeen: Array<{ name: string; kind: string; dpi: string; line: number }>;
  notSeenTotal: number;
  findings: AppFinding[];
}

/**
 * 載入中的進度。**文字與百分比都是伺服器算好的**（`viewer._step_progress`）—— 首頁佇列與這裡
 * 畫的是同一個結果。`percent` 是 null 代表這一步讀不出位置，只能報經過秒數，不編一個數字。
 */
export interface LoadProgress {
  text: string;
  percent: number | null;
}

export interface Calls {
  /** false＝這份檔一則 SIP 都沒有。**與「有 SIP 但零通電話」是兩件事** ——
   *  後者是真實情況（只抓到註冊、或通話在擷取開始前就建立了）。 */
  present: boolean;
  sipMessages: number;
  calls: CallRow[];
  totals: { calls: number; answered: number; failed: number; endedByUser: number; incomplete: number };
}

// ── Diameter 流程（2026-09-07）────────────────────────────────────────
//
// DRA 維運人員看的那一面：不以訂戶為主軸，以 Session-Id／transaction／跳為單位。
// **全部由後端算**（`/api/<sid>/diameter-flows`，`telcoladder/diameterflows.py`）：
// 結局沿用 `procedures` 的判定，這裡只排版。

/** 一則 answer 的結果。`name` 查不到表時是 null —— 「未收錄」要看得出來。 */
export interface DiameterResult {
  frame: number;
  failure: boolean;
  code?: number;
  table?: string;
  name?: string | null;
}

/** 一跳：同一對 peer、同一個 Hop-by-Hop Id 的 Request／Answer。 */
export interface DiameterLeg {
  requestFrame: number | null;
  answerFrame: number | null;
  hopByHopId: string | null;
  from: string;
  to: string;
  fromAddress: string;
  toAddress: string;
  originHost: string | null;
  destinationHost: string | null;
  routeRecord: string | null;
  result: DiameterResult | null;
  answered: boolean;
}

/** 同一個 End-to-End Id 的全部跳 —— 一則請求走過的整條路。 */
export interface DiameterTransaction {
  endToEndId: string | null;
  command: string;
  relayed: boolean;
  hops: number;
  outcome: "success" | "failure" | "incomplete";
  result: DiameterResult | null;
  legs: DiameterLeg[];
}

export interface DiameterFlowRow {
  /** 把手：`d:3`，`loadDiameterCallFlow` 吃這個。 */
  id: string;
  kind: "session" | "peer";
  sessionId: string | null;
  interface: string | null;
  applicationId: number | null;
  commands: string[];
  subscriber: string | null;
  originHost: string | null;
  destinationHost: string | null;
  /** 線路上的端點順序（第一筆 transaction 走過的路）。中繼那一格是位址，不冒用名字。 */
  path: string[];
  relayed: boolean;
  hops: number;
  outcome: "success" | "failure" | "incomplete";
  /** 結局的白話（引擎的英文原文，與訂戶頁的程序段同一份）。 */
  cause: string | null;
  /** 出處：名稱、號碼、規範（`causes.describe`，與語言無關）。表格上放這個。 */
  causeCitation: string | null;
  /** 白話，依請求語言。**與 citation 是兩欄，不是 fallback**。 */
  causeExplanation: string | null;
  note: string;
  messages: number;
  transactions: number;
  failures: number;
  unanswered: number;
  startFrame: number;
  endFrame: number;
  startTs: number;
  durationS: number;
  /** 逐跳明細。**表格那份沒有這個鍵** —— 它與訊息數等比成長，而 DRA 的擷取檔
   *  正是訊息最多的那種（帶明細時，一次回應會長到好幾 MB 以上）。
   *  打開一列時用 `loadDiameterFlow(id)` 單獨取。 */
  transactionList?: DiameterTransaction[];
}

export interface DiameterEndpoint {
  address: string;
  role: string | null;
  host: string | null;
  hosts: string[];
  ambiguous: boolean;
}

export interface DiameterFlows {
  /** false＝這份檔一則 Diameter 都沒有（與「有但分不出來」是兩件事）。 */
  present: boolean;
  messages: number;
  flows: DiameterFlowRow[];
  endpoints: Record<string, DiameterEndpoint>;
  totals: { flows: number; sessions: number; peer: number; relayed: number; failures: number; unanswered: number };
}

// ── 首屏總覽（2026-09-05）─────────────────────────────────────────────
//
// 給第一眼看這份檔的人。**全部由後端算**（`/api/<sid>/overview`，
// `telcoladder/overview.py`）：瀏覽器只看得到一頁封包與一個訂戶的梯形圖，
// 在這裡聚合「整份檔的失敗數」會隨載入狀態改變 —— 一份 24 個訂戶、7 個失敗
// 的擷取檔，在還沒點過任何訂戶時畫面寫著 0 個異常，而且不報錯。
//
// **沒有分數。** 沒有 0–100 的健康度：那個數字的權重是編的，而編出來的數字
// 在畫面上跟量出來的一樣可信。`verdict` 只是「最差的那盞燈」。

/** 一個訂戶的把手與名字。`handle` 是 SUPI 數字或 `kind:raw`（`mapIndex.subscriberHandle` 的寫法）。 */
export interface OverviewSubscriberRef {
  handle: string;
  label: string;
  /** 這個人第一次撞到這張卡的 cause 的那一格（只有失敗卡上的把手有）。 */
  frame?: number;
}

/**
 * 這個 cause（或這段程序）的失敗落在哪一對端點之間。
 *
 * **沒有訂戶時，這是唯一答得出「是誰」的東西。** 節點層級的 Diameter 失敗
 * （CER/CEA 依規範不帶 Session-Id 也不帶 User-Name）永遠沒有訂戶，而
 * 「3 次 · 0 個訂戶」回答不了任何人的問題。名字來自 `Endpoint.label()` ——
 * 判得出角色就是角色（`MME`），判不出就是位址或主機名。
 */
export interface OverviewPeer {
  src: string;
  dst: string;
  /** 這一對第一次出現的那一格。 */
  frame: number;
}

/** 同一個 cause 的失敗歸成一張卡。 */
export interface OverviewCause {
  key: string;
  /** 第一則失敗的訊息名（`UplinkNASTransport ▸ Authentication failure`）。 */
  message: string;
  protocol: string;
  /** 出處：`Synch failure (#21) — 3GPP TS 24.501 §9.11.3.2`；查不到時是「還沒收錄」那句；
   *  沒有 cause 的失敗（純靠訊息名判定）是 null。 */
  citation: string | null;
  known: boolean;
  /** cause 表的白話。**沒有就是 null**，畫面不補一句自己寫的。 */
  explanation: string | null;
  /** cause 表裡**人寫的現場常見根因** —— 不是本工具對這份檔的建議。 */
  commonCauses: string[];
  count: number;
  frames: number[];
  subscribers: OverviewSubscriberRef[];
  /** 這個 cause 出現在哪些端點之間。**沒有訂戶時這是唯一的答案。** */
  peers: OverviewPeer[];
  /** 貼回 Wireshark 用的 display filter。格數太多時是 null —— 截斷過的
   *  filter 看起來完全正常，而它少撈的那些格沒有地方會說。 */
  displayFilter: string | null;
}

export interface OverviewProcedure {
  kind: string;
  /** 方向與觸發者（2026-09-13 起不再寫在 kind 裡）—— 名字由 `procedureName` 組回來。 */
  direction?: string | null;
  trigger?: string | null;
  subscriber: OverviewSubscriberRef | null;
  startFrame: number;
  endFrame: number;
  /** 終端原因（最後一則失敗的白話）。 */
  cause: string | null;
  /** 起因（第一則失敗的）。**只在與終端不同時才有**。 */
  firstFailure: string | null;
  pduSessionId: string | null;
  failures: number;
  durationS: number;
  note: string;
  /**
   * 這段程序裡依序出現的幾個 cause 命中了 cause 表的順序規則。
   *
   * **這是整頁唯一一句「這代表什麼」。** 它不是工具推的，是 cause 表裡人寫的
   * 判斷，條件是那幾個號碼**依序**出現在同一段程序裡；`frames` 是觀測到的那
   * 幾格，讀的人可以自己去對。沒有出處條號 —— 沒有任何規範寫「這兩個號碼連
   * 在一起代表什麼」，編一個就是假引用。
   */
  sequence: { causes: number[]; frames: number[]; says: string } | null;
  displayFilter: string | null;
  /** 這段程序的失敗落在哪些端點之間 —— 沒有訂戶的那幾列不能只剩一個破折號。 */
  peers: OverviewPeer[];
}

/** 這份檔**看不見什麼**。永遠顯示在結論之前 —— 少了它，一份只抓到 N2 的檔會被讀成「核網沒有失敗」。 */
export interface OverviewNotVisible {
  cipheredNas: number;
  protectedSuci: number;
  /** null＝沒量（capinfos 取不到），不是 0。 */
  framesNotDecoded: number | null;
  onlyN2: boolean;
  undecodedTraffic: Array<{ protocol: string; frames: number; port: number | null; decodeAsHint: string | null }>;
  /** 引擎已經寫好的句子（coverage、自動解碼、trace 旁路）。原樣顯示。 */
  notes: string[];
}

export interface Overview {
  verdict: "red" | "amber" | "green" | "empty";
  subscribers: { total: number; red: number; amber: number; green: number; unattributedFlows: number };
  procedures: { total: number; success: number; failure: number; incomplete: number; "ended-by-user": number; cancelled: number };
  events: { failures: number; unanswered: number; retrans: number };
  notVisible: OverviewNotVisible;
  causes: OverviewCause[];
  failedProcedures: OverviewProcedure[];
  /** 場景盤點：同一種程序一列，結局逐項計數（後端 `overview._scenario_rows`）。有失敗的排前。 */
  scenarioSummary: OverviewScenario[];
  /** 封包清單「只看失敗訊息」的 filter（frame 編號）。沒有失敗是 null。 */
  failuresDisplayFilter: string | null;
}

export interface OverviewScenario {
  key: string;
  kind: string;
  family: string | null;
  category: string | null;
  direction: string | null;
  trigger: string | null;
  total: number;
  success: number;
  failure: number;
  incomplete: number;
  endedByUser: number;
  cancelled: number;
  /** 最常見的終端 cause —— 引擎給的原句。沒有失敗是 null。 */
  topCause: string | null;
  /** 「看時序圖」要落的那一格：第一次失敗的段，沒失敗就是第一段。 */
  sampleFrame: number;
  subscriber: OverviewSubscriberRef | null;
}

/** 一條生效中的 decode-as 規則。`origin` 決定畫面上怎麼標、能不能刪。 */
export interface DecodeAsRule {
  rule: string;
  /**
   * `default`＝adapter 宣告的（協定本身的定義）；`shipped`＝隨程式出貨的
   * 已驗證經驗；`auto`＝這次自動偵測的；`user`＝你設定的。
   *
   * 前兩者在畫面上都標「內建預設」，但意義不同 —— `shipped` 是某個網路的
   * 實務經驗，只在它真的多解出訊息時才生效。
   */
  origin: string;
  selector: string;
  protocol: string;
  /** `shipped` 專用：在哪份擷取檔上驗證過的。 */
  note?: string;
}

export interface DecodeAsState {
  rules: DecodeAsRule[];
  /** 這次自動偵測到、但還不在出貨清單裡的規則。 */
  promotable: string[];
  /** 被關掉的內建規則。**要看得到，否則「關掉」是單行道。** */
  disabled: string[];
  /** 使用者規則存在哪 —— 畫面要講出來，否則他不知道去哪改或刪。 */
  configPath: string;
  /** 出貨清單的位置（版控裡的檔）。 */
  shippedPath: string;
}

export interface DataSource {
  /** 給人看的名字，出現在載入中與錯誤訊息裡。 */
  readonly label: string;
  /**
   * 這個來源**還給不出來**的東西，一句話說清楚。
   *
   * 沒接的欄位一律回空陣列，而空陣列在 UI 上長得跟「真的沒有」一模一樣 ——
   * Session Analysis 會顯示「此 Domain 目前沒有信令事件」，而那句話是錯的。
   * **錯的解釋比沒有解釋更糟**，所以這裡讓來源自己講。
   */
  readonly notice?: string;
  /** `onProgress`：解析進行中的進度（文字與百分比都由伺服器算好，`viewer._step_progress`）。 */
  load(onProgress?: (progress: LoadProgress) => void): Promise<Dataset>;

  /**
   * 取封包清單的一段。**每個來源都要實作** —— 包含 mock。
   *
   * 讓 mock 也走視窗化這條路是刻意的：元件裡若留「全記憶體」與「視窗化」
   * 兩套分支，其中一套永遠沒人在真實資料上走過。代價是 mock 多幾行分頁
   * 程式碼，換到的是**只有一條路徑會被實際執行**。
   */
  loadPacketPage(offset: number, limit: number): Promise<PacketPage>;

  /**
   * 套用 display filter。之後的 `loadPacketPage` 都只會回符合的列。
   *
   * 語法錯誤**丟例外**，訊息是後端原樣轉述的 tshark 輸出（含指到出錯
   * 位置的 caret）。我們不自己寫 filter 驗證器 —— 那等於維護第二套語法
   * 知識，一定漂移（後端 `_handle_refilter` 的註解講的是同一件事）。
   */
  applyDisplayFilter(expr: string): Promise<void>;

  /**
   * 只看某個訂戶的封包；null = 取消。
   *
   * 與 `applyDisplayFilter` 是**兩個獨立條件、會疊加**，不是互相取代 ——
   * 「鎖定一個人但看他的某一種協定」是實際的用法。後端原本共用一個
   * `keep_frames` 而後設的會靜默丟掉先設的，已於 `8aaaa8c` 拆開。
   */
  focusIdentity(supi: string | null): Promise<void>;

  /**
   * 一個訂戶的梯形圖。**懶載入、而且限縮在一個人** —— 整份擷取檔的訊息
   * 可能有幾十萬則，一個訂戶通常是幾十到幾百則。
   */
  loadCallFlow(supi: string): Promise<CallFlow>;
  /** 一個訂戶的 Mermaid 文字（`/mermaid`，與 CLI `analyze -o flow.mmd` 同一個繪製）。範例資料沒有。 */
  loadMermaid?(supi: string): Promise<string>;

  /**
   * Diameter 流程表：整份檔以 Session-Id／peer 對為單位、逐跳配好。**每個來源
   * 都要實作** —— mock 沒有 Diameter，就回 `present: false` 的空表，不要丟例外：
   * 「這份檔沒有 Diameter」是一個正常狀態，畫面要能說出來。
   */
  /**
   * 通話清單：整份檔以「誰打給誰」為軸。**每個來源都要實作** —— 沒有 SIP 就回
   * `present: false` 的空表，不要丟例外：那是一個正常狀態，畫面要說得出來。
   */
  loadCalls(): Promise<Calls>;

  /**
   * Gm 上談成的 IPsec SA。**每個來源都要實作** —— 沒有就回 `present: false`
   * 的空表，不丟例外。
   */
  loadIpsec(): Promise<Ipsec>;

  /** 一通電話的梯形圖（`/callflow?call=c:N`）。與 `loadCallFlow` 同一種 `CallFlow`。 */
  loadCallLadder(handle: string, full?: boolean): Promise<CallFlow>;

  loadDiameterFlows(): Promise<DiameterFlows>;

  /**
   * 政策鏈路（`/policy`）：整份檔的總數加一個視窗的列。**每個來源都要實作** —— 沒有政策訊息就回
   * `present: false`，不丟例外：「這份檔沒有 Gx／Sd／N7」是正常狀態，畫面要說得出來。
   */
  loadPolicy(offset: number, limit: number, code: string): Promise<PolicyPage>;
  /** 一條政策鏈路的明細，含一個視窗的規則（`/policy?session=<id>`）。 */
  loadPolicySession(id: string, rulesOffset: number): Promise<PolicySessionDetail>;
  /** 一條政策鏈路的梯形圖（`/callflow?policy=<id>`）。與 `loadCallFlow` 同一種 `CallFlow`。 */
  loadPolicyLadder(id: string): Promise<CallFlow>;
  /** 一則訊息的規則標記，一個視窗（`/policy-rules`）。梯形圖列只帶前幾個。 */
  loadPolicyRules(frame: number, offset: number): Promise<PolicyChipPage>;
  /** 應用對應的結果（`/appmap`）。沒選清單時只列擷取檔供應了哪些識別名稱。 */
  loadAppMap(offset: number, verdict: string): Promise<AppMapResult>;
  /** 把使用者在頁面裡選的本機清單檔交給**這台機器上的**程序（記憶體內，不落地、不外送）。 */
  setAppList(name: string, text: string): Promise<AppMapResult>;
  clearAppList(): Promise<AppMapResult>;

  /**
   * 一條 Diameter 流程，**含逐跳明細**。表格那份刻意不帶（見
   * `DiameterFlowRow.transactionList`）—— 明細限縮在一條流程，與 `loadCallFlow`
   * 限縮在一個訂戶是同一條紀律。
   */
  loadDiameterFlow(handle: string): Promise<DiameterFlowRow>;

  /**
   * 一條 Diameter 流程的梯形圖（`/callflow?diameter=d:N`）。與 `loadCallFlow`
   * 同一種 `CallFlow` —— DRA 視圖不另養一份梯形圖，畫面共用 `SessionAnalysisView`。
   */
  loadDiameterCallFlow(handle: string): Promise<CallFlow>;

  /**
   * 首屏總覽：整份檔的燈號、程序結局、失敗卡。**每個來源都要實作**，
   * 而且要對**全母體**算 —— 對視窗算會隨捲動改變（見 `Overview` 的說明）。
   */
  loadOverview(): Promise<Overview>;

  /** 目前生效中的 decode-as 規則。 */
  loadDecodeAs(): Promise<DecodeAsState>;

  /**
   * 換掉使用者的 decode-as 規則並**整份重跑**。
   *
   * 規則不合法時丟例外，訊息是 tshark 自己說的 —— 與 display filter
   * 同一條原則：不自己寫語法檢查。
   */
  applyDecodeAs(
    rules: string[],
    options?: { disabled?: string[]; promote?: string[] },
  ): Promise<void>;

  /**
   * 一格的原始位元組（連續小寫 hex）。**懶載入** —— 一份擷取幾十萬格，
   * 不可能預先全取。沒有這個能力的來源不用實作（mock 的 hex 是編譯期就
   * 有的）；取不到就回 null，UI 說「此來源尚未提供」而不是畫一片空白。
   */
  loadFrameBytes?(frame: number): Promise<string | null>;

  /**
   * 一格的解碼樹。同樣是**懶載入**，理由與 `loadFrameBytes` 相同。
   * 取不到就回 null，UI 說「尚未載入」而不是畫一棵空樹。
   */
  loadDecodeTree?(frame: number): Promise<import("@/lib/types").ProtocolNode[] | null>;
  /**
   * 解碼樹那條路**少做了什麼**（後端 `/decode` 的 `note`）。目前只有一種：tshark 的
   * 兩趟分析在這種檔（TS 32.423 XML）上跑不起來、退回單趟，沒有跨格重組標註。
   * 少了標註的樹與完整的樹長得一模一樣，所以要說出來。沒有就 null。
   */
  decodeNote?(): string | null;
}

/**
 * 這一頁該用哪個來源。
 *
 * **有工作階段就用真實資料。** Phase 2／3 期間預設是 mock、要加
 * `?source=api` 才看得到真的 —— 那個預設在當時是對的（逐項開發時不想讓
 * 示範壞掉），現在是錯的：使用者開了一份自己的擷取檔，畫面卻顯示三個
 * 虛構訂戶，而且沒有任何徵兆說那是假的。
 *
 * 所以反過來：頁面上有 `data-sid` 就走 API，`?source=mock` 才明確要範例
 * 資料（開發與 demo 用）。
 *
 * `data-sid` 由 `viewer.py:app_page()` 注入到 `<script>` 標籤上 —— sid 放在
 * 路徑與標籤裡而不是 cookie，是刻意的（localhost 的 cookie 不分 port，
 * 這台機器上每個服務都讀得到）。
 */
export function currentSid(): string | null {
  const script = document.querySelector<HTMLScriptElement>("script[data-sid]");
  return script?.dataset.sid ?? null;
}

/**
 * 伺服器綁在非迴圈位址時的門票（`viewer.app_page()` 注在同一個 `<script>` 上）。
 * 沒有就是 null —— 本機模式沒有這回事，一個標頭都不多送。
 */
export function currentToken(): string | null {
  const script = document.querySelector<HTMLScriptElement>("script[data-sid]");
  return script?.dataset.token ?? null;
}

export function wantsApiSource(): boolean {
  const asked = new URLSearchParams(window.location.search).get("source");
  if (asked === "mock") return false;
  if (asked === "api") return true;
  return currentSid() !== null;
}
