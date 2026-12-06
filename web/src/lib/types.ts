// TypeScript Data Schema — 5G SA Session Correlation & Packet-Level Analyzer
// Phase 1: UI-only, backed by generated mock data (see lib/mock-data.ts)

export type TelecomDomain =
  | "ACCESS_N1_N2"
  | "CORE_SBI"
  | "USER_PLANE_N4_N3"
  | "CORE_DIAMETER"
  // 4G 與 IMS（2026-08-24）。**刻意不重用 5G 的三個** —— `ACCESS_N1_N2`
  // 這個名字對 4G 工程師是錯的（他看的是 S1-MME）。見 `callflow.py`。
  | "ACCESS_S1_EPS"
  | "BEARER_S11_S5S8"
  | "IMS_SIP"
  | "IMS_MEDIA_CONTROL"
  | "IMS_ENUM"
  // SGs（2026-09-12）：MME ↔ MSC/VLR。S1-MME 分頁也收它（SessionAnalysisView 的 ALSO_IN_TAB）。
  | "SGS_CSFB_SMS";

export type NetworkNode = "UE" | "gNB" | "AMF" | "SMF" | "UPF" | "AUSF";

export type PacketStatus = "SUCCESS" | "ERROR" | "INFO";

/** Which identity field the Telecom Target Filter is searching by. */
export type TargetType = "SUPI" | "MSISDN" | "IMEI" | "UE_IP" | "GUTI";

/** Derived summary state shown on Discovered Session cards. */
export type SessionStatus = "connected" | "rejected" | "mid-stream";

// Generic decode-tree node — shared by the Session Analysis Decode Inspector
// and the Data Mining Packet Details pane, so a packet only needs one tree.
export interface ProtocolNode {
  id: string;
  label: string;
  detail?: string;
  /** [start, end) byte offset into the packet's hexDump. Auto-assigned by
   *  lib/utils.ts:assignByteRanges when omitted from hand-authored seeds. */
  byteRange?: [number, number];
  children?: ProtocolNode[];
}

export interface RawPacket {
  frameNumber: number;
  timestamp: string; // ISO-8601 with microseconds
  epochMicroseconds: number;
  srcIp: string;
  /** 傳輸層的埠。**沒有傳輸層就是 undefined**（ARP／ICMP）——
   *  用 0 當佔位會讓下游分不出「真的是 0」與「沒看到」。 */
  srcPort?: number;
  dstIp: string;
  dstPort?: number;
  /** Wireshark 的 Protocol 顯示欄。**接真實資料後不能是封閉列舉** ——
   *  實際值是 `NGAP/NAS-5GS`、`SCTP`、`TCP` 這類任意字串，由 tshark 的
   *  呈現決定且會隨版本改寫。原本的 8 值 union 是 mock 階段的產物。 */
  protocol: string;
  /** 這一格是 IP 分片，完整的訊息在第幾格。**不是分片時 undefined。**
   *  tshark 對非最後一片只報 `IPv4`；那是它的實話，但讀的人會以為那是無關的
   *  IP 流量，而它其實是某則 SIP INVITE 的前半。 */
  reassembledIn?: number;
  /** 完整訊息那一格的協定（`SIP/SDP`）。 */
  fragmentOf?: string;
  /** 這格 ESP 的 SPI。**不是 ESP 時 undefined。** 封包清單靠它把加密的那幾列
   *  對回註冊裡談成的 SA，進而對回訂戶。 */
  espSpi?: number;
  length: number;
  info: string;
  /** 判不出來就是 undefined。**不預設塞 ACCESS_N1_N2** ——
   *  背景雜訊（DNS／NTP／ARP）本來就不屬於任何一個領域。 */
  domain?: TelecomDomain;
  correlatedSupi?: string;
  /** `correlatedSupi` 給人看的形式（沒有 SUPI 的訂戶是 `5G-S-TMSI …`）。沒有就顯示 `correlatedSupi`。 */
  correlatedLabel?: string;
  status: PacketStatus;
  /** 解碼樹。**接真實資料後是懶載入的** —— 一份擷取幾十萬格，不可能
   *  預先全解。還沒取到時是 undefined，UI 要說「載入中」而不是畫一棵空樹。 */
  decodeTree?: ProtocolNode[];
  /** 連續的小寫 hex，每 byte 兩個字元。同樣是懶載入；
   *  **後端目前還沒有 hex 輸出**，所以真實資料上一律 undefined。 */
  hexDump?: string;
}

export interface CallFlowEvent {
  id: string;
  frameNumber: number; // anchors to RawPacket.frameNumber — every event is a real captured frame
  supi: string; // which user's call flow this event belongs to — lets Session Analysis filter a multi-user capture down to one user
  timestamp: string;
  /** 網元角色（`AMF`）。**接真實資料後不能是封閉列舉** —— 真實核網不只
   *  六個網元（`nf.py` 的 PARTICIPANT_ORDER 有 16 個），而且角色推不出來
   *  時這裡就是一個 IP 位址。原本的 `NetworkNode` union 是 mock 階段的
   *  產物，與 `protocol` 那一欄同一個教訓。 */
  fromNode: string;
  toNode: string;
  /** 這則訊息屬於哪一段程序（那一段的 `startFrame`，後端 `callflow._render` 依成員算）。
   *  null＝不屬於任何一段；**鍵不存在**＝舊後端，畫面退回依格號範圍判斷。 */
  procedureStart?: number | null;
  /** 第幾次無線連線（後端 `connections.py`：InitialUEMessage 到釋放完成）。兩次連線之間的訊息是 null；
   *  **鍵不存在**＝這份擷取沒有 N2／S1 連線可切。 */
  connection?: number | null;
  messageName: string;
  interfaceName: string; // N1/N2/N4/N11/N12/N3 — kept for ladder labeling alongside domain
  /** 判不出來就是 undefined。**不預設塞 ACCESS_N1_N2** ——
   *  背景雜訊（DNS／NTP／ARP）本來就不屬於任何一個領域。 */
  domain?: TelecomDomain;
  status: PacketStatus;
  summary: string;
  /** Only for status === "ERROR": human-readable cause, annotated next to the ladder arrow. */
  causeText?: string;
  /**
   * Only for status === "ERROR": the plain-language explanation from the cause table.
   *
   * **Separate from `causeText`, not a fallback for it.** They answer different
   * questions - `causeText` is the citation (name, number, spec, clause), this is
   * what actually happened. The backend used to send whichever was available first,
   * and since the citation is always present this never arrived (T-LADDER-CAUSE).
   */
  causeExplanation?: string;
  /** Only for status === "ERROR": the most common root causes, from field experience. */
  causeCommon?: string[];
  /** Only for status === "ERROR": id of the Cause IE inside this event's decodeTree, so the
   *  Decode Inspector can auto-focus it instead of making the user hunt through the tree. */
  causeNodeId?: string;
  /** 這則訊息的身分是跟誰借的（`NGAP 載體` / `SBI 載體`）。
   *
   *  NAS 沒有自己的 UE ID —— 它算誰的取決於從哪個載體看到它。判錯的症狀是
   *  流程一分為二，兩條各自看起來都很合理。**推不出來時整個鍵不存在**，
   *  不是空字串:「沒有借」與「借了但不知道跟誰借」是兩件事。 */
  identitySource?: string;
  /** 這一格裡實際疊了哪些協定（`ngap,nas-5gs`）。線路視圖把同一格的多則
   *  訊息收攏成一列時，「裡面還有什麼」只有這裡講得出來。 */
  protocolStack?: string;
  /** 這次放掉 UE context 是誰先開口的：`ran`（gNB／eNB 送了 ReleaseRequest）
   *  或 `core`（AMF／MME 直接下 Command）。**線路事實，不是推論** —— 只在
   *  釋放的請求與命令那兩則事件上有。 */
  releaseInitiator?: "ran" | "core";
  /** 這次 RRC 連線是為了什麼（`mo-Signalling`／`mo-Data`／`emergency`…）。
   *  只在 InitialUEMessage 上有；名稱來自靜態表，不是 tshark 的字串。 */
  rrcEstablishmentCause?: string;
  /** 與前一則訊息的間隔（秒）。第一則沒有前一則，所以整個鍵不存在 ——
   *  **不填 0**，那會宣稱一個我們沒有觀測到的值。 */
  deltaSeconds?: number;
  /** 間隔超過門檻。3GPP 的 timer 逾時是秒級的，所以「隔了兩秒才回應」
   *  多半不是網路慢，是某一端等到 timer 到期。 */
  slow?: boolean;
  /** Diameter 的逐則路由事實（RFC 6733），只有 Diameter 事件有。
   *  `fromNode`／`toNode` 是線路上誰對誰；這幾個是訊息**自己宣稱**的邏輯路徑
   *  與交易身分 —— 有 DRA 時兩者本來就不同，DRA 視圖靠它們講出「這是哪一腿」。 */
  originHost?: string;
  destinationHost?: string;
  hopByHopId?: string;
  endToEndId?: string;
  /** 轉送者附上的 Route-Record（RFC 6733 §6.7.1）—— 有它就是中繼送出的那一腿。 */
  routeRecord?: string;
  sessionId?: string;
  /** 這則訊息帶的政策規則／應用／決策（後端 `policyview.event_policy`）：總數與前幾個標記。
   *  其餘一頁一頁取（`/policy-rules`），不一次全送。**沒有鍵＝這則訊息不是政策訊息。** */
  policy?: PolicyMarks;
}

/** 一個規則標記。`action` 是線路上說的動作，不是工具猜的。 */
export interface PolicyChip {
  action: string;
  kind: string;
  name: string;
  app?: string;
  status?: string;
  failure?: string;
}

export interface PolicyMarks {
  total: number;
  chips: PolicyChip[];
}

/**
 * One PDU Session's worth of cross-plane correlation. A SUPI can have several
 * of these (multi-PDU-session users) — Session Analysis groups them by
 * pduSessionId rather than assuming one session per user.
 *
 * `guti` is optional: a mid-stream capture (no Registration observed) never
 * saw the GUTI assignment, so it's genuinely unknown, not just omitted —
 * render "Uncaptured / N/A", don't fabricate a value.
 */
export interface CorrelationEntry {
  supi: string;
  pduSessionId: number;
  /** 底下每一格都是選用的。**接真實資料後這不是「懶得填」，是「這份擷取檔
   *  裡沒看到」** —— 一份只擷取到 N2 的檔案不會有 UE IP，一份沒擷取到
   *  PDUSessionResourceSetup 的不會有 UPF TEID。`guti` 原本就是這樣處理的
   *  （mid-stream 擷取沒看到 GUTI 指派），現在其餘欄位比照辦理：
   *  **顯示「Uncaptured / N/A」，不編一個值。** */
  guti?: string;
  sNssai?: { sst: number; sd?: string };
  dnn?: string;
  ueIp?: string;
  upfN3Teid?: string;
  gnbN3Teid?: string;
  /** N4 實際配發的 UPF F-TEID（PFCP Session Establishment Response）—— 與上面 NGAP
   *  承諾的並排。沒有 PFCP 的擷取檔（只抓 N2）就沒有這一格。 */
  upfN3TeidObserved?: string;
  /** 這條隧道上看到的 G-PDU 數（上行→UPF、下行→gNB）。**計數，不是 KPI。** */
  n3UplinkPackets?: number;
  n3DownlinkPackets?: number;
  qosFlowId?: number;
  fiveQi?: number;
  /** 每一格是從哪一則訊息看到的。**這是「平價版 NetScout」與「另一個猜測
   *  工具」的分界** —— 少了出處，這張表跟一個猜出來的表在畫面上完全一樣。 */
  sourceInterfaces: {
    supi?: string;
    guti?: string;
    pduSessionId?: string;
    sNssai?: string;
    dnn?: string;
    ueIp?: string;
    upfN3Teid?: string;
    gnbN3Teid?: string;
    upfN3TeidObserved?: string;
    n3UplinkPackets?: string;
    n3DownlinkPackets?: string;
    qosFlowId?: string;
  };
}

/**
 * Per-user identity registry — separate from RawPacket/CallFlowEvent because
 * MSISDN/IMEI/GUTI aren't literally repeated on every frame; this is what the
 * Telecom Target Filter searches, and what tells the UI a session is
 * mid-stream (no Registration ever captured, so identity fields may be
 * partially unknown).
 */
export interface SessionIdentity {
  supi: string;
  guti?: string;
  msisdn?: string;
  imei?: string;
  captureStatus: "complete" | "mid-stream";
}

export interface MockDataset {
  sessionIdentities: SessionIdentity[];
  callFlowEvents: CallFlowEvent[];
  correlationEntries: CorrelationEntry[];
  rawPackets: RawPacket[];
}

// ── 行為膠囊（2026-09-16，後端 `telcoladder/behavior.py`）──────────────────

/** 失敗前置鏈的一個節點。**同一段裡的先後，不是證實的因果。** */
export interface CausalNode {
  /** `origin`／`turning-point`／`first-failure`／`failure`。 */
  step: string;
  frame: number;
  label: string;
  roleFrom: string;
  roleTo: string;
  /** adapter 已讀出的非識別碼欄位（DNN、註冊型別、cause…）。不含 IMSI／SUPI／門號。 */
  keyParameters: Record<string, string>;
}

/** 一段程序重新編碼成與網元無關的行為契約。 */
export interface BehaviorRecord {
  id: string;
  /** 六類之一：registration／service-request／handover／voice／session／release。 */
  category: string;
  intentLabel: string;
  kind: string;
  family: string | null;
  direction: string | null;
  initiatorSide: string | null;
  outcome: string;
  cause: string | null;
  startFrame: number;
  endFrame: number;
  durationS: number;
  /** 只放量到的秒數；沒量到的鍵不存在。 */
  latencyBreakdown: Record<string, number>;
  /** 拿哪個閾值比、比哪個數字。慢不慢由畫面依使用者的閾值判（`kpiThresholds.ts`）。 */
  kpi: { threshold: string; value: number } | null;
  /** 只有失敗的行為有。 */
  causalChain: CausalNode[];
  memberFrames: number[];
  connection: number | null;
}

/** 「過慢」的閾值（秒），存在瀏覽器。 */
export interface KpiThresholds {
  handover: number;
  volte_pdd: number;
  registration: number;
}
