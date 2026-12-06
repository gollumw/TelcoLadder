/**
 * `/api/<sid>/index` 的一列 → `RawPacket`。
 *
 * 這裡是「後端說的話」與「介面需要的形狀」之間的翻譯層。刻意抽成純函式：
 * 沒有 fetch、沒有狀態，好推理也好在瀏覽器主控台裡單獨試。
 *
 * **有些欄位後端還給不出來。** 那些一律留 undefined，不填佔位值 ——
 * 這個專案的紅線是「沒觀測到就說沒觀測到，不編一個看起來合理的值」，
 * 而在型別上假裝有資料是同一件事的另一種寫法。
 */

import type { CallFlowEvent, CorrelationEntry, RawPacket, TelecomDomain } from "@/lib/types";
import type { DiscoveredSession } from "@/lib/utils";
import type { Overview, OverviewSubscriberRef } from "./source";

/** `/index` 回的一列。欄位名是後端 `viewer.index_json` 決定的。 */
export interface IndexRow {
  n: number;
  t: number;
  epoch: number;
  src: string;
  dst: string;
  proto: string;
  len: number;
  info: string;
  /** 傳輸層的埠。**null 代表沒有**（ARP／ICMP），不是 0。 */
  sport: number | null;
  dport: number | null;
  /** dissector 短名的堆疊，如 `sll:ethertype:ip:sctp:ngap:nas-5gs`。 */
  stack: string;
  /** 這一格是 IP 分片，完整的訊息在第幾格。**不是分片時整個鍵不存在。** */
  frag_in?: number;
  /** 完整訊息那一格的協定（`SIP/SDP`）。 */
  frag_of?: string;
  /** 這格 ESP 的 SPI。**不是 ESP 時整個鍵不存在。** */
  spi?: number;
}

/**
 * 協定堆疊 → 電信領域。
 *
 * **用 dissector 短名判斷，不用 Protocol 顯示欄。** 顯示欄是 Wireshark 的
 * 呈現決定（`NGAP/NAS-5GS` 還是別的寫法會隨版本改寫），堆疊裡有沒有 `ngap`
 * 則是那格封包的事實 —— 專案的 `test_packets.py` 早就記過這個教訓。
 *
 * 判不出來時回 undefined，**不預設塞 ACCESS_N1_N2** —— 背景雜訊（DNS、NTP、
 * ARP）本來就不屬於任何一個領域，硬塞會讓 Domain 分頁出現不相干的封包。
 */
export function domainFromStack(stack: string): TelecomDomain | undefined {
  const layers = new Set(stack.split(":"));
  if (layers.has("ngap") || layers.has("nas-5gs")) return "ACCESS_N1_N2";
  if (layers.has("pfcp") || layers.has("gtp")) return "USER_PLANE_N4_N3";
  if (layers.has("http2")) return "CORE_SBI";
  if (layers.has("diameter")) return "CORE_DIAMETER";
  if (layers.has("sip")) return "IMS_SIP";
  return undefined;
}

/** epoch 秒 → ISO-8601（微秒精度）。後端給的是浮點秒。 */
export function isoFromEpoch(epoch: number): string {
  const ms = Math.floor(epoch * 1000);
  const micros = Math.round((epoch * 1_000_000) % 1000);
  const base = new Date(ms).toISOString().replace("Z", "");
  return `${base}${String(micros).padStart(3, "0")}Z`;
}

/**
 * 一列 → 一個 `RawPacket`。
 *
 * `correlatedSupi` 與 `status` 不在這裡決定 —— 它們要靠 `/flows` 的
 * session 列（見 `attachFlowFacts`），因為「這格屬於誰」是關聯分析的結果，
 * 不是封包本身看得出來的。
 */
export function rowToPacket(row: IndexRow): RawPacket {
  return {
    frameNumber: row.n,
    timestamp: isoFromEpoch(row.epoch),
    epochMicroseconds: Math.round(row.epoch * 1_000_000),
    srcIp: row.src,
    dstIp: row.dst,
    // 後端給 null 就是真的沒有傳輸層。型別已改成選用，所以這裡不用
    // 轉型也不用填 0 —— UI 會顯示 `IP` 而不是 `IP:0`。
    srcPort: row.sport ?? undefined,
    dstPort: row.dport ?? undefined,
    protocol: row.proto,
    length: row.len,
    info: row.info,
    domain: domainFromStack(row.stack),
    status: "INFO",
    // **分片列其實是某則訊息的前半。** tshark 對非最後一片只報 IPv4，而那些格
    // 可能佔一份 SIP over UDP 擷取檔的四成 —— 不說的話讀的人會當成無關流量。
    ...(row.frag_in !== undefined
      ? { reassembledIn: row.frag_in, fragmentOf: row.frag_of ?? "" }
      : {}),
    ...(row.spi !== undefined ? { espSpi: row.spi } : {}),
    // decodeTree / hexDump 是懶載入的，這裡刻意不填。
  };
}

/** `/flows` 的一條 session（只取這裡用得到的欄位）。 */
export interface FlowSession {
  /** 這條流程在 `analysis.flows` 裡的位置（後端 `_row_json` 的 `id`）。
   *  沒有訂戶鍵的那一列靠它組出把手 —— 見 `subscriberHandle`。 */
  id: number;
  frames: number[];
  failure_frames: number[];
}

/** `/flows` 給的訂戶把手。`kind === "supi"` 時 raw 就是 SUPI 數字；其他種類
 *  （5G-S-TMSI、NGAP UE ID）raw 帶著連線範圍前綴，label 是給人看的。 */
export interface FlowIdentity {
  kind: string;
  raw: string;
  label: string;
}

/**
 * 前端在各處傳遞的「訂戶把手」：SUPI 就是數字本身（既有契約，`?supi=`）；
 * 沒有 SUPI 的訂戶是 `kind:raw`（與後端 `/select` 與 `/callflow?identity=` 同一種寫法）。
 * **2026-09-05 之前只認 `SUPI ` 開頭的標題** —— 真實網路多數訂戶只有 5G-S-TMSI，
 * 它們的列在 `/flows` 裡存在，抽屜卻一個都不顯示。
 */
export function subscriberHandle(sub: FlowSubscriber): string | null {
  if (sub.identity) {
    return sub.identity.kind === "supi" ? sub.identity.raw : `${sub.identity.kind}:${sub.identity.raw}`;
  }
  // **沒有訂戶鍵的那一列用流程位置當把手**（`flows:3,4`，後端的
  // `identities.FLOW_HANDLE_PREFIX`）。Diameter 的 CER/CEA 與 DWR 依規範不帶
  // Session-Id 也不帶 User-Name —— 那是節點之間的事，不屬於任何人。在此之前
  // 這一列沒有把手，於是**梯形圖點不進去**，而那正是 DRA 工程師整天在看的
  // 東西。
  if (!sub.grouped && sub.sessions.length > 0) {
    return `flows:${sub.sessions.map((session) => session.id).join(",")}`;
  }
  return sub.title.startsWith("SUPI ") ? sub.title.slice(5).trim() : null;
}

export function subscriberLabel(sub: FlowSubscriber): string {
  return sub.identity?.label ?? sub.title;
}

export function handleIsSupi(handle: string): boolean {
  return !handle.includes(":");
}

/** 這個把手指的是「表上那一列流程」而不是一個人。 */
export function handleIsFlows(handle: string): boolean {
  return handle.startsWith("flows:");
}

export interface FlowSubscriber {
  title: string;
  identity?: FlowIdentity | null;
  grouped: boolean;
  /** 抽屜分組（後端 `activity.ACTIVITIES`）：`call`／`ims`／`session`／`flows`。舊後端沒有這欄。 */
  activity?: string;
  /** 這個訂戶自己的 SIP 請求宣告過的接取（`volte`／`vonr`／`vowifi`）。沒宣告是空陣列。 */
  access?: string[];
  /** 它參與的通話把手（`c:N`，與 `/calls` 同一組）。 */
  calls?: string[];
  /** 這個訂戶最早那則訊息的絕對時間（epoch 秒）。
   *  **0.0 是哨兵值，代表沒有絕對時間** —— 不是 1970 年。 */
  start: number;
  sessions: FlowSession[];
}

/**
 * 把關聯分析的結果貼回封包上：這格屬於誰、這格是不是失敗。
 *
 * **就地修改傳進來的陣列**，因為呼叫端剛做出它、還沒交給任何人。
 *
 * `title` 形如 `SUPI 001011234567891` 或 `amf_ue_ngap_id 2.0.0.3|3.0.0.4/14`。
 * 只有 SUPI 那種才是真的「訂戶」—— 其餘是「有流程但認不出是誰」，
 * 那時不設 `correlatedSupi`，讓 UI 照它既有的方式呈現為未關聯，
 * 而不是把一個內部識別碼冒充成訂戶號碼。
 */
export function attachFlowFacts(packets: RawPacket[], subscribers: FlowSubscriber[]): void {
  const handleOf = new Map<number, string>();
  const labelOf = new Map<number, string>();
  const failed = new Set<number>();

  for (const sub of subscribers) {
    const handle = sub.grouped ? subscriberHandle(sub) : null;
    const label = subscriberLabel(sub);
    for (const session of sub.sessions) {
      for (const frame of session.failure_frames) failed.add(frame);
      if (!handle) continue;
      for (const frame of session.frames) {
        handleOf.set(frame, handle);
        labelOf.set(frame, label);
      }
    }
  }

  for (const packet of packets) {
    const handle = handleOf.get(packet.frameNumber);
    if (handle) {
      packet.correlatedSupi = handle;
      // 顯示用：SUPI 直接是數字；其他種類帶著類別名（`5G-S-TMSI 1-0-…`），
      // 不把內部識別碼冒充成訂戶號碼。
      packet.correlatedLabel = labelOf.get(packet.frameNumber);
    }
    if (failed.has(packet.frameNumber)) packet.status = "ERROR";
    else if (handle) packet.status = "SUCCESS";
  }
}

/**
 * `/flows` 的訂戶列 → 抽屜要的 `DiscoveredSession`。
 *
 * **為什麼不沿用 `computeDiscoveredSessions(packets)`。** 那個函式是對
 * 傳進去的封包陣列做聚合，在 mock 階段成立（陣列就是全部），接了真實
 * 資料之後不成立 —— 封包清單是視窗化的，一次只有幾百格。拿視窗聚合會
 * 少報訂戶，而且少得毫無徵兆：抽屜寫著「偵測到 2 個活躍會話」，看起來
 * 就像這份擷取檔只有兩個人。
 *
 * `/flows` 是伺服器端對**全母體**算出來的，本來就有這個數字。
 *
 * `packetCount` 用的是**不重複的 frame 數**而不是 `messages` —— 一格封包
 * 可以帶多則訊息（NGAP 內嵌 NAS、一個 TCP frame 多個 HTTP/2 stream），
 * 而抽屜那一欄的標題是「封包數」。拿訊息數填會比實際格數多，看起來完全合理。
 *
 * `absTimeAvailable` 為 false 時 `start` 是 0.0 的哨兵值。這時回 NaN 而不是
 * 0 —— 0 會被格式化成「距離擷取開始 0 秒」，是個看起來很合理的謊；NaN 讓
 * 呈現層有機會說「無絕對時間」。
 */
export function subscribersToSessions(
  subscribers: FlowSubscriber[],
  absTimeAvailable: boolean,
): DiscoveredSession[] {
  const out: DiscoveredSession[] = [];
  for (const sub of subscribers) {
    // 每一個**有訂戶鍵**的組都是一個人 —— SUPI 只是其中一種。標籤帶著類別名，
    // 不把內部識別碼冒充成訂戶號碼（`attachFlowFacts` 同理）。
    //
    // **未歸戶那一桶也列出來**（2026-09-06）：它不是一個人，但它是這份擷取檔
    // 裡真實存在的訊令 —— Diameter 的節點維護、任何接不上訂戶鍵的 session。
    // 之前它被跳過，於是工作階段表上看得到那一列、抽屜裡沒有、梯形圖打不開。
    const handle = subscriberHandle(sub);
    if (!handle) continue;
    const frames = new Set<number>();
    let hasError = false;
    for (const session of sub.sessions) {
      for (const frame of session.frames) frames.add(frame);
      if (session.failure_frames.length) hasError = true;
    }
    out.push({
      supi: handle,
      label: subscriberLabel(sub),
      identityKind: sub.identity?.kind ?? (sub.grouped ? "supi" : "flows"),
      activity: sub.activity ?? (sub.grouped ? "session" : "flows"),
      access: sub.access ?? [],
      callIds: sub.calls ?? [],
      hasSupi: handleIsSupi(handle),
      packetCount: frames.size,
      hasError,
      firstSeenEpoch: absTimeAvailable ? Math.round(sub.start * 1_000_000) : NaN,
    });
  }
  return out;
}

/**
 * 每個訂戶最早出現在哪一格。
 *
 * 這件事必須由 `/flows`（全母體）回答，不能由當前的封包視窗回答 ——
 * 要跳過去的那一格，多半正好不在你現在看的那幾百格裡。
 */
export function firstFrameBySupi(subscribers: FlowSubscriber[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const sub of subscribers) {
    const handle = subscriberHandle(sub);
    if (!handle) continue;
    for (const session of sub.sessions) {
      for (const frame of session.frames) {
        if (out[handle] === undefined || frame < out[handle]) out[handle] = frame;
      }
    }
  }
  return out;
}

// ── 梯形圖 ──────────────────────────────────────────────────

/** `/callflow` 回的一則事件。欄位名由後端 `viewer.callflow_json` 決定。 */
export interface CallFlowProcedureJson {
  kind: string;
  outcome: "success" | "failure" | "incomplete" | "ended-by-user" | "cancelled";
  cause: string | null;
  first_failure: string | null;
  pdu_session_id: string | null;
  start_frame: number;
  end_frame: number;
  messages: number;
  failures: number;
  duration_s: number;
  note: string;
  // 2026-09-11：世代／類別（`procedures.TAXONOMY`）與 5G 註冊型別 —— 分組靠它們。
  family: string | null;
  category: string | null;
  registration_type: string | null;
  // 2026-09-13：方向與觸發者從 kind 名稱移成欄位。
  direction?: string | null;
  trigger?: string | null;
  dnn?: string | null;
  initiator_side?: string | null;
}

export function toCallFlowProcedure(p: CallFlowProcedureJson) {
  return {
    kind: p.kind,
    outcome: p.outcome,
    cause: p.cause,
    firstFailure: p.first_failure,
    pduSessionId: p.pdu_session_id,
    startFrame: p.start_frame,
    endFrame: p.end_frame,
    messages: p.messages,
    failures: p.failures,
    durationS: p.duration_s,
    note: p.note,
    // 舊後端沒有這三欄時歸「other」—— 分組照常，只是組名是「其他」，不是消失。
    family: p.family ?? "other",
    category: p.category ?? "other",
    registrationType: p.registration_type ?? null,
    direction: p.direction ?? null,
    trigger: p.trigger ?? null,
    dnn: p.dnn ?? null,
    initiatorSide: p.initiator_side ?? null,
  };
}

export interface CallFlowEventJson {
  id: string;
  frame: number;
  ts: number;
  abs_ts: number;
  from: string;
  to: string;
  name: string;
  protocol: string;
  /** 參考點代號（N1／N2／N11…）。**推不出來時是 null** —— 後端刻意留空
   *  而不是猜一個（`telcoladder/interfaces.py`）。 */
  interface: string | null;
  domain: TelecomDomain | null;
  status: "SUCCESS" | "ERROR";
  /** 只有失敗事件有。文字來自 `data/causes/*.yaml` 的靜態查表。 */
  cause_text?: string;
  cause_explanation?: string;
  cause_common?: string[];
  /** 身分是跟哪個載體借的。NAS 沒有自己的 UE ID（CLAUDE.md §3.4）。 */
  identity_source?: string;
  /** 這一格實際疊了哪些協定（`ngap,nas-5gs`）。只在線路視圖有。 */
  protocols?: string;
  /** 這次釋放是誰先開口的（`ran`／`core`）。只在釋放的請求與命令那兩則上有。 */
  release_initiator?: "ran" | "core";
  /** 這次 RRC 連線是為了什麼（`mo-Signalling`…）。只在 InitialUEMessage 上有。 */
  rrc_establishment_cause?: string;
  /** 與前一則的間隔（秒）。**第一則沒有這個鍵**，不是 0。 */
  delta?: number;
  /** 間隔超過 `viewer.SLOW_GAP`。 */
  slow?: boolean;
  /** 這則訊息屬於哪一段（段的 `start_frame`）；不屬於任何一段是 null。 */
  procedure?: number | null;
  connection?: number | null;
  /** Diameter 的逐則路由事實（`callflow._render`）。只有 Diameter 事件有。 */
  origin_host?: string;
  destination_host?: string;
  hop_by_hop_id?: string;
  end_to_end_id?: string;
  route_record?: string;
  session_id?: string;
  /** 政策訊息才有：規則標記的總數與前幾個。 */
  policy?: { total: number; chips: import("@/lib/types").PolicyChip[] };
}

/**
 * 後端的一則事件 → `CallFlowEvent`。
 *
 * `interfaceName` 在推不出來時給空字串而不是編一個 —— 呈現層不畫標籤。
 * 沒有標籤的箭頭仍然帶著協定與兩端角色，讀的人自己判斷得出來；一個錯的
 * 代號則會讓他不再自己判斷。
 *
 * `causeNodeId` **刻意不給**。它要指到解碼樹裡那個 Cause IE 的節點 id，
 * 而那些 id 是這一層依路徑產生的（`toProtocolNodes`）—— 後端要算出同一
 * 條路徑得先知道哪個 PDML 節點是 Cause。還沒做，所以不給；少了它只是
 * 解碼樹不會自動展開到 Cause，不會顯示錯的東西。
 */
export function toCallFlowEvent(event: CallFlowEventJson, supi: string): CallFlowEvent {
  return {
    id: event.id,
    frameNumber: event.frame,
    supi,
    timestamp: isoFromEpoch(event.abs_ts),
    fromNode: event.from,
    toNode: event.to,
    messageName: event.name,
    interfaceName: event.interface ?? "",
    domain: event.domain ?? undefined,
    status: event.status,
    // `summary` 在 mock 裡是一句人寫的說明。真實資料沒有那種東西，
    // **不編一句** —— 失敗事件有 cause 解釋可放，其餘留空。
    summary: event.cause_text ?? "",
    ...(event.cause_text ? { causeText: event.cause_text } : {}),
    // 白話與常見根因是**另外兩個欄位**，不是 causeText 的替代品 ——
    // 前者是出處、後者是「實際發生了什麼」（見 types.ts 的說明）。
    ...(event.cause_explanation ? { causeExplanation: event.cause_explanation } : {}),
    ...(event.cause_common?.length ? { causeCommon: event.cause_common } : {}),
    // **後端沒給就整個鍵不存在**，不是填空字串或 0 —— 與 `Sourced` 那邊
    // 同一條原則（沒觀測到就說沒觀測到）。`delta` 特別要小心:0 是一個
    // 合法的間隔值，用 `??` 以外的寫法會把它當成「沒有」。
    ...(event.identity_source ? { identitySource: event.identity_source } : {}),
    ...(event.protocols ? { protocolStack: event.protocols } : {}),
    ...(event.release_initiator ? { releaseInitiator: event.release_initiator } : {}),
    ...(event.rrc_establishment_cause ? { rrcEstablishmentCause: event.rrc_establishment_cause } : {}),
    ...(event.delta !== undefined ? { deltaSeconds: event.delta } : {}),
    ...(event.slow !== undefined ? { slow: event.slow } : {}),
    ...(event.procedure !== undefined ? { procedureStart: event.procedure } : {}),
    ...(event.connection !== undefined ? { connection: event.connection } : {}),
    ...(event.origin_host ? { originHost: event.origin_host } : {}),
    ...(event.destination_host ? { destinationHost: event.destination_host } : {}),
    ...(event.hop_by_hop_id ? { hopByHopId: event.hop_by_hop_id } : {}),
    ...(event.end_to_end_id ? { endToEndId: event.end_to_end_id } : {}),
    ...(event.route_record ? { routeRecord: event.route_record } : {}),
    ...(event.session_id ? { sessionId: event.session_id } : {}),
    ...(event.policy ? { policy: event.policy } : {}),
  };
}

// ── PDU Session 關聯矩陣 ────────────────────────────────────

/** 一個帶出處的值。**後端沒觀測到的欄位整個鍵不存在**，不是給 null。 */
interface SourcedJson {
  value: string;
  frame: number;
  source: string;
}

export interface PduSessionJson {
  supi: string;
  pduSessionId: number;
  ueIp?: SourcedJson;
  dnn?: SourcedJson;
  sst?: SourcedJson;
  fiveQi?: SourcedJson;
  qosFlowId?: SourcedJson;
  upfN3Teid?: SourcedJson;
  gnbN3Teid?: SourcedJson;
  upfN3TeidObserved?: SourcedJson;
  n3UplinkPackets?: SourcedJson;
  n3DownlinkPackets?: SourcedJson;
}

function sourceLine(field: SourcedJson | undefined): string | undefined {
  return field ? `${field.source}（frame ${field.frame}）` : undefined;
}

function asNumber(field: SourcedJson | undefined): number | undefined {
  if (!field) return undefined;
  const n = Number(field.value);
  // **解不出數字就當成沒有**，不要退回 0 —— 0 是合法的 QFI 與 SST。
  return Number.isFinite(n) ? n : undefined;
}

/**
 * 後端的一條 PDU Session → `CorrelationEntry`。
 *
 * 沒觀測到的欄位一律留 undefined，讓呈現層顯示「Uncaptured / N/A」。
 * **不要在這裡補預設值** —— 那是把「沒看到」翻譯成「看到了，是這個」。
 */
export function toCorrelationEntry(row: PduSessionJson): CorrelationEntry {
  const sst = asNumber(row.sst);
  return {
    supi: row.supi,
    pduSessionId: row.pduSessionId,
    sNssai: sst === undefined ? undefined : { sst },
    dnn: row.dnn?.value,
    ueIp: row.ueIp?.value,
    upfN3Teid: row.upfN3Teid?.value,
    gnbN3Teid: row.gnbN3Teid?.value,
    upfN3TeidObserved: row.upfN3TeidObserved?.value,
    n3UplinkPackets: asNumber(row.n3UplinkPackets),
    n3DownlinkPackets: asNumber(row.n3DownlinkPackets),
    qosFlowId: asNumber(row.qosFlowId),
    fiveQi: asNumber(row.fiveQi),
    // GUTI 還沒抽 —— 留空，呈現層會顯示 Uncaptured / N/A。
    sourceInterfaces: {
      sNssai: sourceLine(row.sst),
      dnn: sourceLine(row.dnn),
      ueIp: sourceLine(row.ueIp),
      upfN3Teid: sourceLine(row.upfN3Teid),
      gnbN3Teid: sourceLine(row.gnbN3Teid),
      upfN3TeidObserved: sourceLine(row.upfN3TeidObserved),
      n3UplinkPackets: sourceLine(row.n3UplinkPackets),
      n3DownlinkPackets: sourceLine(row.n3DownlinkPackets),
      qosFlowId: sourceLine(row.qosFlowId),
    },
  };
}

// ── 解碼樹 ──────────────────────────────────────────────────

/** `/decode` 回的節點。欄位名由後端 `DecodeNode.to_json()` 決定。 */
export interface DecodeNodeJson {
  name: string;
  label: string;
  /** 原始位元組的 hex。**給 hex 面板用的，不是給樹用的**（見 `toProtocolNodes`）。 */
  value: string;
  /** 解讀後的值，只在它講出 `label` 沒講的事時才存在（後端判定）。 */
  detail?: string;
  /** 這個節點在整格封包裡的位元組區間。PDML 沒給時這兩個鍵不存在。 */
  pos?: number;
  size?: number;
  children: DecodeNodeJson[];
}

/**
 * 後端的解碼樹 → `ProtocolNode`。
 *
 * 兩個要對上的東西：
 *
 * **`id` 必須在整棵樹裡唯一且穩定。** 後端的 `name` 是 filter 名稱
 * （`nas-5gs.mm.message_type`），同一棵樹裡會重複出現 —— 拿它當 id，
 * `ProtocolTree` 的「選中節點自動展開祖先鏈」就會展錯枝，而且看起來很合理。
 * 所以用路徑（`f12-0.3.1`）：唯一、穩定、而且看得出位置。
 *
 * **`byteRange` 是 `[start, end)`。** 後端給的是 `pos` + `size`。
 * 少了任一個就不給區間 —— UI 不高亮，**不猜**：高亮錯的位元組比不高亮更糟。
 */
export function toProtocolNodes(
  nodes: DecodeNodeJson[],
  frame: number,
  path = "",
): import("@/lib/types").ProtocolNode[] {
  return nodes.map((node, index) => {
    const here = path ? `${path}.${index}` : String(index);
    return {
      id: `f${frame}-${here}`,
      label: node.label,
      // **解讀後的值，不是 hex。** 後端只在它講出 label 沒講的事時才送
      // （`decode.py` 的 `_adds_information`），所以多數節點沒有這個 key。
      //
      // 這裡原本吃 `node.value`（原始 hex），註解還寫著「Wireshark 也這樣」——
      // **那句話是錯的**。Wireshark 的樹只有 showname；位元組在下方的 hex
      // 面板，選欄位時高亮。樹上再放一次 hex 只是把這一欄浪費掉，還把 JSON
      // 內容擠成一串 `2276616c…`。
      //
      // `byteRange` 原本餵 Data Mining 的 Bytes 面板做高亮；那個面板已拿掉
      // （讀信令的人不看 hex，卻讓解碼樹只剩半寬），**目前沒有讀者**。留著是因為
      // 它由後端的 pos/size 直接換算、幾乎沒有成本，Bytes 視圖回來時不必重寫。
      detail: node.detail || undefined,
      byteRange:
        node.pos !== undefined && node.size !== undefined
          ? ([node.pos, node.pos + node.size] as [number, number])
          : undefined,
      children: node.children.length
        ? toProtocolNodes(node.children, frame, here)
        : undefined,
    };
  });
}

// ── 首屏總覽 ──────────────────────────────────────────────

/** `/overview` 的訂戶把手：與 `/flows` 的 `identity` 同一個形狀。 */
export interface OverviewRefJson {
  kind: string;
  raw: string;
  label: string;
  frame?: number;
}

export interface OverviewJson {
  verdict: "red" | "amber" | "green" | "empty";
  subscribers: { total: number; red: number; amber: number; green: number; unattributed_flows: number };
  procedures: { total: number; success: number; failure: number; incomplete: number; "ended-by-user": number; cancelled: number };
  events: { failures: number; unanswered: number; retrans: number };
  not_visible: {
    ciphered_nas: number;
    ecies_protected_suci: number;
    frames_not_decoded: number | null;
    only_n2: boolean;
    undecoded_traffic: Array<{ protocol: string; frames: number; port: number | null; decode_as_hint: string | null }>;
    coverage_notes: string[];
    inferred_joins?: string[];
    auto_decode: string[];
    trace_sidecar: string[];
    narrowed: string[];
  };
  causes: Array<{
    key: string;
    message: string;
    protocol: string;
    citation: string | null;
    known: boolean;
    explanation: string | null;
    common_causes: string[];
    count: number;
    frames: number[];
    subscribers: OverviewRefJson[];
    peers: OverviewPeerJson[];
    display_filter: string | null;
  }>;
  failed_procedures: Array<{
    procedure: string;
    direction?: string | null;
    trigger?: string | null;
    subscriber_ref: OverviewRefJson | null;
    start_frame: number;
    end_frame: number;
    cause: string | null;
    first_failure: string | null;
    pdu_session_id: string | null;
    failures: number;
    duration_s: number;
    note: string;
    peers: OverviewPeerJson[];
    sequence: { causes: number[]; frames: number[]; says: string } | null;
    display_filter: string | null;
  }>;
  scenario_summary?: Array<{
    key: string; kind: string; family: string | null; category: string | null;
    direction: string | null; trigger: string | null;
    total: number; success: number; failure: number; incomplete: number; ended_by_user: number; cancelled: number;
    top_cause: string | null; sample_frame: number; subscriber_ref: OverviewRefJson | null;
  }>;
  failures_display_filter?: string | null;
}

interface OverviewPeerJson {
  src: string;
  dst: string;
  frame: number;
}

/** 與 `subscriberHandle` 同一條規則：SUPI 是數字本身，其餘是 `kind:raw`。 */
export function refToSubscriber(ref: OverviewRefJson): OverviewSubscriberRef {
  return {
    handle: ref.kind === "supi" ? ref.raw : `${ref.kind}:${ref.raw}`,
    label: ref.label,
    ...(ref.frame !== undefined ? { frame: ref.frame } : {}),
  };
}

/**
 * cause 表的散文是**給 CLI／Markdown 的原文**，用 `**粗體**` 標記重點
 * （既有慣例，四個現有條目就是這樣寫的）。瀏覽器顯示純文字，把標記拿掉 ——
 * 只動排版，不動一個字。與 `not_visible` 那幾句走同一條處理。
 */
function plain(text: string): string {
  return text.replace(/\*\*/g, "");
}

export function toOverview(body: OverviewJson): Overview {
  const nv = body.not_visible;
  return {
    verdict: body.verdict,
    subscribers: {
      total: body.subscribers.total,
      red: body.subscribers.red,
      amber: body.subscribers.amber,
      green: body.subscribers.green,
      unattributedFlows: body.subscribers.unattributed_flows,
    },
    procedures: body.procedures,
    events: body.events,
    notVisible: {
      cipheredNas: nv.ciphered_nas,
      protectedSuci: nv.ecies_protected_suci,
      framesNotDecoded: nv.frames_not_decoded,
      onlyN2: nv.only_n2,
      undecodedTraffic: (nv.undecoded_traffic ?? []).map((u) => ({
        protocol: u.protocol,
        frames: u.frames,
        port: u.port,
        decodeAsHint: u.decode_as_hint,
      })),
      // 四組都是引擎寫好的句子，順序：自動調整 → 旁路事實 → 收窄 → coverage。
      // 它們是給 CLI／Markdown 的原文，帶 `**粗體**` 標記；瀏覽器顯示純文字，把標記拿掉
      // （只動排版，不動一個字）。
      notes: [...(nv.auto_decode ?? []), ...(nv.inferred_joins ?? []), ...(nv.trace_sidecar ?? []), ...(nv.narrowed ?? []), ...(nv.coverage_notes ?? [])].map(
        (line) => line.replace(/\*\*/g, ""),
      ),
    },
    causes: (body.causes ?? []).map((c) => ({
      key: c.key,
      message: c.message,
      protocol: c.protocol,
      citation: c.citation,
      known: c.known,
      explanation: c.explanation === null ? null : plain(c.explanation),
      commonCauses: (c.common_causes ?? []).map(plain),
      count: c.count,
      frames: c.frames,
      subscribers: (c.subscribers ?? []).map(refToSubscriber),
      peers: c.peers ?? [],
      displayFilter: c.display_filter ?? null,
    })),
    failedProcedures: (body.failed_procedures ?? []).map((p) => ({
      kind: p.procedure,
      direction: p.direction ?? null,
      trigger: p.trigger ?? null,
      subscriber: p.subscriber_ref ? refToSubscriber(p.subscriber_ref) : null,
      startFrame: p.start_frame,
      endFrame: p.end_frame,
      cause: p.cause,
      firstFailure: p.first_failure,
      pduSessionId: p.pdu_session_id,
      failures: p.failures,
      durationS: p.duration_s,
      note: p.note,
      peers: p.peers ?? [],
      sequence: p.sequence ? { ...p.sequence, says: plain(p.sequence.says) } : null,
      displayFilter: p.display_filter ?? null,
    })),
    scenarioSummary: (body.scenario_summary ?? []).map((r) => ({
      key: r.key, kind: r.kind, family: r.family, category: r.category,
      direction: r.direction, trigger: r.trigger,
      total: r.total, success: r.success, failure: r.failure, incomplete: r.incomplete,
      endedByUser: r.ended_by_user, cancelled: r.cancelled,
      topCause: r.top_cause === null ? null : plain(r.top_cause),
      sampleFrame: r.sample_frame,
      subscriber: r.subscriber_ref ? refToSubscriber(r.subscriber_ref) : null,
    })),
    failuresDisplayFilter: body.failures_display_filter ?? null,
  };
}

/** `/callflow` 的 `connections`。 */
export interface RadioConnectionJson {
  index: number;
  start_frame: number;
  end_frame: number;
  messages: number;
  released: boolean;
  kinds: string[];
  intent_label?: string | null;
  outcome?: string | null;
  cause?: string | null;
  duration_s?: number;
}

export function toRadioConnection(c: RadioConnectionJson) {
  return {
    index: c.index, startFrame: c.start_frame, endFrame: c.end_frame, messages: c.messages, released: c.released, kinds: c.kinds ?? [],
    intentLabel: c.intent_label ?? null, outcome: c.outcome ?? null, cause: c.cause ?? null, durationS: c.duration_s ?? 0,
  };
}

/** `/callflow` 的 `behaviors`（`telcoladder/behavior.py`）。 */
export interface CausalNodeJson {
  step: string;
  frame: number;
  label: string;
  role_from: string;
  role_to: string;
  key_parameters: Record<string, string>;
}

export interface BehaviorRecordJson {
  id: string;
  category: string;
  intent_label: string;
  kind: string;
  family: string | null;
  direction: string | null;
  initiator_side: string | null;
  outcome: string;
  cause: string | null;
  start_frame: number;
  end_frame: number;
  duration_s: number;
  latency_breakdown: Record<string, number>;
  kpi: { threshold: string; value: number } | null;
  causal_chain: CausalNodeJson[];
  member_frames: number[];
  connection: number | null;
}

export function toBehaviorRecord(r: BehaviorRecordJson): import("@/lib/types").BehaviorRecord {
  return {
    id: r.id, category: r.category, intentLabel: r.intent_label, kind: r.kind, family: r.family,
    direction: r.direction, initiatorSide: r.initiator_side, outcome: r.outcome, cause: r.cause,
    startFrame: r.start_frame, endFrame: r.end_frame, durationS: r.duration_s,
    latencyBreakdown: r.latency_breakdown ?? {}, kpi: r.kpi ?? null,
    causalChain: (r.causal_chain ?? []).map((n) => ({
      step: n.step, frame: n.frame, label: n.label, roleFrom: n.role_from, roleTo: n.role_to, keyParameters: n.key_parameters ?? {},
    })),
    memberFrames: r.member_frames ?? [], connection: r.connection ?? null,
  };
}
