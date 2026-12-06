/**
 * 真實資料來源 —— 打 TelcoLadder 的 `/api/<sid>/…`。
 *
 * ## 目前做到哪裡（GUI Phase 3）
 *
 *   ✅ `rawPackets`        ← `/index`，含埠與 domain 推導
 *   ✅ `correlatedSupi`／`status` ← `/flows` 的 session frame 清單
 *   ✅ `sessionIdentities` ← `/identities`
 *   ✅ `decodeTree`        ← `/decode?frame=N`，選一格時才去要
 *   ✅ `hexDump`           ← `/bytes?frame=N`，選一格時才去要
 *   ✅ `callFlowEvents`    ← `/callflow?supi=`，切到某個訂戶時才去要
 *   ✅ `correlationEntries` ← `/correlation?supi=`，每一格都帶出處
 *
 * **沒接上的一律回空陣列，而且由 UI 明講「還沒接」** —— 空陣列會讓
 * Session Analysis 顯示「此 Domain 目前沒有信令事件」，那句話是錯的：
 * 不是沒有事件，是我們還沒去拿。錯的解釋比沒有解釋更糟。
 *
 * ## 規模
 *
 * 封包清單是**視窗化**的：`/index?offset=&limit=` 一次最多 500 列（後端上限），
 * 捲到哪裡才取哪裡。真實 pcap 幾十萬封包，把全部拉進記憶體再做客戶端過濾
 * 會卡死 —— 而更糟的是，之前只取第一頁而不說，畫面寫著「500 / 500 個封包」，
 * 看起來就像這份擷取檔只有 500 格。
 *
 * 過濾因此也必須在伺服器端：客戶端只看得到視窗裡那幾百格，對它做過濾
 * 得到的結果會**隨捲動位置改變**。`applyDisplayFilter` 走 `/refilter`
 * （真 tshark），`focusIdentity` 走 `/select`，兩者在後端疊加。
 */

import { langHeader, t } from "../i18n";
import type { ProtocolNode, RawPacket, SessionIdentity, TelecomDomain } from "@/lib/types";

import {
  attachFlowFacts,
  firstFrameBySupi,
  toCallFlowEvent,
  toCallFlowProcedure,
  toCorrelationEntry,
  toOverview,
  type OverviewJson,
  type CallFlowEventJson,
  type CallFlowProcedureJson,
  type PduSessionJson,
  rowToPacket,
  subscribersToSessions,
  toRadioConnection,
  toBehaviorRecord,
  type RadioConnectionJson,
  toProtocolNodes,
  type DecodeNodeJson,
  type FlowSubscriber,
  type IndexRow,
} from "./mapIndex";
import {
  currentToken,
  type CallFlow,
  type CallFlowParticipant,
  type DataSource,
  type Dataset,
  type DecodeAsRule,
  type CallRow,
  type Calls,
  type DecodeAsState,
  type AppMapResult,
  type PolicyChipPage,
  type PolicyFinding,
  type PolicyHop,
  type PolicyPage,
  type PolicyRule,
  type PolicySessionDetail,
  type PolicySessionRow,
  type PolicyStage,
  type DiameterFlowRow,
  type Ipsec,
  type DiameterFlows,
  type DiameterLeg,
  type DiameterTransaction,
  type Overview,
  type PacketPage,
  type ProtocolFilter,
  LoadProgress,
} from "./source";

/** 後端 `/index` 的上限。要更多列得分頁，不是把這個數字調大。 */
export const PAGE_LIMIT = 500;

export class NotConnectedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "NotConnectedError";
  }
}

/** 語言標頭，加上（只在 token 模式）存取 token。 */
function apiHeaders(): Record<string, string> {
  const token = currentToken();
  return token ? { ...langHeader(), "X-TelcoLadder-Token": token } : langHeader();
}

async function getJson<T>(path: string): Promise<T> {
  const response = await fetch(path, { headers: apiHeaders() });
  const body = (await response.json()) as T & { error?: string };
  if (!response.ok || body.error) {
    throw new NotConnectedError(body.error ?? t("{path} returned HTTP {status}", { path, status: response.status }));
  }
  return body;
}

/**
 * 表單 POST。後端的 `/refilter` 與 `/select` 吃的是 `<form>` 編碼而不是 JSON
 * （它們在舊檢視器上要能在關掉 JS 的情況下運作）。
 */
async function postForm<T>(
  path: string,
  fields: Record<string, string> | URLSearchParams,
): Promise<T> {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", ...apiHeaders() },
    body: new URLSearchParams(fields).toString(),
  });
  const body = (await response.json()) as T & { error?: string };
  if (!response.ok || body.error) {
    // display filter 的語法錯誤走這條路，訊息是 tshark 自己的輸出（含 caret）。
    // **原樣往上丟** —— 我們不改寫也不簡化，那是使用者要據以修正的東西。
    throw new NotConnectedError(body.error ?? t("{path} returned HTTP {status}", { path, status: response.status }));
  }
  return body;
}

/** `/index` 的回應。欄位名由後端 `viewer.index_json` 決定。 */
interface IndexResponse {
  rows: IndexRow[];
  offset: number;
  matched: number;
  indexed: number;
  total: number | null;
  truncated: boolean;
  info_unavailable: boolean;
}

/**
 * 等解剖跑完。
 *
 * 封包索引先好，關聯分析要更久（它在索引之後再跑一整趟完整解剖）。
 * `/flows` 在那之前回 `ready: false` —— **不假裝已有答案**，所以這裡等它。
 */
async function waitForAnalysis(
  sid: string,
  signal?: AbortSignal,
  onProgress?: (progress: LoadProgress) => void,
): Promise<string[]> {
  for (;;) {
    if (signal?.aborted) throw new NotConnectedError(t("Cancelled"));
    const progress = await getJson<{
      stage: string;
      error: string | null;
      auto_decode?: string[];
      percent?: number | null;
      progress_text?: string | null;
    }>(`/api/${sid}/progress`);
    if (onProgress && progress.progress_text) {
      onProgress({ text: progress.progress_text, percent: progress.percent ?? null });
    }
    if (progress.stage === "error") {
      throw new NotConnectedError(progress.error ?? t("Dissection failed; reason unknown"));
    }
    // **等到 done 為止。** 解剖跑完後若 probe 調整過解碼方式，後端會用新
    // 參數重建封包清單並把 stage 退回 `index` —— 在那之前就去取，拿到的
    // 是舊參數解出來的列（整片 TCP），而畫面上看不出差別。
    if (progress.stage === "done") return progress.auto_decode ?? [];
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
}

export function apiSource(sid: string | null): DataSource {
  // 最後一次 `/decode` 帶回的但書（退回單趟）。同一份檔每次都一樣，記一份就夠。
  let lastDecodeNote: string | null = null;
  /**
   * 關聯分析的結果，`load()` 時取一次。
   *
   * **必須留著**，因為封包是一頁一頁來的：「這格屬於誰、這格是不是失敗」
   * 要在每一頁到手時貼上去，不能只在第一頁做。
   */
  let subscribers: FlowSubscriber[] = [];

  function need(): string {
    if (!sid) {
      throw new NotConnectedError(
        t("No session - the URL has no sid, or this page was not served by telcoladder serve."),
      );
    }
    return sid;
  }

  async function fetchPage(offset: number, limit: number): Promise<PacketPage> {
    const body = await getJson<IndexResponse>(
      `/api/${need()}/index?offset=${offset}&limit=${Math.min(limit, PAGE_LIMIT)}`,
    );
    const rows = body.rows.map(rowToPacket);
    attachFlowFacts(rows, subscribers);
    return {
      offset: body.offset,
      rows,
      matched: body.matched,
      indexed: body.indexed,
      total: body.total,
      truncated: body.truncated,
      infoUnavailable: body.info_unavailable,
    };
  }

  return {
    label: sid ? t("Session {sid}…", { sid: sid.slice(0, 8) }) : t("(no session)"),

    notice:
      "Everything on this page is real data. Matrix cells marked 'Uncaptured / N/A' were genuinely not observed in this capture, not left unwired - every value you can see cites where it came from (which message, which frame).",

    async load(onProgress?: (progress: LoadProgress) => void): Promise<Dataset> {
      const autoDecode = await waitForAnalysis(need(), undefined, onProgress);

      const [flows, identities, correlation] = await Promise.all([
        getJson<{
          subscribers: FlowSubscriber[];
          abs_time_available: boolean;
          protocols?: ProtocolFilter[];
        }>(
          `/api/${need()}/flows`,
        ),
        getJson<{
          groups: {
            kind: string;
            label: string;
            implemented: boolean;
            values: { value: string; raw: string; supis?: string[] }[];
          }[];
          ciphered?: number;
          protected_suci?: number;
        }>(
          `/api/${need()}/identities`,
        ),
        // 整份擷取檔的矩陣，一次取完。量級是「訂戶數 × 每人幾條 session」，
        // 不是訊息數 —— 而 Data Mining 的 UE IPv4 搜尋需要全母體。
        getJson<{ sessions: PduSessionJson[] }>(`/api/${need()}/correlation`),
      ]);
      subscribers = flows.subscribers ?? [];

      // 封包清單刻意在關聯結果之後才取 —— `attachFlowFacts` 要用到它，
      // 順序反過來的話第一頁會少了 correlatedSupi 與 ERROR 標記。
      const page = await fetchPage(0, PAGE_LIMIT);

      // 身分清單：目前只取 SUPI。MSISDN／IMEI／GUTI 在 5G 核網的擷取裡
      // 多半根本不出現（它們在 UDM 側），有就有、沒有就留空 ——
      // 不編一個看起來合理的值（`lib/types.ts` 對 SessionIdentity 的註解）。
      const nfMap: Record<string, { role: string; basis: string }> = {
        ...((identities as { nf_map?: Record<string, { role: string; basis: string }> }).nf_map ?? {}),
      };
      // 判不出角色、但**有互斥證據**的位址（同一端點回 CCR 也回 RAR）：
      // role 留空、basis 講原因。畫面上與「沒有證據」分開 —— 前者是這份檔的事實。
      for (const [ip, basis] of Object.entries(
        (identities as { nf_contradictions?: Record<string, string> }).nf_contradictions ?? {},
      )) {
        if (!(ip in nfMap)) nfMap[ip] = { role: "", basis };
      }
      const sessionIdentities: SessionIdentity[] = (identities.groups ?? [])
        .filter((group) => group.kind === "supi")
        .flatMap((group) =>
          group.values.map((hit) => ({
            supi: hit.value,
            captureStatus: "complete" as const,
          })),
        );

      return {
        autoDecode,
        // 引擎看得到、CLI 也印了，但 GUI 原本從來沒讀 —— 於是畫面給出
        // 「一切都在這裡」的假象（ISSUE-003，/qa 2026-08-22）。
        invisible: {
          ciphered: identities.ciphered ?? 0,
          protectedSuci: identities.protected_suci ?? 0,
        },
        rawPackets: page.rows,
        page,
        // 全母體的訂戶清單來自 `/flows`（伺服器端算的），**不是**由上面那
        // 一頁封包聚合出來的 —— 那只有 500 格。
        discoveredSessions: subscribersToSessions(
          subscribers,
          flows.abs_time_available,
        ),
        firstFrameBySupi: firstFrameBySupi(subscribers),
        sessionIdentities,
        nfMap,
        // 協定快篩與身分類別都由引擎供應 —— 前端不再自己維護一份 5G 清單
        // （見 `Dataset.protocolFilters` 的說明）。
        protocolFilters: flows.protocols ?? [],
        identityKinds: (identities.groups ?? [])
          .filter((group) => group.implemented && group.values.length > 0)
          .map((group) => ({
            kind: group.kind,
            label: group.label,
            values: group.values.map((hit) => ({
              value: hit.value,
              raw: hit.raw,
              supis: hit.supis ?? [],
            })),
          })),
        correlationEntries: (correlation.sessions ?? []).map(toCorrelationEntry),
        // 梯形圖是懶載入的（切到某個訂戶才取）—— 空陣列在這裡代表
        // 「還沒去拿」，見 `loadCallFlow`。
        callFlowEvents: [],
      };
    },

    loadPacketPage: fetchPage,

    async applyDisplayFilter(expr: string): Promise<void> {
      await postForm(`/api/${need()}/refilter`, { filter: expr });
    },

    async focusIdentity(supi: string | null): Promise<void> {
      // 空字串是後端約定的「取消」。把手是 SUPI 數字時補 `supi:` 前綴；
      // 沒有 SUPI 的訂戶把手本身就是 `kind:raw`（`mapIndex.subscriberHandle`）。
      await postForm(`/api/${need()}/select`, {
        identity: supi ? (supi.includes(":") ? supi : `supi:${supi}`) : "",
      });
    },

    async loadCallFlow(supi: string): Promise<CallFlow> {
      const body = await getJson<{
        wire: boolean;
        domains_uncorrelated: TelecomDomain[];
        participants: CallFlowParticipant[];
        events: CallFlowEventJson[];
        procedures?: CallFlowProcedureJson[];
        connections?: RadioConnectionJson[];
        behaviors?: Parameters<typeof toBehaviorRecord>[0][];
      }>(supi.includes(":")
        ? `/api/${need()}/callflow?identity=${encodeURIComponent(supi)}`
        : `/api/${need()}/callflow?supi=${encodeURIComponent(supi)}`);
      return {
        wire: body.wire,
        uncorrelatedDomains: body.domains_uncorrelated ?? [],
        participants: body.participants ?? [],
        events: (body.events ?? []).map((e) => toCallFlowEvent(e, supi)),
        procedures: (body.procedures ?? []).map(toCallFlowProcedure),
        connections: (body.connections ?? []).map(toRadioConnection),
        behaviors: (body.behaviors ?? []).map(toBehaviorRecord),
      };
    },

    async loadCalls(): Promise<Calls> {
      const body = await getJson<CallsJson & { ready: boolean }>(`/api/${need()}/calls`);
      if (!body.ready) throw new NotConnectedError(t("Analysis has not finished yet."));
      return toCalls(body);
    },

    async loadIpsec(): Promise<Ipsec> {
      const body = await getJson<IpsecJson & { ready: boolean }>(`/api/${need()}/ipsec`);
      if (!body.ready) throw new NotConnectedError(t("Analysis has not finished yet."));
      return {
        present: body.present,
        espTotal: body.esp_total,
        unmatchedSpis: body.unmatched_spis ?? [],
        unmatchedFrames: body.unmatched_frames,
        associations: (body.associations ?? []).map((a) => ({
          spi: a.spi,
          spiHex: a.spi_hex,
          sender: a.sender,
          receiver: a.receiver,
          port: a.port,
          ealg: a.ealg,
          alg: a.alg,
          frame: a.frame,
          subscriber: a.subscriber,
          readable: a.readable,
          espFrames: a.esp_frames,
        })),
      };
    },

    async loadCallLadder(handle: string, full = false): Promise<CallFlow> {
      const body = await getJson<{
        wire: boolean;
        domains_uncorrelated: TelecomDomain[];
        participants: CallFlowParticipant[];
        events: CallFlowEventJson[];
        procedures?: CallFlowProcedureJson[];
        connections?: RadioConnectionJson[];
        behaviors?: Parameters<typeof toBehaviorRecord>[0][];
        end_to_end?: { full: boolean; related: Record<string, number>; unattributed_frames: number[] };
      }>(`/api/${need()}/callflow?call=${encodeURIComponent(handle)}${full ? "&full=1" : ""}`);
      return {
        wire: body.wire,
        uncorrelatedDomains: body.domains_uncorrelated ?? [],
        participants: body.participants ?? [],
        events: (body.events ?? []).map((e) => toCallFlowEvent(e, handle)),
        procedures: (body.procedures ?? []).map(toCallFlowProcedure),
        connections: (body.connections ?? []).map(toRadioConnection),
        behaviors: (body.behaviors ?? []).map(toBehaviorRecord),
        endToEnd: body.end_to_end
          ? { full: body.end_to_end.full, related: body.end_to_end.related, unattributedFrames: body.end_to_end.unattributed_frames ?? [] }
          : undefined,
      };
    },

    async loadDiameterFlows(): Promise<DiameterFlows> {
      const body = await getJson<DiameterFlowsJson & { ready: boolean }>(`/api/${need()}/diameter-flows`);
      if (!body.ready) throw new NotConnectedError(t("Analysis has not finished yet."));
      return toDiameterFlows(body);
    },

    async loadPolicy(offset: number, limit: number, code: string): Promise<PolicyPage> {
      const q = new URLSearchParams({ offset: String(offset), limit: String(limit) });
      if (code) q.set("code", code);
      const body = await getJson<PolicyPageJson & { ready: boolean }>(`/api/${need()}/policy?${q}`);
      if (!body.ready) throw new NotConnectedError(t("Analysis has not finished yet."));
      return toPolicyPage(body);
    },

    async loadPolicySession(id: string, rulesOffset: number): Promise<PolicySessionDetail> {
      const q = new URLSearchParams({ session: id, rules_offset: String(rulesOffset), rules_limit: String(RULES_WINDOW) });
      const body = await getJson<PolicyDetailJson & { ready: boolean }>(`/api/${need()}/policy?${q}`);
      if (!body.ready) throw new NotConnectedError(t("Analysis has not finished yet."));
      return toPolicyDetail(body);
    },

    async loadPolicyLadder(id: string): Promise<CallFlow> {
      const body = await getJson<{
        wire: boolean;
        domains_uncorrelated: TelecomDomain[];
        participants: CallFlowParticipant[];
        events: CallFlowEventJson[];
        procedures?: CallFlowProcedureJson[];
        connections?: RadioConnectionJson[];
        behaviors?: Parameters<typeof toBehaviorRecord>[0][];
      }>(`/api/${need()}/callflow?policy=${encodeURIComponent(id)}`);
      return {
        wire: body.wire,
        uncorrelatedDomains: body.domains_uncorrelated ?? [],
        participants: body.participants ?? [],
        events: (body.events ?? []).map((e) => toCallFlowEvent(e, id)),
        procedures: (body.procedures ?? []).map(toCallFlowProcedure),
        connections: (body.connections ?? []).map(toRadioConnection),
        behaviors: (body.behaviors ?? []).map(toBehaviorRecord),
      };
    },

    async loadPolicyRules(frame: number, offset: number): Promise<PolicyChipPage> {
      const body = await getJson<{ total: number; offset: number; chips: PolicyChipPage["chips"] }>(
        `/api/${need()}/policy-rules?frame=${frame}&offset=${offset}&limit=${CHIP_WINDOW}`,
      );
      return { total: body.total, offset: body.offset, chips: body.chips ?? [] };
    },

    async loadAppMap(offset: number, verdict: string): Promise<AppMapResult> {
      const q = new URLSearchParams({ offset: String(offset), limit: String(APP_WINDOW) });
      if (verdict) q.set("verdict", verdict);
      const body = await getJson<AppMapJson & { ready: boolean }>(`/api/${need()}/appmap?${q}`);
      if (!body.ready) throw new NotConnectedError(t("Analysis has not finished yet."));
      return toAppMap(body);
    },

    async setAppList(name: string, text: string): Promise<AppMapResult> {
      // 清單是使用者在頁面裡選的本機檔案；只送到這台機器上的這個程序（記憶體內，不落地）。
      const body = await postForm<AppMapJson & { ready: boolean }>(`/api/${need()}/appmap`, { name, text });
      return toAppMap(body);
    },

    async clearAppList(): Promise<AppMapResult> {
      const body = await postForm<AppMapJson & { ready: boolean }>(`/api/${need()}/appmap`, { clear: "1" });
      return toAppMap(body);
    },

    async loadDiameterFlow(handle: string): Promise<DiameterFlowRow> {
      const body = await getJson<DiameterFlowsJson & { ready: boolean }>(
        `/api/${need()}/diameter-flows?flow=${encodeURIComponent(handle)}`,
      );
      if (!body.ready) throw new NotConnectedError(t("Analysis has not finished yet."));
      const [one] = toDiameterFlows(body).flows;
      if (!one) throw new Error(t("This capture has no Diameter flow {handle}.", { handle }));
      return one;
    },

    async loadDiameterCallFlow(handle: string): Promise<CallFlow> {
      const body = await getJson<{
        wire: boolean;
        domains_uncorrelated: TelecomDomain[];
        participants: CallFlowParticipant[];
        events: CallFlowEventJson[];
        procedures?: CallFlowProcedureJson[];
        connections?: RadioConnectionJson[];
        behaviors?: Parameters<typeof toBehaviorRecord>[0][];
      }>(`/api/${need()}/callflow?diameter=${encodeURIComponent(handle)}`);
      return {
        wire: body.wire,
        uncorrelatedDomains: body.domains_uncorrelated ?? [],
        participants: body.participants ?? [],
        // 事件的 `supi` 欄位放把手：`SessionAnalysisView` 用它把事件篩到「這一條」。
        events: (body.events ?? []).map((e) => toCallFlowEvent(e, handle)),
        procedures: (body.procedures ?? []).map(toCallFlowProcedure),
        connections: (body.connections ?? []).map(toRadioConnection),
        behaviors: (body.behaviors ?? []).map(toBehaviorRecord),
      };
    },

    async loadMermaid(supi: string): Promise<string> {
      // 文字由後端用 CLI 的同一個 `render_all` 產生 —— 瀏覽器不另寫一套 Mermaid。
      const body = await getJson<{ text?: string; error?: string }>(supi.includes(":")
        ? `/api/${need()}/mermaid?identity=${encodeURIComponent(supi)}`
        : `/api/${need()}/mermaid?supi=${encodeURIComponent(supi)}`);
      if (body.error || body.text === undefined) throw new Error(body.error ?? "no text");
      return body.text;
    },

    async loadOverview(): Promise<Overview> {
      // 整份檔的首屏事實，後端對全母體算（`telcoladder/overview.py`）。
      // 這裡只翻欄位名，不算任何數字 —— 算了就是第二份會漂移的判斷。
      const body = await getJson<OverviewJson & { ready: boolean }>(`/api/${need()}/overview`);
      if (!body.ready) throw new NotConnectedError(t("Analysis has not finished yet."));
      return toOverview(body);
    },

    async loadDecodeAs(): Promise<DecodeAsState> {
      const body = await getJson<{
        rules: DecodeAsRule[];
        promotable: string[];
        disabled: string[];
        config_path: string;
        shipped_path: string;
      }>(`/api/${need()}/decode-as`);
      return {
        rules: body.rules ?? [],
        promotable: body.promotable ?? [],
        disabled: body.disabled ?? [],
        configPath: body.config_path,
        shippedPath: body.shipped_path,
      };
    },

    async applyDecodeAs(
      rules: string[],
      options?: { disabled?: string[]; promote?: string[] },
    ): Promise<void> {
      // 重複的欄位名 —— 後端用 `form.get("rule", [])` 收成 list。
      const form = new URLSearchParams();
      rules.forEach((r) => form.append("rule", r));
      (options?.disabled ?? []).forEach((r) => form.append("disabled", r));
      (options?.promote ?? []).forEach((r) => form.append("promote", r));
      await postForm(`/api/${need()}/decode-as`, form);
    },

    async loadFrameBytes(frame: number): Promise<string | null> {
      if (!sid) return null;
      const body = await getJson<{ hex: string; error?: string }>(
        `/api/${sid}/bytes?frame=${frame}`,
      );
      // 後端對「擷取檔裡沒有這一格」回空字串加 error。空字串在 hex viewer
      // 上長得像「這格沒有內容」，所以這裡轉成 null 讓 UI 說得出差別。
      return body.hex || null;
    },

    async loadDecodeTree(frame: number): Promise<ProtocolNode[] | null> {
      if (!sid) return null;
      const body = await getJson<{ tree: DecodeNodeJson[]; note?: string }>(
        `/api/${sid}/decode?frame=${frame}`,
      );
      // 後端退回單趟時會帶一句 note；同一份檔每次都一樣，記最後一次即可。
      lastDecodeNote = body.note ?? null;
      // 空樹不等於「這格沒有內容」—— 回 null 讓 UI 說得出差別。
      return body.tree?.length ? toProtocolNodes(body.tree, frame) : null;
    },

    decodeNote(): string | null {
      return lastDecodeNote;
    },
  };
}

// ── 政策鏈路與應用對應：只翻欄位名，不算任何數字 ────────────────────────

/** 一次取幾條規則／幾個標記／幾筆識別名稱。與封包清單同一條紀律：永遠是視窗，不是全部。 */
export const RULES_WINDOW = 25;
export const CHIP_WINDOW = 50;
export const APP_WINDOW = 100;

interface PolicyStageJson { stage: PolicyStage["stage"]; status: PolicyStage["status"]; frames: number[]; hops: number; max_seconds: number | null; why: string | null }
interface PolicyFindingJson { code: PolicyFinding["code"]; frames: number[]; summary: string; session: string; detail?: Record<string, unknown> }
interface PolicyRowJson {
  id: string; interface: string; kind: "policy" | "pfcp"; supi: string | null; ue_ipv4: string | null; apn: string | null;
  frames: [number, number]; paired_with: string | null; rules: number; chain: PolicyStageJson[]; findings: PolicyFindingJson[];
}
interface PolicyPageJson {
  present: boolean;
  totals: { sessions: number; pfcp_sessions: number; rows: number; with_findings: number; findings: Record<string, number> };
  matched: number; offset: number; limit: number; code: string; sessions: PolicyRowJson[]; not_visible: string[];
  application_list: { source: string; entries: number } | null;
}
interface PolicyHopJson {
  hop: string; request_frame: number; answer_frame: number | null; request: string; answer: string | null;
  seconds: number | null; outcome: PolicyHop["outcome"];
}
interface PolicyRuleJson {
  name: string; kind: string; n4: string; linked_by: string[];
  events: Array<{ stage: string; hop: string; frame: number; outcome: string | null; text: string }>;
}
interface PolicyDetailJson {
  kind: "policy" | "pfcp"; id: string; interface: string; supi: string | null; ue_ipv4: string | null; apn: string | null;
  frames: [number, number]; start_in_capture: boolean;
  enforcement: { pfcp_session: string | null; joined_by: string | null; ambiguous_with: string[]; why_not: string | null };
  chain: PolicyStageJson[]; hops: PolicyHopJson[]; n4_hops: PolicyHopJson[]; findings: PolicyFindingJson[];
  rules_total: number; rules_offset: number; rules: PolicyRuleJson[]; not_visible: string[];
}

const toStage = (s: PolicyStageJson): PolicyStage => ({
  stage: s.stage, status: s.status, frames: s.frames ?? [], hops: s.hops, maxSeconds: s.max_seconds, why: s.why,
});
const toFinding = (f: PolicyFindingJson): PolicyFinding => ({
  code: f.code, frames: f.frames, summary: f.summary, session: f.session, ...(f.detail ? { detail: f.detail } : {}),
});
const toHop = (h: PolicyHopJson): PolicyHop => ({
  hop: h.hop, requestFrame: h.request_frame, answerFrame: h.answer_frame, request: h.request, answer: h.answer,
  seconds: h.seconds, outcome: h.outcome,
});
const toRule = (r: PolicyRuleJson): PolicyRule => ({
  name: r.name, kind: r.kind, n4: r.n4, linkedBy: r.linked_by ?? [], events: r.events ?? [],
});
const toRow = (r: PolicyRowJson): PolicySessionRow => ({
  id: r.id, interface: r.interface, kind: r.kind, supi: r.supi, ueIpv4: r.ue_ipv4, apn: r.apn, frames: r.frames,
  pairedWith: r.paired_with, rules: r.rules, chain: r.chain.map(toStage), findings: r.findings.map(toFinding),
});

function toPolicyPage(b: PolicyPageJson): PolicyPage {
  return {
    present: b.present,
    totals: {
      sessions: b.totals?.sessions ?? 0, pfcpSessions: b.totals?.pfcp_sessions ?? 0, rows: b.totals?.rows ?? 0,
      withFindings: b.totals?.with_findings ?? 0, findings: b.totals?.findings ?? {},
    },
    matched: b.matched ?? 0, offset: b.offset ?? 0, limit: b.limit ?? 0, code: b.code ?? "",
    sessions: (b.sessions ?? []).map(toRow), notVisible: b.not_visible ?? [], applicationList: b.application_list ?? null,
  };
}

function toPolicyDetail(b: PolicyDetailJson): PolicySessionDetail {
  return {
    kind: b.kind, id: b.id, interface: b.interface, supi: b.supi, ueIpv4: b.ue_ipv4, apn: b.apn, frames: b.frames,
    startInCapture: b.start_in_capture,
    enforcement: {
      pfcpSession: b.enforcement.pfcp_session, joinedBy: b.enforcement.joined_by,
      ambiguousWith: b.enforcement.ambiguous_with ?? [], whyNot: b.enforcement.why_not,
    },
    chain: b.chain.map(toStage), hops: b.hops.map(toHop), n4Hops: b.n4_hops.map(toHop), findings: b.findings.map(toFinding),
    rulesTotal: b.rules_total, rulesOffset: b.rules_offset, rules: b.rules.map(toRule), notVisible: b.not_visible ?? [],
  };
}

interface AppMapJson {
  list: { source: string; entries: number } | null;
  findings_total: number;
  counts: Record<string, number>;
  findings?: Array<{
    code: AppMapResult["findings"][number]["code"]; identifier: string; kind: string; hops?: string[];
    first_frame?: number; session_ids?: string[]; list_line?: number; summary: string;
  }>;
  matched: number; offset: number;
  identifiers: Array<{
    name: string; kind: string; hops: string[]; first_frame: number; frames: number[]; sessions: number;
    session_ids: string[]; verdict: string | null; flags: string[];
    matched_entry: { name: string; kind: string; dpi: string; line: number } | null; normalised_by: string[];
  }>;
  not_seen_in_capture: Array<{ name: string; kind: string; dpi: string; line: number }>;
  not_seen_total?: number;
}

function toAppMap(b: AppMapJson): AppMapResult {
  return {
    list: b.list,
    findingsTotal: b.findings_total ?? 0,
    counts: b.counts ?? {},
    matched: b.matched ?? 0,
    offset: b.offset ?? 0,
    identifiers: (b.identifiers ?? []).map((i) => ({
      name: i.name, kind: i.kind, hops: i.hops, firstFrame: i.first_frame, frames: i.frames, sessions: i.sessions,
      sessionIds: i.session_ids ?? [], verdict: i.verdict, flags: i.flags ?? [], matchedEntry: i.matched_entry,
      normalisedBy: i.normalised_by ?? [],
    })),
    notSeen: b.not_seen_in_capture ?? [],
    notSeenTotal: b.not_seen_total ?? (b.not_seen_in_capture ?? []).length,
    findings: (b.findings ?? []).map((f) => ({
      code: f.code, identifier: f.identifier, kind: f.kind, hops: f.hops, firstFrame: f.first_frame,
      sessionIds: f.session_ids, listLine: f.list_line, summary: f.summary,
    })),
  };
}

// ── Diameter 流程：只翻欄位名，不算任何數字 ─────────────────────────────

interface DiameterResultJson {
  frame: number;
  failure: boolean;
  code?: number;
  table?: string;
  name?: string | null;
}

interface DiameterLegJson {
  request_frame: number | null;
  answer_frame: number | null;
  hop_by_hop_id: string | null;
  from: string;
  to: string;
  from_address: string;
  to_address: string;
  origin_host: string | null;
  destination_host: string | null;
  route_record: string | null;
  result: DiameterResultJson | null;
  answered: boolean;
}

interface DiameterTransactionJson {
  end_to_end_id: string | null;
  command: string;
  relayed: boolean;
  hops: number;
  outcome: DiameterTransaction["outcome"];
  result: DiameterResultJson | null;
  legs: DiameterLegJson[];
}

interface DiameterFlowJson {
  id: string;
  kind: DiameterFlowRow["kind"];
  session_id: string | null;
  interface: string | null;
  application_id: number | null;
  commands: string[];
  subscriber: string | null;
  origin_host: string | null;
  destination_host: string | null;
  path: string[];
  relayed: boolean;
  hops: number;
  outcome: DiameterFlowRow["outcome"];
  cause: string | null;
  cause_citation: string | null;
  cause_explanation: string | null;
  note: string;
  messages: number;
  transactions: number;
  failures: number;
  unanswered: number;
  start_frame: number;
  end_frame: number;
  start_ts: number;
  duration_s: number;
  transaction_list?: DiameterTransactionJson[];
}

interface DiameterFlowsJson {
  present: boolean;
  messages: number;
  flows: DiameterFlowJson[];
  endpoints: DiameterFlows["endpoints"];
  totals: DiameterFlows["totals"];
}

function toDiameterLeg(leg: DiameterLegJson): DiameterLeg {
  return {
    requestFrame: leg.request_frame,
    answerFrame: leg.answer_frame,
    hopByHopId: leg.hop_by_hop_id,
    from: leg.from,
    to: leg.to,
    fromAddress: leg.from_address,
    toAddress: leg.to_address,
    originHost: leg.origin_host,
    destinationHost: leg.destination_host,
    routeRecord: leg.route_record,
    result: leg.result,
    answered: leg.answered,
  };
}

function toDiameterTransaction(tx: DiameterTransactionJson): DiameterTransaction {
  return {
    endToEndId: tx.end_to_end_id,
    command: tx.command,
    relayed: tx.relayed,
    hops: tx.hops,
    outcome: tx.outcome,
    result: tx.result,
    legs: (tx.legs ?? []).map(toDiameterLeg),
  };
}

function toDiameterFlows(body: DiameterFlowsJson): DiameterFlows {
  return {
    present: body.present,
    messages: body.messages,
    endpoints: body.endpoints ?? {},
    totals: body.totals,
    flows: (body.flows ?? []).map((f) => ({
      id: f.id,
      kind: f.kind,
      sessionId: f.session_id,
      interface: f.interface,
      applicationId: f.application_id,
      commands: f.commands ?? [],
      subscriber: f.subscriber,
      originHost: f.origin_host,
      destinationHost: f.destination_host,
      path: f.path ?? [],
      relayed: f.relayed,
      hops: f.hops,
      outcome: f.outcome,
      cause: f.cause,
      causeCitation: f.cause_citation ?? null,
      causeExplanation: f.cause_explanation ?? null,
      note: f.note ?? "",
      messages: f.messages,
      transactions: f.transactions,
      failures: f.failures,
      unanswered: f.unanswered,
      startFrame: f.start_frame,
      endFrame: f.end_frame,
      startTs: f.start_ts,
      durationS: f.duration_s,
      // 表格那份沒有這個鍵 —— **不要補空陣列**：空陣列與「還沒取」在畫面上
      // 長得一樣，而那正是「一段沒有內容看起來像沒有資料」的靜默失敗。
      ...(f.transaction_list
        ? { transactionList: f.transaction_list.map(toDiameterTransaction) }
        : {}),
    })),
  };
}

// ── 通話：只翻欄位名，不算任何數字 ───────────────────────────────────

interface CallJson {
  id: string;
  flow_id: number;
  caller: string | null;
  caller_msisdn: string | null;
  caller_msisdn_source: CallRow["callerMsisdnSource"];
  caller_msisdn_frame: number | null;
  caller_asserted: string | null;
  caller_privacy: string | null;
  callee: string | null;
  callee_msisdn: string | null;
  subscriber: string | null;
  outcome: CallRow["outcome"];
  cause: string | null;
  final_status: number | null;
  ring_s: number | null;
  answer_s: number | null;
  talk_s: number | null;
  released_by: string | null;
  messages: number;
  failures: number;
  start_frame: number;
  end_frame: number;
  start_ts: number;
  abs_start?: number;
  abs_end?: number;
  duration_s: number;
  caller_access?: string | null;
  callee_access?: string | null;
  note: string;
  legs?: number;
  icid?: string | null;
  caller_number?: string | null;
  callee_number?: string | null;
  related?: { megaco: number; diameter: number; enum: number } | null;
  unattributed?: number | null;
}

interface CallsJson {
  present: boolean;
  sip_messages: number;
  calls: CallJson[];
  totals: { calls: number; answered: number; failed: number; ended_by_user: number; incomplete: number };
}

function toCalls(body: CallsJson): Calls {
  return {
    present: body.present,
    sipMessages: body.sip_messages,
    totals: {
      calls: body.totals.calls,
      answered: body.totals.answered,
      failed: body.totals.failed,
      endedByUser: body.totals.ended_by_user,
      incomplete: body.totals.incomplete,
    },
    calls: (body.calls ?? []).map((c) => ({
      id: c.id,
      flowId: c.flow_id,
      caller: c.caller,
      callerMsisdn: c.caller_msisdn,
      callerMsisdnSource: c.caller_msisdn_source,
      callerMsisdnFrame: c.caller_msisdn_frame,
      callerAsserted: c.caller_asserted,
      callerPrivacy: c.caller_privacy,
      callee: c.callee,
      calleeMsisdn: c.callee_msisdn,
      subscriber: c.subscriber,
      outcome: c.outcome,
      cause: c.cause,
      finalStatus: c.final_status,
      ringS: c.ring_s,
      answerS: c.answer_s,
      talkS: c.talk_s,
      releasedBy: c.released_by,
      messages: c.messages,
      failures: c.failures,
      startFrame: c.start_frame,
      endFrame: c.end_frame,
      startTs: c.start_ts,
      absStart: c.abs_start ?? 0,
      absEnd: c.abs_end ?? 0,
      durationS: c.duration_s,
      callerAccess: c.caller_access ?? null,
      calleeAccess: c.callee_access ?? null,
      note: c.note ?? "",
      legs: c.legs ?? 1,
      icid: c.icid ?? null,
      callerNumber: c.caller_number ?? null,
      calleeNumber: c.callee_number ?? null,
      related: c.related ?? null,
      unattributed: c.unattributed ?? null,
    })),
  };
}

interface IpsecJson {
  present: boolean;
  esp_total: number;
  unmatched_spis: number[];
  unmatched_frames: number;
  associations: Array<{
    spi: number; spi_hex: string; sender: string; receiver: string;
    port: number | null; ealg: string | null; alg: string | null;
    frame: number; subscriber: string | null; readable: boolean; esp_frames: number;
  }>;
}
