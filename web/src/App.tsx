/**
 * 外層殼：負責「把資料拿到手」，拿到之前與拿不到時要說什麼。
 *
 * `SessionAnalyzer` 保持「吃資料、不取資料」—— 它與底下 6 個元件仍然是
 * 對四個陣列的純函式運算，可以用假資料單獨測試。Phase 3 換後端時
 * 不會碰到任何一個 View。
 */

import { t, useLang } from "./i18n";
import { useCallback, useEffect, useRef, useState } from "react";
import { AlertTriangle, Loader2 } from "lucide-react";

import SessionAnalyzer from "@/components/SessionAnalyzer";
import { usePolicy } from "@/data/usePolicy";
import { apiSource } from "@/data/apiSource";
import { mockSource } from "@/data/mockSource";
import {
  currentSid,
  wantsApiSource,
  type DataSource,
  type LoadProgress,
  type Dataset,
  type CallFlow,
  type DecodeAsState,
  type Overview,
  type PacketPage,
  type DiameterFlows,
  type DiameterFlowRow,
  type Calls,
  type Ipsec,
} from "@/data/source";
import type { ProtocolNode, RawPacket } from "@/lib/types";

function pickSource(): DataSource {
  return wantsApiSource() ? apiSource(currentSid()) : mockSource();
}

/**
 * 一次抓幾列。與舊檢視器 `viewer.js` 的 `PAGE` 同一個值 —— 那套虛擬滾動
 * 在大型擷取檔上驗過。
 */
const ROW_PAGE = 200;

/** 封包清單的狀態：稀疏的列 ＋ 總數。列的鍵是**篩選後的序位**，不是 frame 編號。 */
interface PacketStore {
  rows: Record<number, RawPacket>;
  totals: Omit<PacketPage, "rows" | "offset">;
}

export default function App() {
  const lang = useLang(); // 換語言時重新渲染 —— t() 讀的是模組層級的狀態
  const [source] = useState<DataSource>(pickSource);
  //: 政策鏈路與應用對應（P4）。語言變了整組重取 —— 摘要句是後端用請求語言寫的。
  const [epoch, setEpoch] = useState(0);
  const policy = usePolicy(source, `${lang}:${epoch}`);
  const [data, setData] = useState<Dataset | null>(null);
  //: 解析進行中的進度（伺服器算好的文字與百分比）。null＝還沒拿到第一筆。
  const [loadProgress, setLoadProgress] = useState<LoadProgress | null>(null);
  const [error, setError] = useState<Error | null>(null);
  // 已取到的解碼樹。放在這裡而不是元件裡，是為了讓元件維持
  // 「吃資料、不取資料」—— 它只會呼叫一個注入進去的函式，不知道有 HTTP。
  const [treeByFrame, setTreeByFrame] = useState<Record<number, ProtocolNode[] | null>>({});
  const [decodeNote, setDecodeNote] = useState<string | null>(null);
  /** 首屏總覽。null＝還在算；與 `data` 分開取，因為它對全母體切段，大檔上比封包索引慢。 */
  const [overview, setOverview] = useState<Overview | null>(null);
  const [overviewError, setOverviewError] = useState<string | null>(null);
  /** 已取到的梯形圖，一個訂戶一份。 */
  const [flowBySupi, setFlowBySupi] = useState<Record<string, CallFlow | null>>({});
  /** 目前顯示的是誰的梯形圖 —— 決定要把哪一份交下去。 */
  const [flowSupi, setFlowSupi] = useState<string | null>(null);
  /** Gm 的 IPsec SA（全母體）。null＝還沒取；進 Data Mining 才取。 */
  const [ipsec, setIpsec] = useState<Ipsec | null>(null);
  /** 通話清單（全母體，後端算）。null＝還沒取；進通話視圖才取。 */
  const [calls, setCalls] = useState<Calls | null>(null);
  const [callsError, setCallsError] = useState<string | null>(null);
  //: 鍵是 `把手|sip` 或 `把手|full` —— 同一通電話的兩種梯形圖各自快取。
  const [callLadderByHandle, setCallLadderByHandle] = useState<Record<string, CallFlow | null>>({});
  const [callLadderKey, setCallLadderKey] = useState<string | null>(null);
  const [callHandle, setCallHandle] = useState<string | null>(null);
  /** Diameter 流程表（全母體，後端算）。null＝還沒取；進 Diameter 視圖才取。 */
  const [diameterFlows, setDiameterFlows] = useState<DiameterFlows | null>(null);
  const [diameterFlowsError, setDiameterFlowsError] = useState<string | null>(null);
  /** 已取到的 Diameter 流程梯形圖，一條一份（鍵是把手 `d:N`）。 */
  const [diameterFlowByHandle, setDiameterFlowByHandle] = useState<Record<string, CallFlow | null>>({});
  const [diameterHandle, setDiameterHandle] = useState<string | null>(null);
  /** 已取到的逐跳明細，一條一份。表格那份不帶明細（規模紀律，見 source.ts）。 */
  const [diameterDetailByHandle, setDiameterDetailByHandle] = useState<Record<string, DiameterFlowRow | null>>({});
  const [packets, setPackets] = useState<PacketStore | null>(null);
  /** display filter 的語法錯誤。**不是**整頁的錯誤 —— 打錯字不該把畫面清空。 */
  const [filterError, setFilterError] = useState<string | null>(null);
  const [decodeAs, setDecodeAs] = useState<DecodeAsState>({
    rules: [],
    promotable: [],
    disabled: [],
    configPath: "",
    shippedPath: "",
  });
  const [decodeAsError, setDecodeAsError] = useState<string | null>(null);
  /** 套用規則後整份重跑中。期間不接受第二次套用 —— 兩趟會搶同一份檔。 */
  const [rerunning, setRerunning] = useState(false);
  /** 正在取的頁（以 offset 為鍵）。防止同一頁被重複請求。 */
  const inFlight = useRef<Set<number>>(new Set());
  /**
   * 過濾條件的版次。每次條件變動就 +1；回應帶著發出時的版次回來，
   * 對不上就丟掉。
   *
   * 沒有這個守衛時：使用者連續改兩次過濾，兩個請求誰先回來不保證，
   * 慢的那個後到就會把畫面蓋回舊條件的結果 —— 而畫面上的過濾框寫的是
   * 新條件。舊檢視器用的是同一招（`viewer.js` 的 `railSeq`）。
   */
  const generation = useRef(0);

  useEffect(() => {
    let cancelled = false;
    source
      .load((progress) => {
        if (!cancelled) setLoadProgress(progress);
      })
      .then((loaded) => {
        if (cancelled) return;
        setData(loaded);
        const { rows, offset, ...totals } = loaded.page;
        setPackets({
          rows: Object.fromEntries(rows.map((row, i) => [offset + i, row])),
          totals,
        });
        void source.loadDecodeAs().then((state) => {
          if (!cancelled) setDecodeAs(state);
        });
        void source
          .loadOverview()
          .then((o) => {
            if (!cancelled) setOverview(o);
          })
          .catch((err: unknown) => {
            if (!cancelled) setOverviewError(err instanceof Error ? err.message : String(err));
          });
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err : new Error(String(err)));
      });
    return () => {
      cancelled = true;
    };
  }, [source]);

  // **總覽裡有引擎用請求語言寫好的句子**（coverage、白話、常見根因），不是 `t()`
  // 翻的。切語言時 `t()` 的字會跟著換、這些不會 —— 所以重取一次。首次載入由
  // 上面的 effect 負責；這裡只管「已經載過、語言變了」。
  const loadedOnce = useRef(false);
  useEffect(() => {
    if (!data) return;
    if (!loadedOnce.current) {
      loadedOnce.current = true;
      return;
    }
    setOverview(null);
    void source
      .loadOverview()
      .then(setOverview)
      .catch((err: unknown) => setOverviewError(err instanceof Error ? err.message : String(err)));
    // Diameter 流程表的 `note` 與梯形圖的 cause 白話也是後端用請求語言寫的 —— 清掉，
    // 視圖再進來時會重取（懶載入，不在這裡打）。
    setIpsec(null);
    setCalls(null);
    setCallsError(null);
    setCallLadderByHandle({});
    setDiameterFlows(null);
    setDiameterFlowsError(null);
    setDiameterFlowByHandle({});
    setDiameterDetailByHandle({});
    // eslint-disable-next-line react-hooks/exhaustive-deps -- 只在語言變時重取；data 只是門檻
  }, [lang]);

  /**
   * 補齊 [first, first+count) 這段裡缺的列。
   *
   * **一次只補第一個缺口那一頁**，比照 `viewer.js:145`：快速捲動會掃過
   * 上百頁，每一格都發請求會打爆後端，而使用者最後只會停在一個位置。
   * 停下來時 `draw` 會再叫一次，缺的那頁自然補上。
   */
  const requestRows = useCallback(
    (first: number, count: number) => {
      setPackets((current) => {
        if (!current) return current;
        for (let i = first; i < first + count && i < current.totals.matched; i++) {
          if (i in current.rows) continue;
          const offset = Math.floor(i / ROW_PAGE) * ROW_PAGE;
          if (inFlight.current.has(offset)) break;
          inFlight.current.add(offset);
          const mine = generation.current;
          void source
            .loadPacketPage(offset, ROW_PAGE)
            .then((page) => {
              inFlight.current.delete(offset);
              // 條件已經換過了 —— 這頁是舊條件下的序位，貼上去會錯位。
              if (mine !== generation.current) return;
              setPackets((c) =>
                c === null
                  ? c
                  : {
                      rows: {
                        ...c.rows,
                        ...Object.fromEntries(
                          page.rows.map((row, k) => [page.offset + k, row]),
                        ),
                      },
                      // 索引還在跑時 matched 會長，順手更新。
                      totals: { ...c.totals, matched: page.matched, indexed: page.indexed },
                    },
              );
            })
            .catch(() => {
              inFlight.current.delete(offset);
            });
          break;
        }
        return current;
      });
    },
    [source],
  );

  /** 條件變動後重取第一頁。已載入的列全部作廢 —— 它們的序位是舊條件下的。 */
  const reloadPackets = useCallback(async () => {
    generation.current += 1;
    const mine = generation.current;
    inFlight.current.clear();
    const page = await source.loadPacketPage(0, ROW_PAGE);
    if (mine !== generation.current) return;
    const { rows, offset, ...totals } = page;
    setPackets({
      rows: Object.fromEntries(rows.map((row, i) => [offset + i, row])),
      totals,
    });
  }, [source]);

  const applyDisplayFilter = useCallback(
    (expr: string) => {
      setFilterError(null);
      void source
        .applyDisplayFilter(expr)
        .then(reloadPackets)
        .catch((err: unknown) => {
          // 語法錯誤原樣顯示（含 tshark 指到出錯位置的 caret）。**不清空
          // 封包清單** —— 打錯一個字就把畫面清掉，會讓人以為是過濾結果為零。
          setFilterError(err instanceof Error ? err.message : String(err));
        });
    },
    [source, reloadPackets],
  );

  const restrictToSupi = useCallback(
    (supi: string | null) => {
      void source.focusIdentity(supi).then(reloadPackets).catch(() => {});
    },
    [source, reloadPackets],
  );

  /**
   * 換掉解碼規則並整份重跑。
   *
   * 重跑之後**所有東西都作廢** —— 封包清單、解碼樹、位元組、梯形圖、
   * 矩陣全是用舊規則算的。所以這裡不是「更新一部分」，是把整個資料層
   * 重新載入一次；少清哪一塊，那一塊就會用舊規則的內容繼續顯示。
   */
  const applyDecodeAs = useCallback(
    (rules: string[], options?: { disabled?: string[]; promote?: string[] }) => {
      setDecodeAsError(null);
      setRerunning(true);
      void source
        .applyDecodeAs(rules, options)
        .then(() => source.load())
        .then((loaded) => {
          setData(loaded);
          const { rows, offset, ...totals } = loaded.page;
          setPackets({
            rows: Object.fromEntries(rows.map((row, i) => [offset + i, row])),
            totals,
          });
          setTreeByFrame({});
          setFlowBySupi({});
          setIpsec(null);
          setCalls(null);
          setCallsError(null);
          setCallLadderByHandle({});
          setDiameterFlows(null);
          setDiameterFlowsError(null);
          setDiameterFlowByHandle({});
          setDiameterDetailByHandle({});
          setEpoch((n) => n + 1); // 政策鏈路也是用舊規則算的
          setFilterError(null);
          // 總覽也是用舊規則算的 —— 清掉、重取。
          setOverview(null);
          setOverviewError(null);
          void source.loadOverview().then(setOverview).catch((err: unknown) => {
            setOverviewError(err instanceof Error ? err.message : String(err));
          });
          return source.loadDecodeAs().then(setDecodeAs);
        })
        .catch((err: unknown) => {
          setDecodeAsError(err instanceof Error ? err.message : String(err));
        })
        .finally(() => setRerunning(false));
    },
    [source],
  );

  const requestCallFlow = useCallback(
    (supi: string) => {
      setFlowSupi(supi);
      setFlowBySupi((current) => {
        if (supi in current) return current;
        void source
          .loadCallFlow(supi)
          .then((flow) => setFlowBySupi((c) => ({ ...c, [supi]: flow })))
          .catch(() => setFlowBySupi((c) => ({ ...c, [supi]: null })));
        return { ...current, [supi]: null };
      });
    },
    [source],
  );

  const requestIpsec = useCallback(() => {
    // 取不到就留 null —— 封包清單那幾列會退回只顯示 SPI，而不是假裝沒有 SA。
    void source.loadIpsec().then(setIpsec).catch(() => setIpsec(null));
  }, [source]);

  const requestCalls = useCallback(() => {
    setCallsError(null);
    void source
      .loadCalls()
      .then(setCalls)
      .catch((err: unknown) => setCallsError(err instanceof Error ? err.message : String(err)));
  }, [source]);

  const requestCallLadder = useCallback(
    (handle: string, full: boolean) => {
      const key = `${handle}|${full ? "full" : "sip"}`;
      setCallHandle(handle);
      setCallLadderKey(key);
      setCallLadderByHandle((current) => {
        if (key in current) return current;
        void source
          .loadCallLadder(handle, full)
          .then((flow) => setCallLadderByHandle((c) => ({ ...c, [key]: flow })))
          .catch(() => setCallLadderByHandle((c) => ({ ...c, [key]: null })));
        return { ...current, [key]: null };
      });
    },
    [source],
  );

  const requestDiameterFlows = useCallback(() => {
    setDiameterFlowsError(null);
    void source
      .loadDiameterFlows()
      .then(setDiameterFlows)
      .catch((err: unknown) => setDiameterFlowsError(err instanceof Error ? err.message : String(err)));
  }, [source]);

  const requestDiameterCallFlow = useCallback(
    (handle: string) => {
      setDiameterHandle(handle);
      // 逐跳明細與梯形圖是兩份資料，同一個動作觸發：打開一列。
      setDiameterDetailByHandle((current) => {
        if (handle in current) return current;
        void source
          .loadDiameterFlow(handle)
          .then((row) => setDiameterDetailByHandle((c) => ({ ...c, [handle]: row })))
          .catch(() => setDiameterDetailByHandle((c) => ({ ...c, [handle]: null })));
        return { ...current, [handle]: null };
      });
      setDiameterFlowByHandle((current) => {
        if (handle in current) return current;
        void source
          .loadDiameterCallFlow(handle)
          .then((flow) => setDiameterFlowByHandle((c) => ({ ...c, [handle]: flow })))
          .catch(() => setDiameterFlowByHandle((c) => ({ ...c, [handle]: null })));
        return { ...current, [handle]: null };
      });
    },
    [source],
  );

  const requestTree = useCallback(
    (frame: number) => {
      if (!source.loadDecodeTree) return;
      setTreeByFrame((current) => {
        if (frame in current) return current;
        void source
          .loadDecodeTree!(frame)
          .then((tree) => {
            setTreeByFrame((c) => ({ ...c, [frame]: tree }));
            setDecodeNote(source.decodeNote?.() ?? null);
          })
          .catch(() => setTreeByFrame((c) => ({ ...c, [frame]: null })));
        return { ...current, [frame]: null };
      });
    },
    [source],
  );

  if (error) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas p-6">
        <div className="max-w-xl rounded-lg border border-signal-red-border bg-signal-red-bg p-5">
          <div className="flex items-center gap-2 text-signal-red-fg">
            <AlertTriangle className="h-4 w-4" />
            <span className="text-sm font-semibold">{t("Could not load data")}</span>
          </div>
          {/* 講出實際原因，不要縮成「發生錯誤」—— 使用者要能據此判斷
              是自己弄錯了，還是工具還沒做到。 */}
          <p className="mt-2 text-sm leading-relaxed text-fg-muted">{error.message}</p>
          <p className="mt-3 text-xs text-fg-dim">
            {t("Source: {label}", { label: t(source.label) })}
            {wantsApiSource() && t("　·　Remove ?source=api from the URL to see the built-in sample data")}
          </p>
        </div>
      </div>
    );
  }

  if (!data || !packets) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas">
        <div className="w-80 max-w-[90vw] space-y-2">
          <div className="flex items-center gap-2 text-sm text-fg-muted">
            <Loader2 className="h-4 w-4 animate-spin text-signal-cyan" />
            {/* 伺服器算好的步驟與進度（`viewer._step_progress`）。還沒拿到就是原本那句。 */}
            {loadProgress?.text ?? t("Loading {label}…", { label: t(source.label) })}
          </div>
          {loadProgress?.percent != null && (
            <div className="h-1.5 overflow-hidden rounded bg-surface-2" role="progressbar"
              aria-valuemin={0} aria-valuemax={100} aria-valuenow={loadProgress.percent}>
              <div className="h-full bg-signal-cyan transition-[width] duration-300"
                style={{ width: `${loadProgress.percent}%` }} />
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <>
      {data.autoDecode.length > 0 && (
        // 與 coverage 是一組的：一個說「我沒看到什麼」，這個說「我為了
        // 看到它做了什麼」。只印前者，使用者不知道結果已經被調整過。
        <div className="border-b border-signal-cyan-border bg-signal-cyan-bg px-4 py-2 text-xs text-signal-cyan-fg">
          <p className="font-semibold">{t("This capture's decoding was adjusted automatically")}</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-5 leading-relaxed">
            {data.autoDecode.map((line) => (
              <li key={line}>{line}</li>
            ))}
          </ul>
        </div>
      )}
      {(data.invisible.ciphered > 0 || data.invisible.protectedSuci > 0) && (
        // **這份擷取檔裡有東西看得到卻看不進去。**
        //
        // 引擎一直算得出來、CLI 也印了，但 GUI 從來沒說（ISSUE-003）——
        // 而程序切段讓沉默更危險:它列出一份乾淨的程序清單，讀起來像
        // 完整交代。`unknown-dnn` 就是這個情境:PDU 建立被拒，但整段加密
        // 看不到，畫面只顯示「註冊 ✓」。
        //
        // 用 amber 不用 rose —— 這不是錯誤，是**證據的極限**。標紅會讓人
        // 以為網路出事了。
        <div className="border-b border-signal-amber-border bg-signal-amber-bg px-4 py-2 text-xs text-signal-amber-fg">
          <p className="font-semibold">{t("Parts of this capture are visible but cannot be read")}</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-5 leading-relaxed">
            {data.invisible.ciphered > 0 && (
              <li>
                <b>{data.invisible.ciphered}</b>{t(" NAS messages are ciphered (after Security Mode Command); only their NGAP carrier is visible.")}
                <span className="ml-1 opacity-80">
                  {t("Failed procedures may be hidden in there - the procedure list above only shows what could be seen.")}
                </span>
              </li>
            )}
            {data.invisible.protectedSuci > 0 && (
              <li>
                <b>{data.invisible.protectedSuci}</b>{t(" SUCIs are ECIES-protected; the SUPI cannot be recovered even in principle (this is not a parsing failure).")}
              </li>
            )}
          </ul>
        </div>
      )}
      {source.notice && (
        // 常駐橫幅，不是可關閉的提示 —— 使用者每一眼看到的畫面都少了東西，
        // 那件事不該只在載入時說一次。
        <div className="border-b border-signal-amber-border bg-signal-amber-bg px-4 py-2 text-xs text-signal-amber-fg">
          {t(source.notice)}
        </div>
      )}
      <SessionAnalyzer
        data={data}
        overview={overview}
        overviewError={overviewError}
        packetRows={packets.rows}
        packetTotals={packets.totals}
        onNeedRows={requestRows}
        onApplyDisplayFilter={applyDisplayFilter}
        onRestrictToSupi={restrictToSupi}
        filterError={filterError}
        callFlow={flowSupi ? (flowBySupi[flowSupi] ?? null) : null}
        onRequestCallFlow={requestCallFlow}
        ipsec={ipsec}
        onRequestIpsec={requestIpsec}
        calls={calls}
        callsError={callsError}
        onRequestCalls={requestCalls}
        callLadder={callHandle && callLadderKey ? (callLadderByHandle[callLadderKey] ?? null) : null}
        onRequestCallLadder={requestCallLadder}
        diameterFlows={diameterFlows}
        diameterFlowsError={diameterFlowsError}
        onRequestDiameterFlows={requestDiameterFlows}
        diameterCallFlow={diameterHandle ? (diameterFlowByHandle[diameterHandle] ?? null) : null}
        diameterDetail={diameterHandle ? (diameterDetailByHandle[diameterHandle] ?? null) : null}
        onRequestDiameterCallFlow={requestDiameterCallFlow}
        policy={policy}
        decodeAs={decodeAs}
        decodeAsError={decodeAsError}
        decodeAsBusy={rerunning}
        onApplyDecodeAs={applyDecodeAs}
        treeByFrame={treeByFrame}
        decodeNote={decodeNote}
        onRequestTree={source.loadDecodeTree ? requestTree : undefined}
        onLoadMermaid={source.loadMermaid ? (supi: string) => source.loadMermaid!(supi) : undefined}
      />
    </>
  );
}
