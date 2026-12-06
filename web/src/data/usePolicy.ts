/**
 * 政策鏈路與應用對應的取資料狀態（P4）。
 *
 * 與 `App.tsx` 其他視圖同一個紀律 —— 元件吃資料、不取資料 —— 但這兩個視圖的狀態（一個視窗的列、
 * 打開的那一條、它的規則視窗、選好的清單）夠多，集中在一個 hook 裡，`App` 只多一行。
 *
 * 規模：每一份清單都是視窗（offset／limit）加後端算好的總數，換頁就重取；回應帶著發出時的版次回來，
 * 對不上就丟掉 —— 連續點兩下換頁時，慢的那個後到不能把畫面蓋回舊的一頁（與封包清單的 `generation` 同一招）。
 * 語言變了就整組作廢：cause 白話與摘要句是後端用請求語言寫的。
 */

import { useCallback, useEffect, useRef, useState } from "react";

import type {
  AppMapResult,
  CallFlow,
  DataSource,
  PolicyChipPage,
  PolicyPage,
  PolicySessionDetail,
} from "./source";
import { APP_WINDOW } from "./apiSource";

export const POLICY_WINDOW = 50;
export { APP_WINDOW };

export interface PolicyController {
  page: PolicyPage | null;
  error: string | null;
  code: string;
  offset: number;
  setFilter: (code: string, offset: number) => void;
  ensure: () => void;

  selected: string | null;
  open: (id: string | null) => void;
  detail: PolicySessionDetail | null;
  detailError: string | null;
  rulesOffset: number;
  setRulesOffset: (offset: number) => void;
  ladder: CallFlow | null;
  loadChips: (frame: number, offset: number) => Promise<PolicyChipPage>;

  app: AppMapResult | null;
  appError: string | null;
  appVerdict: string;
  appOffset: number;
  setAppFilter: (verdict: string, offset: number) => void;
  ensureApp: () => void;
  chooseList: (name: string, text: string) => void;
  clearList: () => void;
  listBusy: boolean;
}

export function usePolicy(source: DataSource, lang: string): PolicyController {
  const [page, setPage] = useState<PolicyPage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);
  const [detail, setDetail] = useState<PolicySessionDetail | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [rulesOffset, setRulesOffset] = useState(0);
  const [ladder, setLadder] = useState<CallFlow | null>(null);
  const [app, setApp] = useState<AppMapResult | null>(null);
  const [appError, setAppError] = useState<string | null>(null);
  const [appVerdict, setAppVerdict] = useState("");
  const [appOffset, setAppOffset] = useState(0);
  const [listBusy, setListBusy] = useState(false);
  const [wanted, setWanted] = useState(false);
  const [appWanted, setAppWanted] = useState(false);

  const pageGen = useRef(0);
  const detailGen = useRef(0);
  const ladderGen = useRef(0);
  const appGen = useRef(0);

  // 列表視窗
  useEffect(() => {
    if (!wanted) return;
    const mine = ++pageGen.current;
    setError(null);
    source
      .loadPolicy(offset, POLICY_WINDOW, code)
      .then((p) => {
        if (mine === pageGen.current) setPage(p);
      })
      .catch((err: unknown) => {
        if (mine === pageGen.current) setError(err instanceof Error ? err.message : String(err));
      });
  }, [source, wanted, offset, code, lang]);

  // 打開的那一條：明細（含一個視窗的規則）
  useEffect(() => {
    if (!selected) {
      setDetail(null);
      return;
    }
    const mine = ++detailGen.current;
    setDetailError(null);
    source
      .loadPolicySession(selected, rulesOffset)
      .then((d) => {
        if (mine === detailGen.current) setDetail(d);
      })
      .catch((err: unknown) => {
        if (mine === detailGen.current) setDetailError(err instanceof Error ? err.message : String(err));
      });
  }, [source, selected, rulesOffset, lang]);

  // 打開的那一條：梯形圖。換規則視窗不重取梯形圖。
  useEffect(() => {
    if (!selected) {
      setLadder(null);
      return;
    }
    const mine = ++ladderGen.current;
    setLadder(null);
    source
      .loadPolicyLadder(selected)
      .then((flow) => {
        if (mine === ladderGen.current) setLadder(flow);
      })
      .catch(() => {
        if (mine === ladderGen.current) setLadder(null);
      });
  }, [source, selected, lang]);

  // 應用對應
  useEffect(() => {
    if (!appWanted) return;
    const mine = ++appGen.current;
    setAppError(null);
    source
      .loadAppMap(appOffset, appVerdict)
      .then((r) => {
        if (mine === appGen.current) setApp(r);
      })
      .catch((err: unknown) => {
        if (mine === appGen.current) setAppError(err instanceof Error ? err.message : String(err));
      });
  }, [source, appWanted, appOffset, appVerdict, lang]);

  const ensure = useCallback(() => setWanted(true), []);
  const ensureApp = useCallback(() => {
    setAppWanted(true);
    // 政策頁頂端要顯示「選了哪份清單」，所以一併取。
    setWanted(true);
  }, []);
  const setFilter = useCallback((c: string, o: number) => {
    setCode(c);
    setOffset(o);
  }, []);
  const setAppFilter = useCallback((v: string, o: number) => {
    setAppVerdict(v);
    setAppOffset(o);
  }, []);
  const open = useCallback((id: string | null) => {
    setSelected(id);
    setRulesOffset(0);
  }, []);
  const loadChips = useCallback(
    (frame: number, o: number) => source.loadPolicyRules(frame, o),
    [source],
  );

  const chooseList = useCallback(
    (name: string, text: string) => {
      setListBusy(true);
      setAppError(null);
      source
        .setAppList(name, text)
        .then((r) => {
          setApp(r);
          setAppOffset(0);
          setAppVerdict("");
        })
        .catch((err: unknown) => setAppError(err instanceof Error ? err.message : String(err)))
        .finally(() => setListBusy(false));
    },
    [source],
  );

  const clearList = useCallback(() => {
    setListBusy(true);
    source
      .clearAppList()
      .then((r) => {
        setApp(r);
        setAppOffset(0);
        setAppVerdict("");
        setAppError(null);
      })
      .catch((err: unknown) => setAppError(err instanceof Error ? err.message : String(err)))
      .finally(() => setListBusy(false));
  }, [source]);

  return {
    page, error, code, offset, setFilter, ensure,
    selected, open, detail, detailError, rulesOffset, setRulesOffset, ladder, loadChips,
    app, appError, appVerdict, appOffset, setAppFilter, ensureApp, chooseList, clearList, listBusy,
  };
}
