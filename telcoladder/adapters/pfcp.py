"""PFCP（N4 介面，SMF ↔ UPF）—— TS 29.244。

只負責把 frame 變成 `Message`。網元角色由 `nf.py` 事後判定 ——
它已經備好 PFCP 的判定規則（8805 埠與 Session Establishment 的發起方向），
本檔不重複那件事。

**cause 表於 2026-08-29 建立**（`data/causes/pfcp.yaml`，名稱逐字取自
`tshark -G values` 並由測試重跑 oracle 比對）。這裡原本的宣告是「表建起來
之前不給出處」—— 現在翻面：`CauseRef(table="pfcp")` 交給查表，**條號仍然
不給**（表只有 `spec`，理由見該檔檔頭與 CLAUDE.md §2.3）。

**失敗的邊界是 64**，與 GTPv2 同形：#1 是成功，#2「More Usage Report to
send」與 #3「Request partially accepted」是資訊性的 —— 舊判準
`cause != 1` 會把它們標紅，而「每一則帶部分接受的回應都看起來像失敗」
正是 ngap／sip／gtpv2 都踩過的那一類錯（詳見各檔的同名判斷）。
"""

from __future__ import annotations

from typing import Any

from telcoladder.extract import Frame, first
from telcoladder.extract import to_int as _to_int
from telcoladder.identity import connection_scope, gtp_tunnel, gtp_tunnels, scoped
from telcoladder.model import CauseRef, Endpoint, IdKey, IdKind, Message, PolicyFacts, PolicyItem

NAME = "pfcp"

#: adapter 之間的排列順序（小的先跑）。PFCP 不是任何協定的載體、
#: 也不被誰承載，排在既有的 10/20/30 之後即可。
ORDER = 40

#: 丟給 tshark 的 display filter 片段。**漏了這個，adapter 一格都收不到，
#: 而且完全不會報錯** —— 見 telcoladder/plugins.py 的軸線說明。
DISPLAY_FILTER = "pfcp"

#: `telcoladder check` 要驗證存在的 dissector。
DISSECTORS = ("pfcp",)

#: 不需要 DECODE_AS：PFCP 跑在 UDP 8805（TS 29.244 規範定死），
#: tshark 認得出來。SBI 那種「非標準 port 要明講」的問題在這裡不存在。

#: TS 29.244 的 PFCP 訊息型別。表本身是規範資產，
#: `tests/test_adapters.py` 會拿 tshark 自己的 info 欄位交叉驗證，避免抄錯。
MESSAGE_TYPES: dict[int, str] = {
    1: "Heartbeat Request",
    2: "Heartbeat Response",
    3: "PFD Management Request",
    4: "PFD Management Response",
    5: "Association Setup Request",
    6: "Association Setup Response",
    7: "Association Update Request",
    8: "Association Update Response",
    9: "Association Release Request",
    10: "Association Release Response",
    11: "Version Not Supported Response",
    12: "Node Report Request",
    13: "Node Report Response",
    14: "Session Set Deletion Request",
    15: "Session Set Deletion Response",
    50: "Session Establishment Request",
    51: "Session Establishment Response",
    52: "Session Modification Request",
    53: "Session Modification Response",
    54: "Session Deletion Request",
    55: "Session Deletion Response",
    56: "Session Report Request",
    57: "Session Report Response",
}

#: tshark 自己把這個值算繪成「Request accepted(success)」（`tshark -V` 可驗）。
#: 這裡只拿它判斷成敗，**不輸出任何條文出處** —— 見本檔開頭的說明。
_CAUSE_ACCEPTED = 1
#: 拒絕段的起點（TS 29.244；1–3 是成功與資訊性）。
_CAUSE_REJECTION_FROM = 64

#: 「還不知道對方的 SEID」時填的佔位值。**絕對不能拿它當關聯 key**：
#: 每一個 Session Establishment Request 都填 0，拿它建 key 會把所有
#: 不相干用戶的 N4 工作階段併成同一條流程 —— 而圖看起來完全合理。
_UNKNOWN_SEID = 0


def _tunnel_keys(block: dict[str, Any]) -> set[IdKey]:
    """這則 PFCP 訊息提到的 GTP-U 隧道端點。

    兩個來源，都是「TEID ＋ 擁有它的位址」成對出現：

    * **F-TEID**（Create/Created PDR）—— 陣列，第 i 個 TEID 配第 i 個位址。
      SMF 送出的請求裡常常是 CH（choose）旗標而沒有實際值，那時整組不存在，
      迴圈自然跑不到。
    * **Outer Header Creation**（FAR）—— 要把封包送去哪條隧道。

    **位址一定要一起取。** 實測 `5gc-e2e` 裡有兩個 TEID 都是 3，
    一個屬於 SMF、一個屬於 gNB —— 少了位址就會被當成同一條隧道。
    """
    keys: set[IdKey] = set()

    keys |= gtp_tunnels(
        block.get("pfcp_pfcp_f_teid_teid"),
        block.get("pfcp_pfcp_f_teid_ipv4_addr"),
    )

    outer = gtp_tunnel(
        str(first(block.get("pfcp_pfcp_outer_hdr_creation_ipv4")) or ""),
        first(block.get("pfcp_pfcp_outer_hdr_creation_teid")),
    )
    if outer is not None:
        keys.add(outer)
    return keys


def _seids(block: dict[str, Any]) -> set[int]:
    """這一則訊息裡出現的所有 SEID。

    一格可以帶不只一個：Session Establishment Request 的標頭 SEID 是 0
    （還不知道對方的），另外用 F-SEID IE 帶自己新配的那個；Response 則是
    標頭放對方的、F-SEID 放自己的。**兩個都收**，這條「舊的＋新的」的鏈
    正是 union-find 把整個 N4 工作階段串起來的依據。
    """
    raw = block.get("pfcp_pfcp_seid")
    values = raw if isinstance(raw, list) else [raw]
    found = set()
    for value in values:
        seid = _to_int(value)
        if seid is not None and seid != _UNKNOWN_SEID:
            found.add(seid)
    return found


#: 確認 session 真的被刪掉的訊息型別。
#:
#: **只有 Response。** Request 是「請你刪」,UPF 可以拒絕（帶非 Accepted 的
#: cause）—— 依 Request 就切分,等於在 session 還活著的時候把它切成兩半。
#: `Session Set Deletion Response`(15) 一次刪一整組,同樣算數。
_DELETION_CONFIRMED = frozenset({15, 55})


# ── policy：這則訊息對規則說了什麼 ─────────────────────────────────────
#
# **實測（`tshark -T ek`，4.6）：grouped IE 的分組在 ek 裡不保留。** Create PDR 底下的
# Application ID、SDF Filter、Activate Predefined Rules 全部攤成同名欄位的清單，只剩
# `pfcp_pfcp_ie_type`（依解碼順序的 IE 型別序列）還留著一點結構。所以：
#
# * **識別名稱一律當集合用**，不指望「哪個 PDR 裡的」。Gx 與 N4 之間唯一的連結本來就是
#   位元組完全相同的名稱（`policychain`），不需要分組。
# * **Activate（106）與 Deactivate（107）Predefined Rules 欄位同名**（`pfcp_pfcp_predef_rules_name`），
#   只能靠 `ie_type` 裡 106／107 出現的順序分。**個數對不上就不分類**（`action=None`），
#   寧可說「看到這個名字、不知道是裝是拆」，也不要猜。
# * **Application ID 有兩個欄位**：可列印的字串走 `application_id_str`、含不可列印位元組的走
#   `application_id`（hex）。兩個都收，各自還原成位元組；順序不可靠，集合不需要順序。

_IE_CREATE_PDR, _IE_UPDATE_PDR, _IE_REMOVE_PDR = 1, 9, 15
_IE_ACTIVATE_PREDEFINED, _IE_DEACTIVATE_PREDEFINED = 106, 107

#: Failed Rule ID 的型別 → 值所在的欄位（TS 29.244 的 Rule ID Type）。
_FAILED_RULE_FIELDS = {0: ("PDR", "pfcp_pfcp_pdr_id"), 1: ("FAR", "pfcp_pfcp_far_id"),
                       2: ("QER", "pfcp_pfcp_qer_id"), 3: ("URR", "pfcp_pfcp_urr_id"),
                       4: ("BAR", "pfcp_pfcp_bar_id")}

_SESSION_MESSAGES = frozenset({50, 51, 52, 53, 54, 55, 56, 57})


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _hex_value(value: Any) -> bytes | None:
    if not isinstance(value, str):
        return None
    try:
        return bytes.fromhex(value.replace(":", ""))
    except ValueError:
        return None


def _identifiers(block: dict[str, Any], hex_field: str, text_field: str) -> tuple[bytes, ...]:
    """同一個識別名稱的兩個欄位（位元組版與字串版）合成一個去重的位元組元組。"""
    found: list[bytes] = []
    for raw in _as_list(block.get(hex_field)):
        data = _hex_value(raw)
        if data is not None:
            found.append(data)
    for text in _as_list(block.get(text_field)):
        if isinstance(text, str):
            found.append(text.encode("utf-8"))
    return tuple(dict.fromkeys(found))


def _predefined_items(block: dict[str, Any], ie_types: list[int]) -> list[PolicyItem]:
    names = [d for d in (_hex_value(v) for v in _as_list(block.get("pfcp_pfcp_predef_rules_name")))
             if d is not None]
    order = [t for t in ie_types if t in (_IE_ACTIVATE_PREDEFINED, _IE_DEACTIVATE_PREDEFINED)]
    if len(order) != len(names):
        # 個數對不上：不知道哪個名字屬於哪種 IE。照實標成沒有動作。
        return [PolicyItem("", "predefined", name) for name in names]
    return [PolicyItem("activate" if t == _IE_ACTIVATE_PREDEFINED else "deactivate", "predefined", name)
            for t, name in zip(order, names)]


def _policy_facts(block: dict[str, Any], msg_type: int, cause: int | None) -> PolicyFacts | None:
    if msg_type not in _SESSION_MESSAGES:
        return None
    ie_types = [t for t in (_to_int(v) for v in _as_list(block.get("pfcp_pfcp_ie_type"))) if t is not None]
    items = _predefined_items(block, ie_types)

    flows = tuple(dict.fromkeys(
        f.encode("utf-8") for f in _as_list(block.get("pfcp_pfcp_flow_desc")) if isinstance(f, str)))
    app_ids = _identifiers(block, "pfcp_pfcp_application_id", "pfcp_pfcp_application_id_str")

    pdrs = tuple((label, ie_types.count(code)) for label, code in
                 (("create", _IE_CREATE_PDR), ("update", _IE_UPDATE_PDR), ("remove", _IE_REMOVE_PDR))
                 if ie_types.count(code))

    failed_rule: str | None = None
    kind = _to_int(first(block.get("pfcp_pfcp_failed_rule_id_type")))
    if kind in _FAILED_RULE_FIELDS and cause is not None and cause >= _CAUSE_REJECTION_FROM:
        label, field_name = _FAILED_RULE_FIELDS[kind]
        values = _as_list(block.get(field_name))
        # 一個值才讀：同一個欄位名在別的 IE 裡也出現，多個值就分不出哪個是 Failed Rule ID。
        if len(values) == 1:
            failed_rule = f"{label} {values[0]}"
    ue_v4 = first(block.get("pfcp_pfcp_ue_ip_addr_ipv4"))
    ue_v6 = first(block.get("pfcp_pfcp_ue_ip_addr_ipv6"))
    instance = first(block.get("pfcp_pfcp_network_instance"))
    return PolicyFacts(
        interface="n4",
        ue_ipv4=str(ue_v4) if ue_v4 else None,
        ue_ipv6=str(ue_v6) if ue_v6 else None,
        apn=str(instance) if instance else None,
        items=tuple(items),
        flows=flows,
        app_ids=app_ids,
        pdrs=pdrs,
        failed_rule=failed_rule,
        offending_ie=_to_int(first(block.get("pfcp_pfcp_offending_ie"))),
    )


def parse(frame: Frame) -> list[Message]:
    messages: list[Message] = []
    scope = connection_scope(frame)

    for block in frame.layer("pfcp"):
        msg_type = _to_int(block.get("pfcp_pfcp_msg_type"))
        if msg_type is None:
            continue

        # 查無此型別時老實顯示號碼，不要編一個名字（Rule 12）。
        label = MESSAGE_TYPES.get(msg_type, f"PFCP message type {msg_type}")

        identity: set[IdKey] = set()
        for seid in _seids(block):
            # SEID 只在一條 N4 連線內唯一，**必須帶連線範圍前綴** ——
            # 理由同 NGAP ID（見專案 CLAUDE.md §3.3）：兩對 SMF/UPF
            # 都會從小號開始配，少了前綴會把不同用戶併成一條流程。
            identity.add(scoped(IdKind.PFCP_SEID, scope, seid))

        # **N4 與 N2 之間唯一在線路上看得到的橋。**
        #
        # UPF 在 Session Establishment Response 裡回自己配的上行 F-TEID，
        # SMF 再經 AMF 把同一個 TEID 送給 gNB（NGAP 的 UP transport layer
        # information）。兩邊都帶「TEID ＋ 位址」，所以只要算出同一個 key，
        # 聯集查找就會把 PFCP 的流程併進訂戶的流程。
        #
        # 在此之前 PFCP 完全接不上任何訂戶 —— 它自成獨立流程，畫面上
        # User Plane 那個 Domain 永遠是空的。
        identity.update(_tunnel_keys(block))

        cause = _to_int(block.get("pfcp_pfcp_cause"))

        # **這則訊息結束了哪些識別碼**（`Message.releases`）。
        #
        # SEID 與它擁有的 F-TEID 都會被 UPF 回收再配給下一個 UE。少了這個
        # 宣告，同一個值的前後兩位訂戶會被 `correlate` 併成一條流程 ——
        # 而圖看起來完全合理（`telcoladder/lifecycle.py`）。
        #
        # **只認 Response，不認 Request。** Request 只是「請你刪」，可能被
        # 拒絕；那時把還活著的 session 切開,是「切過頭」那個方向的錯。
        # 抓不到 Response（擷取不全）就漏一次切分 —— 那是安全的方向。
        #
        # **只宣告 SEID,不宣告 F-TEID。** 線路上的 Deletion 本來就只帶 SEID;
        # 它釋放掉的 TEID 由 `lifecycle` 從稍早「兩者同時在場」的那一則推出來。
        releases: set[IdKey] = set()
        if msg_type in _DELETION_CONFIRMED and cause == _CAUSE_ACCEPTED:
            releases = {k for k in identity if k[0] is IdKind.PFCP_SEID}

        detail: dict[str, str] = {}
        seqno = _to_int(block.get("pfcp_pfcp_seqno"))
        if seqno is not None:
            detail["seqno"] = str(seqno)
        if cause is not None:
            detail["cause"] = str(cause)

        messages.append(
            Message(
                frame=frame.number,
                ts=frame.ts,
                abs_ts=frame.abs_ts,
                protocol=NAME,
                src=Endpoint(frame.src_ip, frame.src_port),
                dst=Endpoint(frame.dst_ip, frame.dst_port),
                label=label,
                identity_keys=frozenset(identity),
                releases=frozenset(releases),
                cause=(CauseRef(table="pfcp", value=cause)
                       if cause is not None else None),
                # 64 起才是拒絕（TS 29.244 的段界，與 GTPv2 同形）——
                # #2/#3 是資訊性的，用 `!= 1` 判會把它們標紅（見檔頭）。
                is_failure=cause is not None and cause >= _CAUSE_REJECTION_FROM,
                detail=detail,
                policy=_policy_facts(block, msg_type, cause),
            )
        )
    return messages
