"""一個訂戶的逐訊息時序資料 —— 梯形圖與 MCP 的 `get_subscriber_callflow` 共用。

2026-08-23 自 `viewer.callflow_json` 抽出。理由與 `pipeline.py` 同一條：**只能有一份**。
瀏覽器的梯形圖與 agent 拿到的事件序列若各算各的，症狀是「畫面上看到的跟
agent 講的不一樣」，而那種不一致沒有任何測試會自然抓到。

這裡只認 `Analysis`，不認 `Session`、不碰 HTTP —— 呼叫端負責拿到分析結果。
"""

from __future__ import annotations

from telcoladder import calls as callsmod
from telcoladder import diameterflows
from telcoladder.causes import lookup
from telcoladder.i18n import _
from telcoladder.identities import find_flows
from telcoladder.interfaces import reference_point
from telcoladder.behavior import DEFAULT_KPI_THRESHOLDS, behavior_records, connection_summary
from telcoladder.connections import radio_connections
from telcoladder.lanes import lane_group
from telcoladder.model import (
    IDENTITY_SOURCE_KEY, RELEASE_INITIATOR_KEY, Endpoint, IdKind, IdKey, Message,
)
from telcoladder.nf import participant_rank
from telcoladder.pipeline import Analysis
from telcoladder.policychain import event_policy, session_messages
from telcoladder.procedures import capture_end, segment_flow

#: 超過這個秒數的相鄰訊息間隔要在梯形圖上標出來（單位：秒）。
#:
#: **這是診斷用的,不是美觀用的** —— 3GPP 的 timer 逾時就是靠間隔看出來的
#: （T3510 / T3560 這一類都是秒級）。一則 Request 之後隔了兩秒才有 Response,
#: 那多半不是網路慢,是某一端等到 timer 到期才重試。
#:
#: 數值自 `render_html.SLOW_GAP` 原樣接手（Phase 4,2026-08-21）。報告退場
#: 之後這個判定一度整個消失 —— 引擎照算間隔,但沒有任何一個出口講出來。
SLOW_GAP = 1.0

_DOMAIN_BY_PROTOCOL = {
    "ngap": "ACCESS_N1_N2",
    "nas-5gs": "ACCESS_N1_N2",
    "sbi": "CORE_SBI",
    "pfcp": "USER_PLANE_N4_N3",
    "gtp": "USER_PLANE_N4_N3",
    # Diameter 自成一個 Domain（2026-08-23）。它不是 5G 的參考點體系 ——
    # S6a／Cx／Gx 是 EPC 與 IMS 的介面，塞進 CORE_SBI 會讓「核網控制面」
    # 這個分頁同時裝著兩套不相干的信令。
    #
    # **加一個 Domain 就必須同步 `web/src/lib/types.ts` 的聯集型別與
    # `SessionAnalysisView` 的分頁清單** —— 後端吐一個前端不認得的值，
    # 症狀是那些事件在每一個分頁都不出現，而且不報錯。
    "diameter": "CORE_DIAMETER",

    # ── 4G 與 IMS（2026-08-24 補）──
    #
    # **T4–T6 三輪都漏了這裡，而症狀正是上面那段警告寫的**：`domain` 是 None
    # 的事件在前端 `events.filter((e) => e.domain === domain)` 底下**永遠不匹配
    # 任何一個分頁**，只在「All Domains」看得到。實測 4G 的 13 個事件全中。
    #
    # **不重用 5G 的那三個**：`ACCESS_N1_N2` 這個名字對 4G 工程師是錯的
    # （他看的是 S1-MME），而把 S11 塞進 `USER_PLANE_N4_N3` 也一樣 ——
    # 那是同一個「功能」但不同世代的介面，而這個工具的讀者分得出差別。
    "s1ap": "ACCESS_S1_EPS",
    "nas-eps": "ACCESS_S1_EPS",
    "gtpv2": "BEARER_S11_S5S8",
    "sip": "IMS_SIP",
    # H.248（2026-09-06）：媒體閘道控制自成一頁 —— 它與 SIP 訊令是同一通電話的兩層。
    "megaco": "IMS_MEDIA_CONTROL",
    # SGs（2026-09-12）：4G 用戶的 CS 那一半（combined attach／TAU 的位置更新、CSFB 的 Paging、SMS）。
    # 自成一頁，前端的 S1-MME 分頁也收它（`SessionAnalysisView` 的 `ALSO_IN_TAB`）—— 讀接取流程的人要看得到。
    "sgsap": "SGS_CSFB_SMS",
    # ENUM（2026-09-13）：號碼翻成路由位址。自成一頁 —— 它不是 SIP，也不是 HSS 查詢。
    "enum": "IMS_ENUM",
}


def events(
    analysis: Analysis, supi: str | None = None, *, identity: IdKey | None = None,
    flow_ids: "list[int] | None" = None, wire: bool = True,
) -> dict:
    """一個訂戶的事件、參與者、程序段。查無此訂戶回 `{"error": ...}`。

    與既有的 `/flow` / `/subscriber` 不同：那兩個回的是**渲染好的 SVG**
    加上語意事件（kind／certainty／basis）。SVG 把泳道順序與 y 座標都在
    Python 算死了，於是「依過濾動態增減泳道」與「切換 Domain」在前端
    做不到 —— 那兩件事是這個介面的重點。所以這裡把排版知識交出去，
    只回事實。

    **參與者一併回傳且已排好序。** 讓前端自己去湊泳道順序，等於在兩邊
    各維護一份網元順序，一定漂移。順序來自 `nf.PARTICIPANT_ORDER`。

    規模：以訊息數為界，而且**限縮在一個訂戶**。整份擷取檔的訊息可能有
    幾十萬則，一個訂戶通常是幾十到幾百則。

    `wire`：這份分析是線路視圖（一格一列）還是流程視圖 —— 呼叫端要講出來，
    因為 NAS 畫在哪一段取決於它，而讀圖的人看不出模式。
    """
    # `identity` 是任何一把訂戶鍵（5G-S-TMSI、NGAP UE ID…）—— 真實網路多數
    # 訂戶沒有 SUPI（Service request 只帶 5G-S-TMSI），只認 SUPI 的梯形圖等於
    # 對多數人不存在。`supi` 保留為舊介面。
    # 三條入口，同一段渲染。`flow_ids` 是「表上那一列」的位置把手 ——
    # 沒有訂戶鍵的流程（Diameter 的節點維護訊令）只有這條路進得來，
    # 而在此之前它們在瀏覽器裡是不可達的（`identities.FLOW_HANDLE_PREFIX`）。
    if flow_ids is not None:
        flows = [analysis.flows[i] for i in flow_ids]
        key = None
    else:
        key = identity if identity is not None else (IdKind.SUPI, supi or "")
        flows = find_flows(analysis, key[0], key[1])
    if not flows:
        return {"error": _('No flow corresponds to this subscriber: {supi}').format(supi=supi or (key[1] if key else ""))}

    # 「落在擷取結尾附近」的判定以**整份擷取檔**為準（理由見
    # `procedures.capture_end`）。走那個函式而不是在這裡再算一次 ——
    # 兩份會漂移，而症狀是同一段在 CLI 與畫面上一個有但書、一個沒有。
    end = capture_end(analysis)
    messages = [m for f in flows for m in f.messages]
    procedures = [
        p for flow in flows for p in segment_flow(flow, capture_end=end)[0]
    ]
    return _render(analysis, messages, procedures, supi=supi, wire=wire)


def diameter_events(analysis: Analysis, handle: str, *, wire: bool = True) -> dict:
    """一條 **Diameter 流程**（`diameterflows.build` 的一條）的梯形圖資料。

    與 `events()` 同一段渲染、同一種 JSON —— 前端拿到的是同一個 `CallFlow`，
    不必為 DRA 視圖再養一份梯形圖。差別只有三處，都是資料不是判定：

    * 訊息集合是那一條 Diameter 流程（一個 Session-Id、或一對 peer 的連線維護），
      不是一個訂戶的全部；
    * 程序段就是它的結局（session 類恰好一段；peer 類沒有，`procedures` 刻意不
      把 CER／DWR 當程序）；
    * 參與者附上主機名解析（`diameterflows.host_table`）—— 泳道仍以線路端點為
      鍵，主機名只在不含糊時當名字，理由見 `diameterflows` 檔頭。

    壞把手回 `{"error": …}`，與 `events()` 查無訂戶時同一種形狀。
    """
    flows = diameterflows.build(analysis)
    try:
        flow = diameterflows.parse_handle(handle, flows)
    except ValueError as exc:
        return {"error": str(exc)}
    everything = [m for f in analysis.flows for m in f.messages if m.protocol == diameterflows.DIAMETER]
    hosts = diameterflows.host_table(everything)
    procedures = [flow.procedure] if flow.procedure is not None else []
    result = _render(analysis, list(flow.messages), procedures, supi=None, wire=wire, hosts=hosts)
    result["diameter"] = handle
    return result


def policy_events(analysis: Analysis, report, handle: str, *, wire: bool = True) -> dict:
    """The ladder of one policy session (`policyview`): its Gx / Sd / N7 messages and, when a PFCP
    session is paired with it, that session's N4 messages. Same render, same JSON as every other ladder."""
    messages = session_messages(report, handle)
    if messages is None:
        return {"error": _("This capture has no policy session {id}.").format(id=handle)}
    result = _render(analysis, messages, [], supi=None, wire=wire)
    result["policy"] = handle
    return result


def call_events(analysis: Analysis, handle: str, *, wire: bool = True, full: bool = False) -> dict:
    """**一通電話**的梯形圖資料（`/calls` 表上那一列）。

    與 `events()` 同一段渲染、同一種 JSON —— 通話視圖不另養一份梯形圖。
    程序段是這通電話的每一腿。

    **預設只有 SIP 各腿**：那與 `/calls` 表上的 `messages` 是同一個數字。`full=True`
    是完整端到端（`calls.end_to_end`）—— 加上有依據接上的 H.248、Diameter、ENUM；
    多出來的數字在表上是另一欄（`related`），所以兩個數字各自對得上，不會互相矛盾。
    """
    calls = callsmod.build(analysis)
    try:
        call = callsmod.parse_handle(handle, calls)
    except ValueError as exc:
        return {"error": str(exc)}
    e2e = callsmod.end_to_end(analysis, call)
    legs = call.legs or [call.procedure]
    if full:
        diameter = [m for m in e2e.messages if m.protocol == diameterflows.DIAMETER]
        result = _render(analysis, list(e2e.messages), legs, supi=None, wire=wire,
                         hosts=diameterflows.host_table(diameter) if diameter else None)
    else:
        result = _render(analysis, list(call.messages), legs, supi=None, wire=wire)
    result["call"] = handle
    result["end_to_end"] = {
        "full": full,
        "related": e2e.related,
        # 通話期間沒有依據接上的 Diameter 在哪幾格 —— 使用者要回去看原文時靠這個。
        "unattributed_frames": sorted({m.frame for m in e2e.unattributed}),
    }
    return result


def _render(
    analysis: Analysis, messages: list[Message], procedures: list, *,
    supi: str | None, wire: bool, hosts: dict[str, dict] | None = None,
) -> dict:
    """事件、參與者、程序段 —— `events()` 與 `diameter_events()` 共用的那一段。"""
    # abs_ts 優先（跨 flow 的絕對順序）；沒有絕對時間的檔退回相對秒數 ——
    # 單檔內兩者排序一致。frame 當決勝鍵讓順序穩定可重現。
    #
    # **拿掉這一行不會有任何徵兆** —— 圖照樣畫得出來，只是 Response 會排在
    # Request 前面，而讀圖的人會相信它。由
    # test_callflow_api.test_events_are_ordered_by_absolute_time 釘住。
    messages.sort(key=lambda m: (m.abs_ts, m.ts, m.frame))

    seen: dict[str, Endpoint] = {}
    addresses: dict[str, set[str]] = {}
    for msg in messages:
        for endpoint in (msg.src, msg.dst):
            seen.setdefault(endpoint.label(), endpoint)
            addresses.setdefault(endpoint.label(), set()).add(endpoint.key)
    participants = []
    for label, endpoint in sorted(seen.items(), key=lambda kv: participant_rank(kv[1])):
        participant = {
            "id": label,
            # 角色推不出來時 `label()` 回的是 IP。**要讓前端知道差別** ——
            # 「這是 UPF」與「這是 10.0.0.7，我們不知道它是什麼」在圖上
            # 該長得不一樣。
            "known": endpoint.role is not None,
            # 線路位址（裸匯出時是主機名本身）。泳道標題只有一行，位址放副標。
            # 節點對照表把好幾個位址畫成同一台時，副標列出全部（`lanes.py`）。
            "address": ", ".join(sorted(addresses[label])),
            # 瀏覽器預設的收合組（`lanes.lane_group`）：核網同名網元的多個位址同一組，手機與基地台
            # 一台一組。**只影響顯示** —— 泳道 id、事件順序、角色都不因它改變。
            "group": lane_group(endpoint),
        }
        if hosts is not None:
            # **主機名只在不含糊時給。** 中繼用過好幾個 Origin-Host（它替別人轉送），
            # 挑一個就是猜；那時 `host` 是 None、`ambiguous` 是 True，泳道顯示角色或位址。
            info = hosts.get(endpoint.key)
            if info is not None:
                participant["host"] = info["host"]
                participant["ambiguous"] = info["ambiguous"]
        participants.append(participant)

    # **每則訊息屬於哪一段**：依段的成員（`Procedure.members`），不依格號範圍。沒有任何段帶成員時
    # （舊的建構路徑）整個鍵不送，畫面退回範圍 —— 送一堆 null 會讓「選一段」變成一片空白。
    owner: dict[int, int] = {}
    for p in procedures:
        for member in getattr(p, "members", ()):
            owner.setdefault(id(member), p.start_frame)
    # **一次無線連線一段**（`connections.py`）：InitialUEMessage 到釋放完成。事件帶第幾次連線；兩次連線
    # 之間的訊息（下一次的起因）是 null。沒有任何連線（沒有 N2／S1 的擷取）時整個鍵不送。
    connections = radio_connections(messages)
    connection_of = {id(m): c.index for c in connections for m in c.members}

    events = []
    for index, msg in enumerate(messages):
        event = {
            # 一格封包可以帶多則訊息（NGAP 內嵌 NAS、一個 TCP frame 多個
            # HTTP/2 stream），所以 id 不能只是 frame 編號。
            "id": f"{msg.frame}-{index}",
            "frame": msg.frame,
            "ts": msg.ts,
            "abs_ts": msg.abs_ts,
            "from": msg.src.label(),
            "to": msg.dst.label(),
            "name": msg.label,
            "protocol": msg.protocol,
            # **協定自己說得出介面時，信它。** Diameter 的 Application-Id 是
            # 線路上寫著的事實；`reference_point()` 是從我們推出來的網元角色
            # 反推的。兩者都有時前者比較可靠 —— 角色推錯過，Application-Id
            # 不會。（adapter 填 `detail["reference_point"]`。）
            "interface": msg.detail.get("reference_point")
            or reference_point(msg.protocol, msg.src.role, msg.dst.role),
            "domain": _DOMAIN_BY_PROTOCOL.get(msg.protocol),
            "status": "ERROR" if msg.is_failure else "SUCCESS",
        }
        policy_marks = event_policy(msg)
        if policy_marks is not None:
            # Rules, applications and decisions this message carries: the count and the first few chips.
            # The rest are fetched a window at a time (`/policy-rules`), never all at once.
            event["policy"] = policy_marks
        if owner:
            event["procedure"] = owner.get(id(msg))
        if connections:
            event["connection"] = connection_of.get(id(msg))
        if msg.is_failure:
            # cause 的解釋一律來自 `data/causes/*.yaml` 的靜態查表（CLAUDE.md §2.3）。
            #
            # **三個欄位，不是一條 fallback 鏈**（T-LADDER-CAUSE，2026-08-23）。
            # 原本是「取第一個非空的」，而 `cause_note` 只要有 cause 就一定有值
            # （查不到號碼時也會回「未收錄」）—— 所以後兩個**從來沒被取到**，
            # 梯形圖只看得到 `Synch failure (#21) — 3GPP TS 24.501 §9.11.3.2`，
            # 看不到「SQN 序號不同步」與四條常見根因。CLI 印得出來、瀏覽器印不出來，
            # 同一份資料兩個表面不一致，而且完全不報錯。
            #
            # 白話與根因**在這裡選語言**：`detail` 存的是英文原文（見
            # `causes.annotate`），而這一層知道這次要講哪種語言。
            note = msg.detail.get("cause_note")
            if note:
                event["cause_text"] = note
            info = lookup(msg.cause) if msg.cause is not None else None
            if info and info.plain:
                event["cause_explanation"] = info.plain_text()
            if info and info.common_causes:
                event["cause_common"] = list(info.common_causes_text())
        # **這則訊息的身分是從哪裡繼承來的。**
        #
        # NAS 沒有自己的 UE ID，它的身分來自載體（CLAUDE.md §3.4）。而載體
        # 有兩種：N2 的 NGAP，以及 SBI 的 multipart（CLAUDE.md 的 Measured decisions）。同一則
        # `Registration request` 從哪一邊看到的，決定了它算誰的 —— 判錯的
        # 症狀是流程一分為二，而兩條各自看起來都很合理。
        #
        # 這個鍵原本只有靜態報告的 tooltip 在讀。報告於 Phase 4 退場，
        # 若不在這裡接住，它就變成寫了沒人讀的死資料 —— 而它正是本工具
        # 「講得出依據」與「只是猜」的分界。
        source = msg.detail.get(IDENTITY_SOURCE_KEY)
        if source:
            event["identity_source"] = source
        # **這次釋放是誰先開口的**（`"ran"`／`"core"`）—— 線路事實，adapter 填的。
        # 只在釋放請求與命令那兩則上有；其他事件沒有這個鍵（不是 null，是整個不存在）。
        initiator = msg.detail.get(RELEASE_INITIATOR_KEY)
        if initiator:
            event["release_initiator"] = initiator
        # 這次 RRC 連線是為了什麼（mo-Signalling／mo-Data／emergency…）。
        rrc_cause = msg.detail.get("rrc-establishment-cause")
        if rrc_cause:
            event["rrc_establishment_cause"] = rrc_cause
        # **這一格裡實際疊了哪些協定**（如 `NGAP,NAS-5GS`）。
        #
        # `event["protocol"]` 是 adapter 名，只講最外層；wire 視圖把同一格的
        # 多則訊息收攏成一列時，「裡面還有什麼」只有 `wireview.collapse()`
        # 知道。少了它，NGAP 內嵌的 NAS 在梯形圖上看不出來 —— 而那正是
        # §3.4「NAS 的身分來自載體」在畫面上唯一看得見的地方。
        stack = msg.detail.get("protocols")
        if stack and stack != msg.protocol:
            event["protocols"] = stack
        # **Diameter 的逐則路由事實**（RFC 6733）：這則訊息自己說它從哪來、要去哪、
        # 屬於哪一筆交易。線路上誰對誰（`from`／`to`）與訊息宣稱的邏輯路徑
        # （Origin-Host → Destination-Host）在有 DRA 的網路裡**本來就不同**，
        # 兩個都要看得到，DRA 視圖的檢視面板靠這幾個欄位講出「這是轉送的哪一腿」。
        #
        # **只給 Diameter。** 這幾個鍵不是 Diameter 專屬的名字 —— `sip.py` 也用
        # `end-to-end-id`（它存的是 `Call-ID/CSeq`）、`session-id` 在別的協定上
        # 也可能有。只看鍵在不在，SIP 的事件也會被塞進 Diameter 的路由面板，
        # 而畫面上會出現「Message says: ? →（answer: no Destination-Host）」
        # 這種對 SIP 毫無意義的句子（實測 VoLTE 通話的 INVITE 就是這樣）。
        if msg.protocol == diameterflows.DIAMETER:
            for source_key, target_key in (
                ("origin-host", "origin_host"), ("destination-host", "destination_host"),
                ("hop-by-hop-id", "hop_by_hop_id"), ("end-to-end-id", "end_to_end_id"),
                ("relay-record", "route_record"), ("session-id", "session_id"),
            ):
                value = msg.detail.get(source_key)
                if value:
                    event[target_key] = value
        # 與**前一則**的間隔。第一則沒有前一則，留 None 而不是填 0 ——
        # 0 的意思是「零秒」，那是一個我們沒有觀測到的值。
        if index > 0:
            previous = messages[index - 1]
            delta = msg.abs_ts - previous.abs_ts if msg.abs_ts and previous.abs_ts \
                else msg.ts - previous.ts
            event["delta"] = delta
            event["slow"] = delta > SLOW_GAP
        events.append(event)

    # **這份擷取檔裡有、但接不到這個人身上的領域。**
    #
    # 空的 Domain 分頁預設會顯示「此 Domain 目前沒有信令事件」，而那句話
    # 常常是錯的：5gc-e2e 裡 PFCP 是獨立的流程（識別碼是 PFCP SEID，沒有
    # 任何一則訊息同時帶著 SUPI），所以接不到訂戶身上 —— 不是沒有 N4，
    # 是我們沒能證明那段 N4 屬於他（CLAUDE.md §5：跨協定關聯成不成立，
    # 取決於有沒有訊息同時帶著兩邊的識別碼）。
    mine = {event["domain"] for event in events}
    elsewhere = {
        _DOMAIN_BY_PROTOCOL.get(m.protocol)
        for f in analysis.flows
        for m in f.messages
    }
    uncorrelated = sorted(d for d in elsewhere - mine if d)

    # **程序切段** —— 一段一個有結局的程序（`telcoladder/procedures.py`）。
    #
    # 沒有這一段，一份長擷取裡同一個人的三次註冊會攤在同一條梯形圖上 ——
    # 而工程師問的是程序級的問題（「第二次為什麼失敗」）。NSA 的 xDR 以
    # 程序為單位就是這個原因。
    #
    # 只回**邊界與結局**，不回訊息 —— 事件已經在 `events` 裡了，前端依
    # frame 範圍過濾即可。兩邊各存一份訊息會漂移，而且白白多送一份。
    procedure_rows = [
        {
            "kind": p.kind,
            "outcome": p.outcome,
            "cause": p.cause,
            "first_failure": p.first_failure,
            "pdu_session_id": p.pdu_session_id,
            # 2026-09-14：晶片上直接顯示的 DNN／APN（`procedures._single_dnn`）。
            "dnn": p.dnn,
            "start_frame": p.start_frame,
            "end_frame": p.end_frame,
            "messages": p.messages,
            "failures": p.failures,
            "duration_s": round(p.duration, 6),
            "note": p.note,
            # 2026-09-11：世代／類別／註冊型別 —— 畫面把晶片收成組靠的就是這三個。
            "family": p.family,
            "category": p.category,
            "registration_type": p.registration_type,
            # 2026-09-13：方向與觸發者從 kind 名稱移成欄位 —— 少了這兩欄，畫面會無聲地少掉
            # 原本寫在名字裡的資訊（「EPS→5GS」、「網路觸發」）。
            "direction": p.direction,
            "trigger": p.trigger,
            # 2026-09-15：誰開的這一段（無線側／核網），程序面板的第二種分組。
            "initiator_side": getattr(p, "initiator_side", None),
        }
        for p in procedures
    ]
    procedure_rows.sort(key=lambda p: p["start_frame"])
    # **行為膠囊**（`behavior.py`，2026-09-16）：同一批程序重新編碼成與網元無關的契約 —— 意圖、結局、
    # 時延拆解、失敗的前置鏈。不新增推論；慢不慢由畫面依使用者設的閾值判（`kpi` 只說拿什麼比）。
    records = behavior_records(procedures, messages, connection_of)

    return {
        "supi": supi,
        "domains_uncorrelated": uncorrelated,
        "procedures": procedure_rows,
        # **這張圖是照封包路徑畫的還是照協定語意畫的。**
        # wire=True（預設）時 NAS 畫在它實際走的那一段 —— SBI 夾帶的 NAS
        # 會顯示成 AMF→SCP→SMF，而不是 UE→AMF。那是事實，但看到的人若
        # 不知道模式，會以為工具把 NAS 解錯了。所以由畫面講出來。
        "wire": wire,
        "participants": participants,
        # 一次次無線連線，與這次連線裡**有訊息落在其中**的程序種類（依開始的先後，不重複）。**看成員重疊，
        # 不看程序從哪一格開始**：網路觸發的 Service request 從 Paging 開段，Paging 在 InitialUEMessage 之前 ——
        # 只看開始格的話，由 Paging 觸發的那次連線，晶片會寫「沒有程序」。
        "connections": [
            {
                "index": c.index, "start_frame": c.start_frame, "end_frame": c.end_frame,
                "messages": c.messages, "released": c.released,
                # 膠囊的意圖、結局（連線裡最嚴重的）、第一筆失敗的 cause、耗時（`behavior.connection_summary`）。
                **connection_summary(c, records),
                "kinds": list(dict.fromkeys(
                    p.kind for p in sorted(procedures, key=lambda p: p.start_frame)
                    if any(connection_of.get(id(m)) == c.index for m in getattr(p, "members", ()))
                )),
            }
            for c in connections
        ],
        "behaviors": [r.to_json() for r in records],
        "kpi_defaults": dict(DEFAULT_KPI_THRESHOLDS),
        "events": events,
    }


__all__ = ["SLOW_GAP", "call_events", "diameter_events", "events", "policy_events"]
