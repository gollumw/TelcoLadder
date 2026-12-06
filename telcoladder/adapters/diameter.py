"""Diameter —— RFC 6733，以及 3GPP 在它上面蓋的那些介面。

Phase 2 的第一塊。**目前只認 S6a/S6d、Cx/Dx、Gx 三個介面加上基礎訊息**
（先窄後寬）。其餘 20 幾個介面的 Application-Id 認得出來、
會如實顯示，但沒有角色推論、也沒有 cause 收錄 —— 那是誠實的「還沒做」，
不是靜默的錯。等真實封包出現再加。

## 這個檔最容易出錯的一件事：同一個號碼，兩張表

    Result-Code 5001              = DIAMETER_AVP_UNSUPPORTED
    Experimental-Result-Code 5001 = DIAMETER_ERROR_USER_UNKNOWN
    Result-Code 5004              = DIAMETER_INVALID_AVP_VALUE
    Experimental-Result-Code 5004 = DIAMETER_ERROR_ROAMING_NOT_ALLOWED

查錯表會給出一個**看起來完全合理**的錯誤解釋 —— 與 CLAUDE.md §3.2（NGAP 的
Cause 是 CHOICE，五個群組各自從 0 編號）同一類。

**選表的依據是「這個號碼從哪個 AVP 讀出來的」**，不是 Application-Id、
不是介面名。而 `Experimental-Result` 是**群組 AVP**，裡面的 `Vendor-Id`
才決定它屬於哪個組織：10415 是 3GPP（查 `diameter_3gpp`），別的廠商有自己的
空間 —— 那些一律不查表（`cause=None`），只標「這則失敗了」。

### 為什麼要自己拆群組 AVP 的位元組

`-T ek` 把一則訊息裡的**所有** `Vendor-Id` 攤成一個清單：

    "diameter_diameter_Vendor-Id": ["10415", "10415"]

一個來自 `Vendor-Specific-Application-Id`，一個來自 `Experimental-Result`。
從攤平的欄位分不出哪個是哪個 —— 而它們可以不同（3GPP 的介面上帶著某廠商的
experimental result）。所以這裡從 `diameter_diameter_Experimental-Result`
的原始位元組把群組拆開，只取它自己那一個 Vendor-Id。

這是 CLAUDE.md 的 Measured decisions「`-T fields` 會把訊息邊界壓沒」的同一個教訓換一個形狀：
**攤平的欄位不告訴你結構，而結構就是語意。**

## 身分：四把鑰匙，其中一把是推導出來的

| AVP | `IdKind` | 說明 |
|---|---|---|
| `Session-Id` (263) | `DIAMETER_SESSION_ID` | RFC 6733 要求全域唯一且不重用，所以 `globally_unique()` |
| `User-Name` (1) 純數字 | `SUPI` | S6a 上就是 IMSI。與 5G 的 SUPI 同一個號碼空間，所以同一份擷取檔裡 4G 與 5G 會併成一條 |
| `User-Name` (1) 帶 `@` | `IMPI` | Cx 上是 IMPI |
| `Public-Identity` (601) | `IMPU` | Cx 的公開身分 |

**IMPI → SUPI 的推導是有條件的。** TS 23.003 §13.3 說沒有 ISIM 時
`IMPI = <IMSI>@ims.mnc<MNC>.mcc<MCC>.3gppnetwork.org`；符合那個形狀時，
`@` 左邊就是 IMSI，於是 Cx 的流程接得上 S6a 的流程。**不符合就不推導** ——
真正的 ISIM 會發自己的 IMPI，那時 `@` 左邊不是任何人的 IMSI，硬推會把兩個
不相干的用戶併成一條，而圖看起來完全合理（CLAUDE.md §4 那一類）。

## 中繼（DRA）：用 Route-Record，不用 Destination-Host

直覺的做法是比對 `Destination-Host` 與線路上的對端 —— 不一致就代表中間有人。
**那個做法在真實的 DRA 上會靜默失效**：代理通常保留原始的 `Origin-Host`
轉送出去，於是同一個主機名同時對到端點與 DRA 兩個位址，「指名的收件者」
看起來就在線路的另一端。實測：拿它去掃含 DRA 的 fixture，找到 0 個中繼。

所以用 **`Route-Record`（AVP 282）**：RFC 6733 §6.7.1 要求 relay/proxy 轉送
請求時必須附上一筆。帶著它的訊息，**送出它的那一端就是中繼** —— 這是正面
證據，不是不一致推論，而且指的是發送者不是收件者。
"""

from __future__ import annotations

import re
from typing import Any

from telcoladder.extract import Frame, first
from telcoladder.extract import to_int as _to_int
from telcoladder.identity import (
    e164_digits, globally_unique, imsi_from_ims_identity, international_msisdn, msisdn_from_tbcd,
)
from telcoladder.model import (
    ENDPOINT_DST_KEY,
    ENDPOINT_SRC_KEY,
    NF_ROLE_HINTS_KEY,
    TRANSACTION_KEY,
    CauseRef,
    Endpoint,
    IdKey,
    IdKind,
    Message,
    PolicyFacts,
    PolicyItem,
)

NAME = "diameter"

#: adapter 之間的排列順序（小的先跑）。Diameter 目前不載送別的協定、
#: 也不被誰承載 —— 排在 ngap(10)/nas(20)/sbi(30) 之後、pfcp(40) 之前。
ORDER = 35

#: 丟給 tshark 的 display filter 片段。漏了它 adapter 一格都收不到，
#: 而且不報錯（見 `plugins.py` 的軸線說明）。
DISPLAY_FILTER = "diameter"

#: `telcoladder check` 要驗證存在的 dissector。
DISSECTORS = ("diameter",)

#: **刻意不宣告 `DECODE_AS`。** Diameter 的 3868（TCP 與 SCTP，RFC 6733 §2.1）
#: 是 IANA 指派的，tshark 認得出來。跑在別的埠上的部署很常見，但那個埠是
#: 部署自訂的 —— 猜一個寫進來只會在別人的擷取檔上把無關流量解成 Diameter。
#: 那種情況用 CLI 的 `--decode-as sctp.port==<埠>,diameter` 疊上去。

def sniff(payload: bytes) -> bool:
    """這段裸位元組是不是一則 Diameter 訊息（RFC 6733 §3 的標頭）？

    判準是**版本欄 = 1 且 24 位元的 Message Length 剛好等於整段長度**。
    網元匯出的裸 Diameter 一格就是一則訊息，所以長度必須嚴格相等 ——
    「長度小於整段」放行的話，任何開頭是 0x01 的東西都會被認成 Diameter。
    最短的合法訊息是 20 位元組的標頭本身。
    """
    return (
        len(payload) >= 20
        and payload[0] == 1
        and int.from_bytes(payload[1:4], "big") == len(payload)
    )


#: 3GPP 的 Vendor-Id（TS 29.230）。`Experimental-Result` 裡是這個值時才查
#: `diameter_3gpp` 表；別的廠商有自己的號碼空間，不查。
VENDOR_3GPP = 10415

#: Application-Id → 介面名稱。**只收有角色推論的介面加基礎訊息**；
#: 其餘的認得出號碼但推不出誰是誰，一律顯示號碼（見檔頭）。
#:
#: 2026-08-23 收了三個（S6a/S6d、Cx/Dx、Gx）。2026-09-05 再收四個：Sh、Rx、
#: SWx、S6b —— 依專業電信工程師的實務經驗，IMS／EPC 的裸 Diameter 匯出裡常見的
#: 就是這四個，之前每一個都只顯示號碼、兩端都沒有名字。
#:
#: 號碼取自 IANA 的 Diameter Application-Id 登錄，並與 Wireshark 的 Diameter
#: 字典逐一對過（`tests/test_adapter_diameter.py`）。
APPLICATIONS: dict[int, str] = {
    0: "Base",
    16777216: "Cx/Dx",
    16777217: "Sh",
    16777236: "Rx",
    16777238: "Gx",
    16777251: "S6a/S6d",
    16777265: "SWx",
    16777272: "S6b",
    # Sd（TS 29.212）：PCRF ↔ TDF。名稱取自 Wireshark 的 Diameter 字典
    # （`3GPP Sd`，由 `tests/test_policy_fields.py` 對它重跑）。
    16777303: "Sd",
}

#: Command-Code → 命令名稱。命令碼由 IANA **全域**配發（不像 Experimental-
#: Result-Code 那樣要看 Vendor），所以這張表是平的、不分介面。
#:
#: 名稱與 Wireshark 字典的 `<command>` 一致，由測試拿 tshark 的 Info 欄
#: 交叉驗證 —— 但**只驗名稱有沒有出現，不逐字比對整句**：tshark 的措辭
#: 會隨版本改，把它當契約是 CLAUDE.md §4 明列的坑。
COMMANDS: dict[int, str] = {
    # RFC 6733 基礎
    257: "Capabilities-Exchange",
    258: "Re-Auth",
    271: "Accounting",
    274: "Abort-Session",
    275: "Session-Termination",
    280: "Device-Watchdog",
    282: "Disconnect-Peer",
    # RFC 4006 信用控制（Gx 借用同一個命令碼）
    272: "Credit-Control",
    # NASREQ（RFC 7155）—— Rx 與 S6b 借用同一個命令碼
    265: "AA",
    # Sh（TS 29.329）
    306: "User-Data",
    307: "Profile-Update",
    308: "Subscribe-Notifications",
    309: "Push-Notification",
    # Cx/Dx（TS 29.229）
    300: "User-Authorization",
    301: "Server-Assignment",
    302: "Location-Info",
    303: "Multimedia-Auth",
    304: "Registration-Termination",
    305: "Push-Profile",
    # S6a/S6d（TS 29.272）
    316: "3GPP-Update-Location",
    317: "3GPP-Cancel-Location",
    318: "3GPP-Authentication-Information",
    319: "3GPP-Insert-Subscriber-Data",
    320: "3GPP-Delete-Subscriber-Data",
    321: "3GPP-Purge-UE",
    322: "3GPP-Reset",
    323: "3GPP-Notify",
    # Sd（TS 29.212）：TSR / TSA
    8388637: "TDF-Session",
}

#: `Experimental-Result` 群組 AVP 裡我們要的兩個成員（RFC 6733 §4.5 / TS 29.230）。
_AVP_VENDOR_ID = 266
_AVP_EXPERIMENTAL_RESULT_CODE = 298

#: 小於這個值的結果碼是成功或資訊性的（RFC 6733 §7.1：1xxx 資訊、2xxx 成功）。
_FIRST_FAILURE_CODE = 3000

#: `DIAMETER_REDIRECT_INDICATION`（RFC 6733 §7.1.3）。落在 3xxx 協定錯誤那一段，
#: 但**帶著 Redirect-Host 時它不是拒絕**：redirect agent（Cx／Sh 上是 SLF，
#: TS 29.228／29.328）在告訴發送端「改送這台」，發送端重送，結局由重送後
#: 的那個 answer 決定。把它標紅的症狀是：每一筆走過 SLF 的 Cx／Sh 交易都
#: 是紅的，而它們全部成功 —— 與 `pfcp.py` 的 #2/#3、`sip.py` 的 401 同一族
#: （流程不是結局）。**沒有 Redirect-Host 的 3006 仍然是失敗**：那時發送端
#: 無處可去。
_REDIRECT_INDICATION = 3006


def _hex_bytes(value: Any) -> bytes | None:
    """`-T ek` 的 `aa:bb:cc` 字串 → bytes。不是那個形狀就回 None。"""
    raw = first(value)
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return bytes.fromhex(raw.replace(":", ""))
    except ValueError:
        return None


def _walk_avps(payload: bytes):
    """走訪一段 AVP 序列，吐 `(code, vendor_id, 資料)`。

    只走一層 —— 呼叫端要巢狀就自己再走一次。長度不合理就停：寧可少讀，
    也不要讀出界或無限迴圈（比照 `test_no_real_subscriber_data` 的 pcapng
    區塊走訪）。
    """
    offset = 0
    while offset + 8 <= len(payload):
        code = int.from_bytes(payload[offset:offset + 4], "big")
        flags = payload[offset + 4]
        length = int.from_bytes(payload[offset + 5:offset + 8], "big")
        if length < 8 or offset + length > len(payload):
            return
        header = 12 if flags & 0x80 else 8
        if length < header:
            return
        vendor = (
            int.from_bytes(payload[offset + 8:offset + 12], "big")
            if flags & 0x80 else None
        )
        yield code, vendor, payload[offset + header:offset + length]
        # AVP 之間補齊到 4 的倍數（長度欄不含補齊，RFC 6733 §4.1）。
        offset += length + (-length % 4)


def _experimental_result(block: dict[str, Any]) -> tuple[int, int] | None:
    """`Experimental-Result` 群組 AVP → `(vendor_id, code)`。

    **從原始位元組拆，不讀攤平的欄位。** 理由見檔頭：`-T ek` 把一則訊息裡
    所有 `Vendor-Id` 攤成一個清單，分不出哪個屬於這個群組。
    """
    payload = _hex_bytes(block.get("diameter_diameter_Experimental-Result"))
    if payload is None:
        return None
    vendor: int | None = None
    code: int | None = None
    for avp_code, _avp_vendor, data in _walk_avps(payload):
        if avp_code == _AVP_VENDOR_ID and len(data) >= 4:
            vendor = int.from_bytes(data[:4], "big")
        elif avp_code == _AVP_EXPERIMENTAL_RESULT_CODE and len(data) >= 4:
            code = int.from_bytes(data[:4], "big")
    if vendor is None or code is None:
        return None
    return vendor, code


def _result(block: dict[str, Any]) -> tuple[CauseRef | None, bool]:
    """這則訊息的結果 —— `(要查哪張表的哪個號碼, 是不是失敗)`。

    三種情況，處置不同：

    1. **基礎 `Result-Code`** → `diameter_base`
    2. **`Experimental-Result` 且 Vendor 是 3GPP** → `diameter_3gpp`
    3. **`Experimental-Result` 但 Vendor 不是 3GPP** → 認得出成敗，但
       **不給 cause**（那是別人的號碼空間，我們沒有那張表）。不猜。

    兩者同時出現時以 `Experimental-Result` 為準 —— 3GPP 的慣例是基礎欄位
    留白或帶一個籠統值，精確的原因在 experimental 那邊。
    """
    experimental = _experimental_result(block)
    if experimental is not None:
        vendor, code = experimental
        failed = code >= _FIRST_FAILURE_CODE
        if vendor == VENDOR_3GPP:
            return CauseRef(table="diameter_3gpp", value=code), failed
        return None, failed

    code = _to_int(first(block.get("diameter_diameter_Result-Code")))
    if code is None:
        # 請求本來就沒有結果碼；回應少了它是對端實作有問題，但不是我們能
        # 判定的失敗 —— 不標。
        return None, False
    if code == _REDIRECT_INDICATION and _redirect_hosts(block):
        # 路由指示，不是拒絕（見 `_REDIRECT_INDICATION`）。cause 照給 ——
        # 梯形圖上仍要看得到「這是 3006」與它的出處。
        return CauseRef(table="diameter_base", value=code), False
    return CauseRef(table="diameter_base", value=code), code >= _FIRST_FAILURE_CODE


def _redirect_hosts(block: dict[str, Any]) -> list[str]:
    """`Redirect-Host`（AVP 292）—— redirect agent 要發送端改送的主機。"""
    return [str(h).strip() for h in _as_list(block.get("diameter_diameter_Redirect-Host")) if h]


def _identity_keys(block: dict[str, Any]) -> set[IdKey]:
    """這則訊息暴露出來的身分。推導規則見檔頭。"""
    keys: set[IdKey] = set()

    session = first(block.get("diameter_diameter_Session-Id"))
    if session:
        # RFC 6733 §8.8 要求 Session-Id 全域唯一且**不重用**，所以不需要
        # 連線範圍前綴，也不需要 episode —— 與 NGAP UE ID／PFCP SEID 相反。
        keys.add(globally_unique(IdKind.DIAMETER_SESSION_ID, session))

    user = first(block.get("diameter_diameter_User-Name"))
    if user:
        text = str(user).strip()
        if text.isdigit():
            # S6a 的 User-Name 就是 IMSI。與 5G 的 SUPI 是同一個號碼空間
            # （`model.IdKind.SUPI` 的說明：「≈ IMSI」），所以同一份擷取檔裡
            # 4G 與 5G 的流程會併起來 —— 那正是要的。
            keys.add(globally_unique(IdKind.SUPI, text))
        elif "@" in text:
            keys.add(globally_unique(IdKind.IMPI, text))
            # **只在形狀完全吻合時推導**。ISIM 發的 IMPI 過不了那個比對，
            # 於是不會被誤接到某個 IMSI 身上。判準住在 `identity.py` ——
            # SIP adapter（T7）用的是同一份（見那裡的說明）。
            derived = imsi_from_ims_identity(text)
            if derived:
                keys.add(globally_unique(IdKind.SUPI, derived))

    for impu in _as_list(block.get("diameter_diameter_Public-Identity")):
        if impu:
            keys.add(globally_unique(IdKind.IMPU, str(impu).strip()))
            # `sip:+…@` 或 `tel:+…` 形式的公開身分就是號碼。**只收國際形式**（見
            # `identity.international_msisdn`）—— 本地形式要補國碼，這裡不猜。
            number = international_msisdn(str(impu))
            if number:
                keys.add(globally_unique(IdKind.MSISDN, number))

    # **同一個門號的 Diameter 併成一條**（2026-09-13）。被叫號碼的 Cx 路由查詢與
    # 每一段 Sh 查詢各自只有 Session-Id，不收門號的話每段各成一條流程，沒有一條說得出「這是誰」。
    #
    # Sh 的 `User-Identity` 裡是 TBCD 的 `MSISDN`（國際形式）。
    for raw in _as_list(block.get("diameter_diameter_MSISDN")):
        number = msisdn_from_tbcd(raw)
        if number:
            keys.add(globally_unique(IdKind.MSISDN, number))
    # Rf／Gy 的 `Subscription-Id`：型別與資料是位置對位置的陣列，**只收型別 0（END_USER_E164）**。
    # 型別 1 是 IMSI、2 是 SIP URI —— 同一個欄位裝著不同的號碼空間，不看型別就會把 IMSI 當門號。
    kinds = _as_list(block.get("diameter_diameter_Subscription-Id-Type"))
    for kind, data in zip(kinds, _as_list(block.get("diameter_diameter_Subscription-Id-Data"))):
        if _to_int(kind) == _SUBSCRIPTION_ID_E164:
            number = e164_digits(data)
            if number:
                keys.add(globally_unique(IdKind.MSISDN, number))
        elif _to_int(kind) == _SUBSCRIPTION_ID_IMSI:
            # 型別 1 就是 IMSI（RFC 4006 §8.47）—— Gx / Gy 的 CCR 用它指名訂戶，而 `User-Name`
            # 常常不帶。同一個號碼空間（SUPI ≈ IMSI），所以 Gx 的流程併得進 S5/S8 的訂戶。
            # 只收純數字、長度合理的 —— 其他形狀不是 IMSI，不猜。
            imsi = str(data).strip()
            if imsi.isdigit() and 6 <= len(imsi) <= 15:
                keys.add(globally_unique(IdKind.SUPI, imsi))

    return keys


#: `Subscription-Id-Type` 的 END_USER_E164（RFC 4006 §8.47）。
_SUBSCRIPTION_ID_E164 = 0
#: `Subscription-Id-Type` 的 END_USER_IMSI。
_SUBSCRIPTION_ID_IMSI = 1


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _label(block: dict[str, Any]) -> str | None:
    """`3GPP-Update-Location Request`。命令碼不認得時老實顯示號碼。"""
    code = _to_int(first(block.get("diameter_diameter_cmd_code")))
    if code is None:
        return None
    is_request = bool(first(block.get("diameter_diameter_flags_request")))
    name = COMMANDS.get(code, f"Diameter command {code}")
    return f"{name} {'Request' if is_request else 'Answer'}"


# ── policy：Gx / Sd 的規則 AVP ────────────────────────────────────────
#
# **為什麼從原始位元組拆。** `-T ek` 把整則訊息的 `Charging-Rule-Name` 攤成一個清單 ——
# 一則 CCA 同時裝了三條規則、RAR 同時裝與拆時，清單裡的名字分不出哪個是裝的、哪個是拆的、
# 哪個是報告的（與檔頭 `Experimental-Result` 的 `Vendor-Id` 同一件事：攤平的欄位不告訴你結構，
# 而結構就是語意）。群組 AVP 本身在 ek 裡是一段 hex（`diameter_diameter_Charging-Rule-Install`），
# 照 `_walk_avps` 拆一層一層。

#: Gx 與 Sd 的 Application-Id → 介面名。
_POLICY_INTERFACES = {16777238: "gx", 16777303: "sd"}

# AVP 號碼（TS 29.212）。名稱與號碼由 `tests/test_policy_fields.py` 對 Wireshark 的字典核對。
_A_CR_INSTALL, _A_CR_REMOVE, _A_CR_DEFINITION = 1001, 1002, 1003
_A_CR_BASE_NAME, _A_CR_NAME, _A_PRECEDENCE, _A_CR_REPORT = 1004, 1005, 1010, 1018
_A_PCC_RULE_STATUS, _A_RULE_FAILURE_CODE = 1019, 1031
_A_FLOW_INFORMATION, _A_FLOW_DESCRIPTION, _A_TDF_APP_ID = 1058, 507, 1088
_A_ADC_INSTALL, _A_ADC_REMOVE, _A_ADC_DEFINITION = 1092, 1093, 1094
_A_ADC_BASE_NAME, _A_ADC_NAME, _A_ADC_REPORT = 1095, 1096, 1097

_PCC_RULE_STATUS = {0: "ACTIVE", 1: "INACTIVE", 2: "TEMPORARY_INACTIVE"}
_CC_REQUEST_TYPES = {1: "initial", 2: "update", 3: "termination", 4: "event"}


def _group_payloads(block: dict[str, Any], name: str) -> list[bytes]:
    """某個群組 AVP 在這則訊息裡的每一個實例的內容（不含 AVP 標頭）。"""
    out: list[bytes] = []
    for value in _as_list(block.get(f"diameter_diameter_{name}")):
        raw = _hex_bytes(value)
        if raw is not None:
            out.append(raw)
    return out


def _flow_descriptions(payload: bytes) -> tuple[bytes, ...]:
    flows: list[bytes] = []
    for code, _vendor, data in _walk_avps(payload):
        if code == _A_FLOW_INFORMATION:
            flows.extend(d for c, _v, d in _walk_avps(data) if c == _A_FLOW_DESCRIPTION)
    return tuple(flows)


def _u32(data: bytes) -> int | None:
    return int.from_bytes(data[:4], "big") if len(data) >= 4 else None


def _install_items(payloads: list[bytes], *, definition: int, name: int, base: int,
                   definition_kind: str, name_kind: str, base_kind: str) -> list[PolicyItem]:
    """`Charging-Rule-Install` / `ADC-Rule-Install` 每個實例 → 每條規則一個條目。

    一個實例可以同時裝好幾個名字（TS 29.212 允許重複），所以逐成員展開。
    **有 Definition 的是動態規則，只有名字的是預先定義的規則** —— 那是協定欄位說的，不是猜的。
    """
    items: list[PolicyItem] = []
    for payload in payloads:
        for code, _vendor, data in _walk_avps(payload):
            if code == definition:
                rule_name = b""
                app_id: bytes | None = None
                precedence: int | None = None
                for inner, _v, value in _walk_avps(data):
                    if inner == name:
                        rule_name = value
                    elif inner == _A_TDF_APP_ID:
                        app_id = value
                    elif inner == _A_PRECEDENCE:
                        precedence = _u32(value)
                items.append(PolicyItem("install", definition_kind, rule_name,
                                        flows=_flow_descriptions(data), app_id=app_id, precedence=precedence))
            elif code == name:
                items.append(PolicyItem("install", name_kind, data))
            elif code == base:
                items.append(PolicyItem("install", base_kind, data))
    return items


def _remove_items(payloads: list[bytes], *, name: int, base: int,
                  name_kind: str, base_kind: str) -> list[PolicyItem]:
    items: list[PolicyItem] = []
    for payload in payloads:
        for code, _vendor, data in _walk_avps(payload):
            if code == name:
                items.append(PolicyItem("remove", name_kind, data))
            elif code == base:
                items.append(PolicyItem("remove", base_kind, data))
    return items


def _report_items(payloads: list[bytes], *, name: int, base: int,
                  name_kind: str, base_kind: str) -> list[PolicyItem]:
    """`Charging-Rule-Report`：一個狀態與失敗碼適用於同一個實例裡列出的每個名字。"""
    items: list[PolicyItem] = []
    for payload in payloads:
        names: list[tuple[str, bytes]] = []
        status: str | None = None
        failure: str | None = None
        for code, _vendor, data in _walk_avps(payload):
            if code == name:
                names.append((name_kind, data))
            elif code == base:
                names.append((base_kind, data))
            elif code == _A_PCC_RULE_STATUS:
                value = _u32(data)
                status = _PCC_RULE_STATUS.get(value, str(value)) if value is not None else None
            elif code == _A_RULE_FAILURE_CODE:
                value = _u32(data)
                failure = str(value) if value is not None else None
        items.extend(PolicyItem("report", kind, raw, status=status, failure=failure) for kind, raw in names)
    return items


def _policy_facts(block: dict[str, Any], application: int | None) -> PolicyFacts | None:
    """Gx / Sd 訊息對 policy 說了什麼。其他介面回 None。"""
    interface = _POLICY_INTERFACES.get(application) if application is not None else None
    if interface is None:
        return None
    items: list[PolicyItem] = []
    items += _install_items(_group_payloads(block, "Charging-Rule-Install"), definition=_A_CR_DEFINITION,
                            name=_A_CR_NAME, base=_A_CR_BASE_NAME, definition_kind="pcc-rule",
                            name_kind="predefined", base_kind="rule-base")
    items += _remove_items(_group_payloads(block, "Charging-Rule-Remove"), name=_A_CR_NAME,
                           base=_A_CR_BASE_NAME, name_kind="rule", base_kind="rule-base")
    items += _report_items(_group_payloads(block, "Charging-Rule-Report"), name=_A_CR_NAME,
                           base=_A_CR_BASE_NAME, name_kind="rule", base_kind="rule-base")
    items += _install_items(_group_payloads(block, "ADC-Rule-Install"), definition=_A_ADC_DEFINITION,
                            name=_A_ADC_NAME, base=_A_ADC_BASE_NAME, definition_kind="adc",
                            name_kind="adc", base_kind="adc-base")
    items += _remove_items(_group_payloads(block, "ADC-Rule-Remove"), name=_A_ADC_NAME,
                           base=_A_ADC_BASE_NAME, name_kind="adc", base_kind="adc-base")
    items += _report_items(_group_payloads(block, "ADC-Rule-Report"), name=_A_ADC_NAME,
                           base=_A_ADC_BASE_NAME, name_kind="adc", base_kind="adc-base")

    cc_type = _to_int(first(block.get("diameter_diameter_CC-Request-Type")))
    ipv4 = first(block.get("diameter_diameter_Framed-IP-Address_IPv4"))
    apn = first(block.get("diameter_diameter_Called-Station-Id"))
    return PolicyFacts(
        interface=interface,
        cc_type=_CC_REQUEST_TYPES.get(cc_type) if cc_type is not None else None,
        cc_number=_to_int(first(block.get("diameter_diameter_CC-Request-Number"))),
        ue_ipv4=str(ipv4) if ipv4 else None,
        apn=str(apn).strip() if apn else None,
        items=tuple(items),
    )


def parse(frame: Frame) -> list[Message]:
    messages: list[Message] = []

    for block in frame.layer("diameter"):
        label = _label(block)
        if label is None:
            continue

        cause, failed = _result(block)

        detail: dict[str, str] = {}

        code = _to_int(first(block.get("diameter_diameter_cmd_code")))
        if code is not None:
            # **線路上寫著的命令碼，不是從顯示字串反推的。**
            # `nf.py` 判角色需要 `(Application-Id, Command-Code)`。它原本
            # `import COMMANDS` 再拿 `msg.label` 去反查 —— 那條路有兩個問題：
            # 核心因此指名相依一個特定 adapter，而且 label 是**顯示字串**，
            # 措辭一改反查就靜默落空、角色整片消失（§4 那一類）。
            detail["command-code"] = str(code)

        application = _to_int(first(block.get("diameter_diameter_applicationId")))
        if application is not None:
            detail["application-id"] = str(application)
            interface = APPLICATIONS.get(application)
            if interface:
                # **協定自己說了它走哪個介面。** 這比 `interfaces.py` 從網元
                # 角色反推可靠得多 —— 角色是我們推的，Application-Id 是線路上
                # 寫著的。呈現層優先用這個（`callflow.events`）。
                detail["reference_point"] = interface

        records = [str(r).strip() for r in _as_list(
            block.get("diameter_diameter_Route-Record")) if r]
        if records:
            # **這則訊息被轉送過，而且是送出它的那一端轉的。**
            # RFC 6733 §6.7.1：relay/proxy 轉送請求時必須附一筆 Route-Record。
            # 契約裡的另一把通用鑰匙（`nf.find_relays`）：SIP 之後會用 `Via`
            # 填同一個鍵 —— nf.py 只認鑰匙，不認協定。
            detail["relay-record"] = ",".join(records)

        session = first(block.get("diameter_diameter_Session-Id"))
        if session:
            detail["session-id"] = str(session)
        icid = first(block.get("diameter_diameter_IMS-Charging-Identifier"))
        if icid:
            # Rf 的 ICID —— 與 SIP `P-Charging-Vector` 的 `icid-value` 是同一個值。
            # **只當屬性**，理由見 `adapters/sip.py` 同名那段。
            detail["icid"] = str(icid).strip()

        origin_host = str(first(block.get("diameter_diameter_Origin-Host")) or "").strip()
        destination_host = str(first(block.get("diameter_diameter_Destination-Host")) or "").strip()
        hop = _to_int(first(block.get("diameter_diameter_hopbyhopid")))
        if origin_host:
            detail["origin-host"] = origin_host
        if destination_host:
            detail["destination-host"] = destination_host
        if hop is not None:
            detail["hop-by-hop-id"] = str(hop)
        if str(first(block.get("diameter_diameter_flags_T"))).lower() in ("true", "1"):
            # RFC 6733 §3 的 T 旗標：發送端明講這是重送（連線失效後的重試）。
            # `flowtable._diameter_retrans` 靠它把「確定」與「看起來像」分開。
            detail["retransmitted"] = "1"
        if not frame.src_ip:
            # **沒有 IP 層**（網元匯出的裸 Diameter，link type USER n）：端點只能
            # 來自協定自己。Origin-Host 每則都有；Destination-Host 只有 request
            # 帶，answer 的對端由 `endpoints.fill_hostless` 靠 Hop-by-Hop 配回
            # request 的來源。這裡只交事實，不做配對 —— 配對要看整份檔。
            if origin_host:
                detail[ENDPOINT_SRC_KEY] = origin_host
            if destination_host:
                detail[ENDPOINT_DST_KEY] = destination_host
            if hop is not None:
                detail[TRANSACTION_KEY] = f"hop:{hop}"

        redirect_hosts = _redirect_hosts(block)
        if redirect_hosts:
            detail["redirect-host"] = ",".join(redirect_hosts)
            if cause is not None and cause.value == _REDIRECT_INDICATION and cause.table == "diameter_base":
                # **回 3006 ＋ Redirect-Host 的那台就是 redirect agent。** Cx／Sh 上
                # 那是 SLF（TS 29.228／29.328）。這是線路上寫著的事實，走通用的
                # 角色提示鍵交給 `nf.py`，與 `gtpv2.py`／`sip.py` 同一條路。
                # 裸匯出（沒有 IP 層）時端點鍵是 Origin-Host，提示也用它。
                sender = frame.src_ip or origin_host
                if sender:
                    detail[NF_ROLE_HINTS_KEY] = f"{sender}=SLF"

        end_to_end = _to_int(first(block.get("diameter_diameter_endtoendid")))
        if end_to_end is not None:
            # **同一則訊息在轉送路徑上會被看到好幾次。** RFC 6733 §6.2：中繼
            # 配新的 Hop-by-Hop，但 End-to-End 原樣保留 —— 所以 end 才是
            # 「這是同一則訊息」的身分，hop 是逐段的配對。`procedures.py`
            # 靠它避免把一次失敗算成兩次。
            detail["end-to-end-id"] = str(end_to_end)

        messages.append(
            Message(
                frame=frame.number,
                ts=frame.ts,
                abs_ts=frame.abs_ts,
                protocol=NAME,
                src=Endpoint(frame.src_ip, frame.src_port),
                dst=Endpoint(frame.dst_ip, frame.dst_port),
                label=label,
                identity_keys=frozenset(_identity_keys(block)),
                cause=cause,
                is_failure=failed,
                detail=detail,
                policy=_policy_facts(block, application),
            )
        )

    return messages


__all__ = [
    "APPLICATIONS",
    "COMMANDS",
    "DISPLAY_FILTER",
    "DISSECTORS",
    "NAME",
    "ORDER",
    "VENDOR_3GPP",
    "parse",
]
