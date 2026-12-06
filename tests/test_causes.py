"""cause 查表。

這一層的正確性直接等於工具的可信度。目標使用者會去查你引的條號 ——
引錯一次，整個工具就沒人再信。所以測試守的不只是「查得到」，
更是「查不到時有沒有老實說」。
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from conftest import assert_matches_oracle

from telcoladder.causes import DATA_DIR, annotate, describe, lookup, table_names
from telcoladder.model import CauseRef, Endpoint, Message

_CAUSES_DIR = Path(__file__).resolve().parent.parent / "telcoladder" / "data" / "causes"
from telcoladder.render_mermaid import render
from telcoladder.model import Flow


# ── 查得到的情況 ───────────────────────────────────────────────────────


def test_the_readme_states_the_real_number_of_catalogued_causes() -> None:
    """README 開場宣稱「**488 of them**」。**數字是對程式的宣稱** —— 表長了
    而句子沒跟上，就是一句安靜的假話，而且沒有任何東西會報錯。

    第一版寫成 541（把 workspace changelog 的分項相加，而那份分項本身是錯
    的：5G+PFCP 記成 259，實際 206）。量出來才對得上。
    """
    from telcoladder.causes import _load_tables

    measured = sum(len(t) for t in _load_tables().values())
    root = Path(__file__).resolve().parents[1]
    readme = (root / "README.md").read_text(encoding="utf-8")
    claimed = re.search(r"\*\*(\d+) of them\*\*", readme)
    assert claimed, "README 開場不再宣稱一個數字了 —— 改了句子請一併改這條測試"
    assert int(claimed.group(1)) == measured, (
        f"README 說 {claimed.group(1)} 條 cause，實際 {measured} 條"
    )

    # 同一個數字也印在社群預覽圖上。**圖片本身沒人會 grep**，但它的產生器會 ——
    # 表長了而圖沒重畫，那張圖就在 GitHub、Slack、X 上替我們說一句過期的話。
    card = (root / "docs" / "social-preview.html").read_text(encoding="utf-8")
    on_card = re.search(r">(\d+) spec-cited cause explanations<", card)
    assert on_card, "社群預覽圖不再宣稱一個數字了 —— 改了版面請一併改這條測試"
    assert int(on_card.group(1)) == measured, (
        f"docs/social-preview.html 說 {on_card.group(1)} 條，實際 {measured} 條 —— "
        f"重跑檔頭那行 Chrome 指令把 docs/social-preview.png 也一起更新"
    )

    # 第三處：`AGENTS.md` 拿這個數字對 agent 說明「你引用的是什麼」。它一樣會過期，
    # 而 agent 不會去查證我們自己寫的數字。
    agents = (root / "AGENTS.md").read_text(encoding="utf-8")
    in_agents = re.search(r"(\d+) catalogued cause values", agents)
    assert in_agents, "AGENTS.md 不再宣稱一個數字了 —— 改了句子請一併改這條測試"
    assert int(in_agents.group(1)) == measured, (
        f"AGENTS.md 說 {in_agents.group(1)} 條 cause，實際 {measured} 條"
    )


def test_the_readme_coverage_table_counts_each_generation() -> None:
    """README 的「What it reads」表把 775 拆成三代 —— **三個數字，三句宣稱**。

    總數那條測試守不到拆分：4G 加一張表、IMS 少一張，總數對得上、分項卻錯了，
    而讀者看的正是分項（「IMS 有 333 條」才是他決定要不要用的理由）。
    表名的前綴就是世代，量出來比對。
    """
    from telcoladder.causes import _load_tables

    generations = {
        "5G core": ("ngap_", "nas_5g", "pfcp"),
        "4G / EPC": ("s1ap_", "nas_eps", "gtpv2"),
        "IMS": ("diameter_", "sip_status", "q850", "megaco"),
    }
    tables = _load_tables()
    assigned = {
        name: gen
        for name in tables
        for gen, prefixes in generations.items()
        if name.startswith(prefixes)
    }
    assert set(assigned) == set(tables), (
        f"這些表沒有被歸到任何世代，README 的表就漏了它們："
        f"{sorted(set(tables) - set(assigned))}"
    )

    measured = {gen: 0 for gen in generations}
    for name, entries in tables.items():
        measured[assigned[name]] += len(entries)

    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    for gen, count in measured.items():
        row = re.search(rf"^\| \*\*{re.escape(gen)}\*\* \|.*\| (\d+) \|$", readme, re.M)
        assert row, f"README 的覆蓋表沒有 {gen} 這一列了 —— 改了表請一併改這條測試"
        assert int(row.group(1)) == count, (
            f"README 說 {gen} 有 {row.group(1)} 條 cause，實際 {count} 條"
        )


def test_the_readme_does_not_promise_a_clause_for_every_cause() -> None:
    """**7 張表有 clause，11 張沒有** —— 4G（S1AP / NAS-EPS）、GTPv2、PFCP
    與 Diameter 只帶規範文件，不帶條號，因為那些條號沒有經過人工核對
    （T-DIAM-CLAUSE）。

    工具還只讀 5G 的時候，「each cause code resolved to the 3GPP clause」是
    真的；4G 進來之後那句話變成超額宣稱，而**擴寫開場的人正是最容易順手
    留著它的人**。這條測試守的是：開場不准對全體 cause 承諾條號。
    """
    with_clause = [t for t, entries in _tables_raw().items() if entries.get("clause")]
    without = [t for t, entries in _tables_raw().items() if not entries.get("clause")]
    assert with_clause and without, "前提變了：現在不是有的有、有的沒有"

    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    hero = readme.split("## What it does today")[0]
    assert "3GPP clause it comes from" not in hero, (
        f"開場對全體 cause 承諾了條號，但 {len(without)} 張表沒有條號："
        f"{sorted(without)}"
    )


def _tables_raw() -> dict[str, dict]:
    return {f.stem: yaml.safe_load(f.read_text(encoding="utf-8"))
            for f in sorted(DATA_DIR.glob("*.yaml"))}


def test_known_cause_carries_its_spec_reference():
    info = lookup(CauseRef("nas_5gmm", 111))
    assert info is not None
    assert info.name == "Protocol error, unspecified"
    assert info.spec == "3GPP TS 24.501"
    assert info.clause == "§9.11.3.2"


def test_ngap_cause_groups_are_separate_tables():
    """五個群組各自從 0 編號，**絕不能混用**。

    NGAP 的 Cause 是 CHOICE：radioNetwork 的 #21 是「無線連線遺失」，
    nas 的 #21 根本不存在。若 adapter 讀了外層的 `ngap.cause` 選擇器
    而不是群組欄位，就會查到完全無關的解釋 —— 而且看起來很合理。
    """
    radio = lookup(CauseRef("ngap_radioNetwork", 21))
    assert radio is not None and "radio-connection-with-ue-lost" == radio.name
    # 同一個號碼在別的群組裡是不同東西（或不存在）。
    assert lookup(CauseRef("ngap_nas", 21)) is None


# ── 查不到的情況 ───────────────────────────────────────────────────────


def test_unknown_cause_returns_none_rather_than_guessing():
    assert lookup(CauseRef("nas_5gmm", 254)) is None


def test_unknown_cause_is_reported_as_uncatalogued_not_as_unknown_error():
    """未收錄時仍要印出表名與號碼，使用者才查得下去。

    「未知錯誤」是最沒用的輸出；「nas_5gmm #254 尚未收錄」至少讓人
    知道該翻哪一份規範的哪一張表。
    """
    text = describe(CauseRef("nas_5gmm", 254))
    assert "nas_5gmm" in text and "254" in text and "not in this tool's cause table" in text


def test_unknown_table_does_not_explode():
    assert lookup(CauseRef("不存在的表", 1)) is None
    assert "not in this tool's cause table" in describe(CauseRef("不存在的表", 1))


# ── 表格資料本身的完整性 ───────────────────────────────────────────────


@pytest.mark.parametrize("path", sorted(DATA_DIR.glob("*.yaml")), ids=lambda p: p.name)
def test_every_table_declares_its_source(path):
    """每張表都必須聲明規範出處。

    少了出處的表就是「來路不明的說法」，那正是本專案要避免的東西。
    """
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    # 出處不必然是 3GPP —— Diameter 的基礎結果碼出自 IETF（2026-08-23）。
    # ITU-T 是第三個來源（2026-09-06 的 Q.850 表）—— 規範文件，不是條號。
    assert raw["spec"].startswith(("3GPP TS", "RFC ", "ITU-T ")), raw["spec"]
    # **`clause` 選用。** 有些登錄表沒有單一節號可指（Diameter 的號碼由
    # 不同 RFC 陸續補進同一個 IANA 登錄），而人工核對還沒做。
    # 有寫就必須是節號的形狀；沒寫就是明確的「還沒核對」，不是漏填。
    if "clause" in raw:
        assert raw["clause"].startswith("§"), raw["clause"]
    assert raw["table"] == path.stem, "檔名必須等於表名，載入器靠這個對應"


@pytest.mark.parametrize("path", sorted(DATA_DIR.glob("*.yaml")), ids=lambda p: p.name)
def test_every_entry_has_a_name_and_plain_explanation(path):
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    for value, body in (raw.get("causes") or {}).items():
        assert body.get("name"), f"{path.name} 的 #{value} 沒有正式名稱"
        assert body.get("plain"), f"{path.name} 的 #{value} 沒有白話解釋"


def test_all_expected_tables_are_present():
    assert set(table_names()) == {
        "nas_5gmm", "nas_5gsm",
        "ngap_radioNetwork", "ngap_transport", "ngap_nas", "ngap_protocol", "ngap_misc",
        # Diameter（2026-08-23）。**兩張是刻意的** —— 同一個號碼在
        # `Result-Code` 與 `Experimental-Result-Code` 裡意思完全不同，
        # 合成一張就等於讓工具給出看起來合理的錯誤解釋。
        "diameter_base", "diameter_3gpp",
        # Gx / Sd 規則回報裡的兩個列舉（DPI 排障 P1）：不是 Result-Code，住在 Charging-Rule-Report 裡。
        "diameter_rule_failure_code", "diameter_pcc_rule_status",
        # 4G（T-4G-CAUSE 第一批，2026-08-29）。EMM 先做 —— Attach/TAU 的
        # 常見失敗都落在這張表。S1AP 五張與 ESM 一張還沒有，`describe()`
        # 對它們照實回答「未收錄」。
        "nas_eps_emm",
        # GTPv2-C（第二批，2026-08-29）。**82 條，不是 oracle 的 132** ——
        # Spare／Reserved／Shall-not-be-used 刻意不收，而那個省略由
        # `test_adapter_gtpv2.py` 逐條檢查過。
        "gtpv2",
        # S1AP（第三批，2026-08-29）。**五組各一張，與 NGAP 同理**（§3.2）——
        # `s1ap.cause` 只是外層選擇子，五個群組各自從 0 起算，合成一張就會
        # 把 radioNetwork 的 #21 解釋成另一組的 #21，而那看起來完全合理。
        "s1ap_radioNetwork", "s1ap_transport", "s1ap_nas",
        "s1ap_protocol", "s1ap_misc",
        # ESM（第四批，2026-08-29）—— T-4G-CAUSE 收尾。這張是 EMM #19
        # 「ESM failure」白話裡那句「真正的原因在 ESM cause 裡」的去處。
        "nas_eps_esm",
        # PFCP（2026-08-29）—— 補上 CI 檔頭記了很久的缺口：「失敗訊息標得
        # 出來、給不出條文出處」。adapter 的 CauseRef 同日接上。
        "pfcp",
        # SIP 狀態碼與 Reason 標頭裡的 Q.850（2026-09-06，T-ENGINEER-LOOP #7）——
        # IMS 那一半的「帶出處的解釋」。兩張都對 oracle 完整；`outcome: user`
        # 把「一方自己的結局」與網路失敗分開（判準在表裡，不在程式裡）。
        "sip_status", "q850",
        # H.248 的 Error descriptor（2026-09-06，與 megaco adapter 同日）。
        "megaco_error",
    }


# ── oracle 完整性（5G ＋ PFCP，2026-08-29）────────────────────────────
#
# 4G 各表的 oracle 比對住在各自的 adapter 測試檔；5G 這五張與 NAS 兩張
# 建表早於「對 oracle 重跑比對」的紀律，結果**四張不完整、兩處手抄漂移**
# 存在了兩週沒人發現（ngap_radioNetwork 29/59、nas_5gmm 32/50、
# nas_5gsm 26/46、ngap_nas 5/7 —— 全部靜默：查不到就「未收錄」，
# 而「未收錄」看起來像是刻意的）。這一節讓那件事從此會亮紅。

_ORACLE_COMPLETE = {
    "ngap_radioNetwork": "ngap.radioNetwork",
    "ngap_transport": "ngap.transport",
    "ngap_nas": "ngap.nas",
    "ngap_protocol": "ngap.protocol",
    "ngap_misc": "ngap.misc",
    "nas_5gmm": "nas-5gs.mm.5gmm_cause",
    "nas_5gsm": "nas-5gs.sm.5gsm_cause",
    # SIP／Q.850（2026-09-06）。`sip.Status-Code` 本身沒有值表，oracle 是
    # Reason 標頭欄位的那兩張 —— 同一組號碼、同一套名稱。
    "sip_status": "sip.reason_cause_sip",
    "q850": "sip.reason_cause_q850",
    "megaco_error": "megaco.error_code",
    "diameter_rule_failure_code": "diameter.Rule-Failure-Code",
    "diameter_pcc_rule_status": "diameter.PCC-Rule-Status",
}


def _tshark_value_table(field: str) -> dict[int, str]:
    import subprocess

    from telcoladder.tshark import find_tshark

    proc = subprocess.run(
        [str(find_tshark().path), "-G", "values"], capture_output=True,
        text=True, encoding="utf-8", check=True,
    )
    out = {}
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 4 and parts[0] == "V" and parts[1] == field:
            out[int(parts[2])] = parts[3]
    return out


@pytest.mark.parametrize("table, field", sorted(_ORACLE_COMPLETE.items()))
def test_the_5g_tables_are_complete_and_verbatim(table, field):
    """每張 5G 表必須收滿 oracle 的每一個號碼，名稱逐字相同。"""
    raw = yaml.safe_load((_CAUSES_DIR / f"{table}.yaml").read_text(encoding="utf-8"))
    mine = {v: b["name"] for v, b in raw["causes"].items()}
    # 完整性對任何 tshark 都要求；逐字相等只在 ≥ 4.6 上要求 —— 見 conftest。
    assert_matches_oracle(table, mine, field)


def test_the_pfcp_omission_is_exactly_reserved():
    """PFCP 收 29/30 —— 唯一省略的必須剛好是無語意的 #0 Reserved。"""
    raw = yaml.safe_load((_CAUSES_DIR / "pfcp.yaml").read_text(encoding="utf-8"))
    oracle = _tshark_value_table("pfcp.cause")
    mine = {v: b["name"] for v, b in raw["causes"].items()}
    assert set(oracle) - set(mine) == {0}, "省略的不只 Reserved —— 有語意的號碼缺了"
    assert not set(mine) - set(oracle)
    mismatched = {v for v in mine if mine[v].strip() != oracle[v].strip()}
    assert not mismatched, f"名稱與 tshark 對不上：{sorted(mismatched)}"


def test_pfcp_informational_causes_are_not_failures():
    """#2/#3 是資訊性的 —— adapter 的失敗邊界是 64，不是「不等於 1」。

    舊判準 `cause != 1` 會把「More Usage Report to send」與
    「Request partially accepted」標紅：每一則帶部分接受的回應都看起來
    像失敗 —— ngap／sip／gtpv2 都踩過的同一類錯，這是第四次。
    """
    from telcoladder.adapters.pfcp import _CAUSE_REJECTION_FROM

    assert _CAUSE_REJECTION_FROM == 64
    raw = yaml.safe_load((_CAUSES_DIR / "pfcp.yaml").read_text(encoding="utf-8"))
    for value in (2, 3):
        plain = raw["causes"][value]["plain"].lower()
        assert "not a failure" in plain or "success" in plain or "informational" in plain, (
            f"pfcp #{value} 的白話沒講清楚它不是失敗：{plain}"
        )


# ── 與 renderer 的接合 ─────────────────────────────────────────────────


def _failing_message(ref: CauseRef) -> Message:
    return Message(
        frame=42, ts=1.0, protocol="nas-5gs",
        src=Endpoint("10.0.0.1", role="AMF"), dst=Endpoint("10.0.0.2", role="UE"),
        label="Registration reject", cause=ref, is_failure=True,
    )


def test_annotate_puts_the_reference_where_the_renderer_reads_it():
    msg = _failing_message(CauseRef("nas_5gmm", 111))
    annotate([msg])
    assert "TS 24.501" in msg.detail["cause_note"]
    assert msg.detail["cause_plain"]


def test_rendered_failure_shows_the_spec_reference():
    """失敗訊息在圖上要帶著條號 —— 這正是本工具存在的理由。

    註：目前手上的公開擷取樣本都沒有帶 cause 的失敗訊息，
    所以這條走的是合成資料。真實失敗擷取要等自建 testbed。
    """
    msg = _failing_message(CauseRef("nas_5gmm", 111))
    annotate([msg])
    text = render(Flow(messages=[msg])).text

    assert "rect rgb" in text  # 有高亮
    assert "TS 24.501" in text  # 有出處
    assert "#35;111" in text  # `#` 已正確跳脫一次


def test_uncatalogued_failure_still_renders_without_inventing_a_clause():
    """查不到 cause 時，圖上不得憑空出現條號。"""
    msg = _failing_message(CauseRef("nas_5gmm", 254))
    annotate([msg])
    text = render(Flow(messages=[msg])).text

    assert "not in this tool's cause table" in text
    assert "§" not in text.split("Registration reject")[-1], "未收錄卻印出了條號"


# ── 雙語（T-CAUSE-EN，2026-08-23）────────────────────────────────────────
#
# cause 的白話與常見根因原本只有中文，於是 `--lang en` 的摘要與 MCP 回給
# 英文 agent 的 `explanation` 仍是中文 —— 它拿得到條號，拿不到現場經驗。
# 現在英文是原文、中文是翻譯，兩者並排在同一個 YAML 條目裡。

_CJK = re.compile(r"[一-鿿]")


@pytest.mark.parametrize("path", sorted(DATA_DIR.glob("*.yaml")), ids=lambda p: p.name)
def test_every_entry_is_bilingual(path) -> None:
    """英文與中文必須成對出現，而且 `common_causes` 兩邊**條數相同**。

    條數不同的話，讀中文的人會少看到一條現場根因 —— 而畫面上完全看不出來。
    """
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    for value, body in (raw.get("causes") or {}).items():
        assert body.get("plain"), f"{path.name} #{value} 沒有英文 plain"
        assert body.get("plain_zh"), f"{path.name} #{value} 沒有中文 plain_zh"
        commons = body.get("common_causes") or []
        commons_zh = body.get("common_causes_zh") or []
        assert len(commons) == len(commons_zh), (
            f"{path.name} #{value}：common_causes 英文 {len(commons)} 條、"
            f"中文 {len(commons_zh)} 條 —— 有一邊會少看到東西"
        )


@pytest.mark.parametrize("path", sorted(DATA_DIR.glob("*.yaml")), ids=lambda p: p.name)
def test_the_english_side_is_actually_english(path) -> None:
    """英文欄位不得含中日韓字元。

    **這條擋的是「忘了翻」**：漏掉一條的話 `plain` 會留著中文，而英文 agent
    拿到的還是中文 —— 正是這件工作要修的東西，靜默地沒修好。
    """
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    offenders = []
    for value, body in (raw.get("causes") or {}).items():
        for text in [body.get("plain", "")] + list(body.get("common_causes") or []):
            if _CJK.search(text):
                offenders.append(f"#{value}: {text[:40]}")
    assert not offenders, f"{path.name} 的英文欄位裡有中文：\n  " + "\n  ".join(offenders)


@pytest.mark.parametrize("path", sorted(DATA_DIR.glob("*.yaml")), ids=lambda p: p.name)
def test_the_chinese_side_is_actually_chinese(path) -> None:
    """反方向：中文欄位必須真的是中文，不能是英文照抄。

    照抄會通過上面那條，而讀中文的人會拿到英文 —— 沒有人會發現。
    """
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    offenders = [
        f"#{value}: {body['plain_zh'][:40]}"
        for value, body in (raw.get("causes") or {}).items()
        if not _CJK.search(body.get("plain_zh", ""))
    ]
    assert not offenders, f"{path.name} 的 plain_zh 沒有中文：\n  " + "\n  ".join(offenders)


def test_the_language_is_chosen_at_read_time_not_at_load_time() -> None:
    """`_load_tables()` 是 `lru_cache` 的 —— 在載入時選語言的話，第一次載入
    的語言會被烤進整張表，之後換語言完全沒反應。"""
    from telcoladder import i18n

    info = lookup(CauseRef("nas_5gmm", 21))
    with i18n.use("en"):
        english = info.plain_text()
    with i18n.use("zh_TW"):
        chinese = info.plain_text()
    with i18n.use("en"):
        again = info.plain_text()

    assert "out of sync" in english
    assert _CJK.search(chinese)
    assert again == english, "換過語言之後回不去 —— 語言被烤進表裡了"


def test_annotate_stores_the_source_language_not_the_translation() -> None:
    """**`detail` 存英文原文，不存翻譯。**

    `annotate()` 跑在 `analyse()` 裡，而 `Analysis` 會被 MCP 跨語言快取
    （`mcp._Cache`）。在那裡選語言的話，先用 zh 問過的檔再用 en 問就會拿到
    中文 —— 而且完全不會報錯。翻譯留給呈現層。
    """
    from telcoladder import i18n

    def annotated(lang: str) -> str:
        message = Message(
            frame=1, ts=0.0, protocol="nas-5gs",
            src=Endpoint("10.0.0.1"), dst=Endpoint("10.0.0.2"),
            label="Registration reject", cause=CauseRef("nas_5gmm", 21), is_failure=True,
        )
        with i18n.use(lang):
            annotate([message])
        return message.detail["cause_plain"]

    assert annotated("en") == annotated("zh_TW"), "annotate() 的結果隨語言變 —— 會被快取跨語言汙染"
    assert not _CJK.search(annotated("zh_TW"))


# ── SIP／Q.850（2026-09-06） ──────────────────────────────────────────────


@pytest.mark.parametrize("table", ["sip_status", "q850", "megaco_error"])
def test_the_sip_tables_print_no_clause_number(table) -> None:
    """條號刻意沒有：狀態碼散在 RFC 3261 與十幾份擴充 RFC 裡、Q.850 只有一張表，
    而且沒有一條經過逐條核對（CLAUDE.md 紅線 3）。有人補上就紅。"""
    raw = yaml.safe_load((_CAUSES_DIR / f"{table}.yaml").read_text(encoding="utf-8"))
    assert "clause" not in raw, "有人補了 clause。條號必須人工逐條核對過才准印。"


def test_user_outcomes_are_exactly_the_agreed_codes() -> None:
    """哪些號碼是「一方自己的結局」是內容，釘住免得被順手擴大或
    縮小：SIP 480/486/487/600/603，Q.850 16/17/18/19/21。"""
    from telcoladder.causes import is_user_outcome
    from telcoladder.model import CauseRef

    sip = yaml.safe_load((_CAUSES_DIR / "sip_status.yaml").read_text(encoding="utf-8"))["causes"]
    q850 = yaml.safe_load((_CAUSES_DIR / "q850.yaml").read_text(encoding="utf-8"))["causes"]
    assert {v for v, b in sip.items() if b.get("outcome")} == {480, 486, 487, 600, 603}
    assert {v for v, b in q850.items() if b.get("outcome")} == {16, 17, 18, 19, 21}
    assert is_user_outcome(CauseRef("sip_status", 486))
    assert not is_user_outcome(CauseRef("sip_status", 503))
    assert not is_user_outcome(CauseRef("sip_status", 401)), "挑戰步驟不是結局，是流程"
    assert not is_user_outcome(None)
    assert not is_user_outcome(CauseRef("sip_status", 12345)), "不認得的號碼不猜"


def test_an_unknown_outcome_value_is_refused_at_load_time(tmp_path, monkeypatch) -> None:
    """`outcome: usr` 這種拼錯會讓那條規則靜默失效 —— 486 又變回紅燈而畫面什麼都
    不說。載入時就擋。"""
    import telcoladder.causes as causes_mod
    from telcoladder.plugins import PluginError

    (tmp_path / "bogus.yaml").write_text(
        "table: bogus\nspec: x\ncauses:\n  1: {name: A, plain: a, plain_zh: 甲, outcome: usr}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(causes_mod, "_table_dirs", lambda: [("test", tmp_path)])
    causes_mod._load_tables.cache_clear()
    with pytest.raises(PluginError, match="only values"):
        causes_mod._load_tables()
    causes_mod._load_tables.cache_clear()
