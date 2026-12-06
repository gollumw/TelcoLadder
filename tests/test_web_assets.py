"""React 介面（`web/`）的移植同一性與建置完整性。

這個檔守兩件在別處都不會報錯的事：

**① 搬過來的是同一份程式碼，不是重寫的。** `web/src/` 的九個檔自 TelcoLadder
`b16d0d5` 逐位元組複製而來，雜湊記在 `web/PORTED.json`。人工比對兩個跑起來的
app「看起來一樣」是主觀的、慢的、而且沒有回歸保護；比對雜湊是客觀的、秒級的。
參照點**凍結在那個 commit** —— TelcoLadder 之後會繼續當設計實驗場改動，
比對活的 3006 是追移動靶。

> **Phase 2–3 陸續分岔了 5 個檔，但這條測試沒有退休。** 原本的計畫是整條
> 退休；實際做下來範圍精確得多，而且每一次分岔都有具體理由（接真實資料
> 必須放寬型別，否則只能靠轉型或填佔位值說謊）。剩下 4 檔仍逐位元組相同，
> 繼續由這條守著。整組退休會讓「那 4 個有沒有被動過」變成無人看管 ——
> **不變量在哪裡失效要講精確，不是整組放棄**。分岔的檔改由 `diverged`
> 記錄，**而且照樣釘雜湊**：有意的分岔不等於之後誰都能隨便改。

**② Tailwind 的 class 沒有在建置時靜默消失。** Tailwind 只產出它在 `content`
glob 掃到的 class。glob 寫錯（例如沿用 Next 的 `./app/**` 而目錄已經是 `./src/**`）
的症狀是：**build 成功、頁面照樣渲染、console 一個字都不說，只是版面塌了**。
這正是 CLAUDE.md §4 那張表的形狀，所以它需要一條測試而不是一雙眼睛。
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parent.parent
_WEB = _REPO / "web"
_MANIFEST = _WEB / "PORTED.json"
_BUILT_CSS = _REPO / "telcoladder" / "static" / "app.css"
_BUILT_JS = _REPO / "telcoladder" / "static" / "app.js"


def _manifest() -> dict:
    return json.loads(_MANIFEST.read_text(encoding="utf-8"))


def test_ported_sources_are_byte_identical_to_the_recorded_commit() -> None:
    """九個移植檔的內容必須仍等於 TelcoLadder 那個 commit 的版本。

    紅了代表有人改了移植過來的檔。在 Phase 1 那是錯的 —— 要改就先在 TelcoLadder
    改再重新移植，否則「兩邊是同一份」這個前提就沒了，而它正是畫面對照能夠
    歸因於建置管線的唯一理由。
    """
    manifest = _manifest()
    # **清單空掉時這條會靜默通過** —— 迴圈跑零次，測試永遠綠。
    # 2026-08-23 真的空了（最後一個 `lib/utils.ts` 因為 Diameter 的身分搜尋
    # 而分岔）。那不一定是壞事，但它是一個要有人**寫下來**的狀態變化：
    # 從此「兩邊是同一份」對任何一個檔都不再成立，畫面差異也就不能再歸因於
    # 建置管線。所以要求 manifest 明講。
    assert manifest["files"] or manifest.get("all_diverged_note"), (
        "PORTED.json 的 `files` 空了，而沒有 `all_diverged_note` 說明為什麼。"
        "這條測試會因此變成空跑 —— 請寫下來再讓它通過。"
    )
    drifted = []
    for rel, expected in manifest["files"].items():
        actual = _sha256_lf(_WEB / rel)
        if actual != expected:
            drifted.append(rel)
    assert not drifted, (
        f"這些檔已偏離 TelcoLadder {manifest['source_commit'][:12]}：{drifted}。"
        "Phase 1 期間它們必須逐位元組相同 —— 見 web/PORTED.json 的 note。"
    )


#: 我們自己寫的檔，不在移植範圍 —— 入口、外層殼、資料來源層。
_OURS = {
    "src/i18n.ts",  # 介面語言（2026-08-22）
    "src/theme.ts",
    "src/timezone.ts",  # 通話時刻的時區（2026-09-14）—— 預設 UTC，總覽可調  # 深淺色主題（2026-08-28）—— 與 web/public/theme.js 共用約定
    "src/main.tsx",
    "src/App.tsx",
    "src/data/source.ts",
    "src/data/mockSource.ts",
    "src/data/apiSource.ts",
    "src/data/mapIndex.ts",
    # 不是移植的 —— 設計實驗場沒有這個元件。真實擷取檔才需要「這個埠上
    # 跑的是什麼協定」這個問題，mock 資料永遠解得開。
    "src/components/DecodeAsPanel.tsx",
    # 首屏總覽（2026-09-05）—— 設計實驗場沒有這一層；它只排版後端 `/overview` 的事實。
    "src/components/ExecutiveOverview.tsx",
    # Diameter 流程視圖（2026-09-07）—— 設計實驗場沒有 DRA 這一面；它只排版後端 `/diameter-flows` 的事實。
    "src/components/DiameterFlowsView.tsx",
    # 通話視圖（2026-09-08）—— 設計實驗場沒有這一面；它只排版後端 `/calls` 的事實。
    "src/components/CallsView.tsx",
    # 程序的畫面名稱（2026-09-13）—— 梯形圖與總覽共用一張表；設計實驗場沒有這一層。
    "src/lib/procedureLabels.ts",
    # 行為膠囊（2026-09-16）：意圖／時延的畫面名稱、「過慢」閾值與它的設定面板。設計實驗場沒有這一層。
    "src/lib/behaviorLabels.ts",
    "src/lib/kpiThresholds.ts",
    "src/components/SettingsModal.tsx",
    # 政策鏈路與應用對應（P4）—— 設計實驗場沒有這兩面；它們只排版後端 `/policy`、`/appmap` 的事實。
    "src/components/PolicyView.tsx",
    "src/components/PolicyParts.tsx",
    "src/components/ApplicationsView.tsx",
    "src/data/usePolicy.ts",
}


def test_every_web_source_file_is_accounted_for() -> None:
    """`web/src/` 底下的每個檔都要有身分：移植的、已分岔的、或我們寫的。

    少了這條，新增一個元件而忘記登記時，同一性測試會**通過** —— 它只檢查
    列出來的那些，沒列的它看不見。
    """
    manifest = _manifest()
    known = set(manifest["files"]) | set(manifest.get("diverged", {})) | _OURS
    on_disk = {
        str(p.relative_to(_WEB)).replace("\\", "/")
        for p in (_WEB / "src").rglob("*")
        if p.is_file() and p.suffix in {".ts", ".tsx"}
    }
    unaccounted = on_disk - known
    assert not unaccounted, (
        f"這些檔在 web/src/ 裡但沒有身分：{sorted(unaccounted)}。"
        "移植進來的請加進 PORTED.json 的 files；自己寫的請加進本測試的 _OURS。"
    )


def _sha256_lf(path) -> str:
    """雜湊前把 CRLF 正規化成 LF。

    PORTED.json 的雜湊是對 LF 內容算的；Windows CI 的 checkout 走
    core.autocrlf=true，文字檔落地帶 CRLF —— 對位元組直接算的話**九個檔
    全部誤報漂移**（實測）。LF 檔案上這個正規化是恆等變換。
    """
    import hashlib as _h
    return _h.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def test_diverged_files_are_pinned_too() -> None:
    """**已分岔不等於不管了。**

    `SessionAnalyzer.tsx` 從 Phase 2 起刻意偏離來源（見 PORTED.json 的
    `diverged`），但它仍然要有雜湊釘著 —— 否則「有意的分岔」會變成
    「之後任何人隨便改都沒人知道」。改它請一併更新 `current_sha256`，
    那個動作本身就是在說「我知道我在改什麼」。
    """
    drifted = []
    for rel, record in _manifest().get("diverged", {}).items():
        actual = _sha256_lf(_WEB / rel)
        if actual != record["current_sha256"]:
            drifted.append(rel)
    assert not drifted, (
        f"這些已分岔的檔又被改了但沒更新 PORTED.json：{drifted}"
    )


def _class_tokens() -> set[str]:
    """從 `className="…"` 與 `className={cn(…)}` 取出 class 字面。

    這是精確擷取而非啟發式：已確認移植過來的原始碼**零動態 class 拼接**
    （所有反引號字串都用在 id / label / title，沒有一個在 `className` 裡）。
    唯一的雜訊是 `cn()` 內的比較運算元（`mode === "mining" ? … : …`），先剔除。
    """
    tokens: set[str] = set()
    for path in sorted((_WEB / "src").rglob("*.tsx")):
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r'className=(?:"([^"]*)"|\{cn\((.*?)\)\})', text, re.S):
            if match.group(1) is not None:
                literals = [match.group(1)]
            else:
                chunk = re.sub(r'[=!]==\s*"[^"]*"', "", match.group(2))
                literals = re.findall(r'"([^"]*)"', chunk)
            for literal in literals:
                tokens.update(t for t in literal.split() if t)
    return tokens


def _as_selector(token: str) -> str:
    """Tailwind 產生的選擇器會跳脫這些字元 —— `hover:` → `.hover\\:`、
    `min-w-[640px]` → `.min-w-\\[640px\\]`、`bg-sky-500/15` → `.bg-sky-500\\/15`。"""
    return "." + "".join("\\" + c if c in ":[]./%#()!," else c for c in token)


def test_every_tailwind_class_in_the_source_survives_the_build() -> None:
    """原始碼用到的每一個 class 都必須出現在建置產物的 CSS 裡。

    這條擋的是 `tailwind.config.ts` 的 `content` glob 漏路徑 —— 那個錯誤
    **不會報錯**：build 成功、頁面渲染、只是沒有樣式。
    """
    assert _BUILT_CSS.exists(), (
        f"找不到 {_BUILT_CSS.relative_to(_REPO)} —— 先在 web/ 跑 `npm run build`。"
    )
    css = _BUILT_CSS.read_text(encoding="utf-8")
    tokens = _class_tokens()
    assert tokens, "一個 class 都沒擷取到 —— 擷取器壞了，不是原始碼沒有 class。"
    missing = sorted(t for t in tokens if _as_selector(t) not in css)
    assert not missing, (
        f"這些 class 在原始碼裡但不在 app.css 裡（共 {len(missing)}/{len(tokens)}）："
        f"{missing[:20]}。最可能的原因是 tailwind.config.ts 的 content glob 漏了路徑。"
    )


def test_the_app_shell_matches_the_dev_shell() -> None:
    """`app_page()`（3005 出貨用）與 `web/index.html`（`npm run dev` 用）
    必須對 `<html>`/`<body>` 的 class 與資產路徑有共識。

    `class="dark"` 是 `darkMode: "class"` 的開關 —— 掉了整個配色會變成亮色，
    而且不會有任何錯誤訊息。兩份外殼分開存在是必要的（出貨那份要注入 sid
    與 CSP 標頭），所以需要一條測試把它們綁在一起。
    """
    from telcoladder.viewer import app_page
    from telcoladder.session import Session

    dev = (_WEB / "index.html").read_text(encoding="utf-8")
    shipped = app_page(
        Session(sid="testsid", pcap=Path("x.pcap"), display_name="x.pcap", owns_file=False),
        idle_ttl=900.0,
    )

    for fragment in ('lang="en"', 'class="dark"', 'class="font-sans antialiased"', 'id="root"'):
        assert fragment in dev, f"開發外殼少了 {fragment}"
        assert fragment in shipped, f"出貨外殼少了 {fragment}"

    # 出貨外殼指向白名單裡的固定檔名；開發外殼指向 Vite 的來源路徑。
    assert '/static/app.css' in shipped and '/static/app.js' in shipped
    assert 'data-sid="testsid"' in shipped, "sid 沒注入 —— Phase 2 的 apiSource 會拿不到工作階段"


def test_the_built_assets_are_served_by_name_from_the_whitelist() -> None:
    """產物檔名必須固定且登記在白名單裡。

    Vite 預設會產 `app-D4f2x9.js` 這種帶 hash 的檔名。`/static/<name>` 是
    **字典查表而非路徑拼接**（刻意的防路徑穿越設計），所以 hash 檔名追不上 ——
    而修法若是「把那條路由改成服務整個目錄」，就把那道防線拆了。
    """
    from telcoladder.viewer import STATIC_TYPES, static_body

    assert _BUILT_JS.exists() and _BUILT_CSS.exists(), "先在 web/ 跑 `npm run build`。"
    for name in ("app.js", "app.css"):
        assert name in STATIC_TYPES, f"{name} 不在 STATIC_TYPES 白名單裡，送不出去。"
        body, content_type = static_body(name)
        assert body, f"{name} 是空的"
        assert "charset=utf-8" in content_type

    # Vite 也會把 index.html 吐進 static/，但它**不在白名單裡所以送不出去** ——
    # 外殼一律由 app_page() 產生（要注入 sid）。
    assert "index.html" not in STATIC_TYPES
    assert static_body("index.html") is None


@pytest.mark.parametrize("name", ["app-D4f2x9.js", "../pyproject.toml", "viewer.js.map"])
def test_unregistered_names_are_refused(name: str) -> None:
    from telcoladder.viewer import static_body

    assert static_body(name) is None


def test_empty_data_is_always_paired_with_a_notice() -> None:
    """**空陣列可以，但必須有人講出那是「還沒去拿」。**

    Phase 3 只接了封包與身分；`callFlowEvents` / `correlationEntries` 仍回空。
    空陣列在 UI 上長得跟「這份擷取真的沒有」一模一樣 —— Session Analysis 會
    顯示「此 Domain 目前沒有信令事件」，而那句話是錯的。**錯的解釋比沒有解釋
    更糟**，所以來源要自己宣告 `notice`，外層把它常駐顯示。

    這條用原始碼斷言守住，因為它是這一層唯一真正重要的行為。等 Phase 3 全部
    接完、不再有空陣列時，這條測試才該退休 —— 而且要留紀錄。
    """
    src = (_WEB / "src" / "data" / "apiSource.ts").read_text(encoding="utf-8")
    returns_empty = "callFlowEvents: []" in src or "correlationEntries: []" in src
    if returns_empty:
        assert "notice:" in src, (
            "apiSource 回了空陣列卻沒有宣告 notice —— 使用者會以為那份擷取真的"
            "沒有信令事件。"
        )
    # 完全拿不到資料時仍然要用拋的，不能回一包空的假裝正常。
    assert "throw new NotConnectedError" in src


def test_the_shell_renders_the_notice() -> None:
    """`notice` 要真的被顯示，不是宣告了就算。"""
    app = (_WEB / "src" / "App.tsx").read_text(encoding="utf-8")
    assert "source.notice" in app, "App.tsx 沒有顯示來源的 notice"



def test_the_only_data_seam_is_the_source_layer() -> None:
    """元件不得自己 import mock-data —— 那條接縫只能有一個。

    Phase 2 的整個重點是把「取資料」從元件裡拿走。任何一個 View 偷偷
    import 回去，Phase 3 換後端時它就會靜默地繼續吃假資料。
    """
    offenders = []
    for path in (_WEB / "src" / "components").rglob("*.tsx"):
        if "mock-data" in path.read_text(encoding="utf-8"):
            offenders.append(path.name)
    assert not offenders, (
        f"這些元件直接 import 了 mock-data：{offenders}。"
        "資料一律經 App.tsx 由 DataSource 注入。"
    )


#: 允許用計時器推動狀態的元件。**現在是空的，而空的就是不變量。**
#: 要加一項（例如自動消失的提示條）就寫在這裡並說明它報告的是什麼 ——
#: 改得過去是刻意的，但要改得出聲。
_TIMER_DRIVEN_STATE_ALLOWED: frozenset[str] = frozenset()


def test_no_control_reports_success_from_a_timer() -> None:
    """按鈕不准用計時器假裝自己做完了事。

    2026-09-05 修掉的那顆「上傳 PCAP / 重新關聯」就是這個形狀：處理函式整個
    只有兩行 `setTimeout` —— 轉 0.9 秒假圈圈，接著打勾說「已重新關聯 N 個封包」，
    然後復原。它不上傳、不重新關聯、**不送任何請求**。從設計沙盒移植進來時
    留下的空殼，一直沒接上。

    這是本專案最在意的那一類：**畫面宣稱成功，而什麼都沒發生**，使用者沒有
    任何辦法察覺 —— 他按了、看到綠勾，合理地以為檔案進去了。真實的完成訊號
    只能來自請求的結果（prop 回呼）或一次真正的導覽。

    同一輪拿掉的還有時間範圍下拉：`timeRange` 只被那個 select 自己讀寫，
    而預設值「最近 1 小時」等於在宣稱底下每個數字只涵蓋那一小時。

    突變：把 `setTimeout(() => setReassociateState("done"), 900)` 放回去 → 紅。
    """
    offenders = []
    for path in sorted((_WEB / "src").rglob("*.tsx")):
        if path.name in _TIMER_DRIVEN_STATE_ALLOWED:
            continue
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r"setTimeout\s*\(\s*\(\s*\)\s*=>\s*set[A-Z]", line):
                offenders.append(f"{path.name}:{lineno}")
    assert not offenders, (
        f"這些地方用計時器推動狀態：{offenders}。\n"
        "完成訊號要來自請求的結果，不是計時器 —— 計時器只會讓畫面**宣稱**做完了。"
    )


def test_the_removed_fake_controls_do_not_come_back() -> None:
    """那兩個控制項的字串不得回到原始碼或建置產物。

    翻譯表那邊已有「沒人用的 key 要紅」的守衛，但**字串消失不等於控制項消失**
    —— 有人可以換個措辭再做一顆一樣假的。這裡釘的是這兩句話本身，因為它們
    各自都是一個宣稱：一句宣稱重新關聯完成了，一句宣稱畫面只涵蓋一小時。
    """
    haystack = "\n".join(
        p.read_text(encoding="utf-8") for p in (_WEB / "src").rglob("*.ts*")
    ) + _BUILT_JS.read_text(encoding="utf-8")
    for claim in ("Re-correlated", "Upload PCAP / re-correlate", "Last 24 hours"):
        assert claim not in haystack, f"假控制項的字串又出現了：{claim!r}"


# ── 伺服器端產的那兩頁（首頁 / 錯誤頁）────────────────────────────────
#
# 它們**不吃 Tailwind** —— 樣式來自 `chrome.CHROME_CSS` ＋ `web._EXTRA_CSS`，
# 內嵌在 `<style>` 裡。Phase 4（2026-08-21）把 `render_html.PAGE_CSS` 的 234 行
# 收窄成 47 行時，這一節就是唯一能機械驗到「有沒有砍過頭」的地方。


def _served_pages() -> dict[str, str]:
    """伺服器自己產的每一頁 HTML。新增頁面時加進來。"""
    from telcoladder.web import _error_page, _home_page

    return {
        "首頁": _home_page(),
        "錯誤頁": _error_page("測試用訊息", hint="提示", detail="細節"),
    }


def test_every_css_variable_used_is_actually_defined() -> None:
    """用到的每一個 `var(--x)` 都要在同一份樣式裡定義得到。

    **這是 CSS 收窄唯一驗得到的地方。** 砍掉一個還有人在用的變數，瀏覽器
    只是把那個屬性當作無效值丟掉 —— 頁面照樣渲染、console 零訊息，只是
    邊框不見了或字變成黑色。與 Tailwind `content` glob 漏掉路徑
    同一類:build 成功、頁面渲染、版面塌了。

    只驗「有定義」不驗「有沒有多餘的」—— 多留一個沒人用的變數是無害的
    死重量，少一個是看不見的破洞，兩者不對稱。
    """
    for name, html in _served_pages().items():
        styles = "\n".join(re.findall(r"<style>(.*?)</style>", html, re.S))
        assert styles.strip(), f"{name} 沒有內嵌樣式"
        used = set(re.findall(r"var\((--[a-z0-9-]+)\)", styles))
        defined = set(re.findall(r"^\s*(--[a-z0-9-]+)\s*:", styles, re.M))
        assert used, f"{name} 一個 CSS 變數都沒用到 —— 這條測試沒在驗東西"
        assert used <= defined, (
            f"{name} 用了沒有定義的 CSS 變數：{sorted(used - defined)}"
        )


def test_every_class_used_is_actually_styled() -> None:
    """頁面上出現的每一個 class 都要有對應的規則。

    收窄 CSS 時最容易犯的錯是「照著變數清單砍，忘了 class」。少一條規則的
    症狀同樣是靜默的 —— 那個元素只是沒有樣式，不會有任何錯誤。

    `.over` 是例外:它由拖放的 JS 動態加上去，不會出現在初始 HTML 裡。
    """
    dynamic_only = {"over"}
    for name, html in _served_pages().items():
        styles = "\n".join(re.findall(r"<style>(.*?)</style>", html, re.S))
        body = re.sub(r"<style>.*?</style>", "", html, flags=re.S)
        used = {
            cls
            for attr in re.findall(r"class=['\"]([^'\"]+)['\"]", body)
            for cls in attr.split()
        }
        styled = set(re.findall(r"\.([a-z][a-z0-9-]*)", styles)) | dynamic_only
        assert used, f"{name} 沒有任何 class —— 這條測試沒在驗東西"
        assert used <= styled, (
            f"{name} 用了沒有樣式的 class：{sorted(used - styled)}"
        )


# ── 誠實性：看不到的東西要說出來（ISSUE-003，/qa 2026-08-22）─────────


def test_the_ui_reads_the_invisibility_counters() -> None:
    """引擎算出來的「看不到什麼」必須有前端讀者。

    `/identities` 一直回 `ciphered` 與 `protected_suci`，CLI 也一直印
    （`⚠ 另有 N 則 NAS 訊息已加密`），但 **GUI 從來沒讀** —— 於是畫面給出
    「一切都在這裡」的假象。程序切段（2026-08-21）讓沉默更危險:它列出一份
    乾淨的程序清單，讀起來像完整交代。

    `unknown-dnn` 就是這個情境:PDU 建立被拒，但整段加密看不到，
    畫面只顯示「註冊 ✓」。

    這是「唯一的讀者」判準的反向:後端寫了、API 送了、**沒有人讀**。
    grep 只找得到寫入端一樣是警訊。
    """
    api = (_WEB / "src" / "data" / "apiSource.ts").read_text(encoding="utf-8")
    assert "ciphered" in api, "apiSource 沒讀 /identities 的 ciphered"
    assert "protected_suci" in api, "apiSource 沒讀 protected_suci"

    app = (_WEB / "src" / "App.tsx").read_text(encoding="utf-8")
    assert "invisible" in app, "App.tsx 沒有呈現 invisible"
    assert "ciphered" in app, "橫幅沒有講出「加密」這件事（i18n 之後原文是英文 key）"


# ── 授權：打包進 app.js 的每個套件都要在 NOTICE 裡（轉 public 前置，2026-08-22）──


def test_every_bundled_dependency_is_credited_in_notice() -> None:
    """`web/package.json` 的每個 runtime 相依都必須出現在 `NOTICE`。

    `telcoladder/static/app.js` 是 Vite 打包產物，**進版控且隨 pip 套件散布**。
    MIT／ISC 的唯一對價是「著作權聲明隨實質部分散布」—— 打包會把原始
    LICENSE 檔剝掉，所以那些聲明只能靠 `NOTICE` 帶出去。

    漏列的症狀完全靜默:build 成功、套件裝得起來、沒有任何工具會抱怨。
    這條測試讓「加一個前端套件」這個動作**一定**得同時碰 NOTICE。

    `scheduler` 不在 package.json 裡（它是 react-dom 的傳遞相依），但它
    **確實**在 bundle 裡，所以單獨釘住。devDependencies 不打包、不列。
    """
    notice = (_REPO / "NOTICE").read_text(encoding="utf-8")
    pkg = json.loads((_WEB / "package.json").read_text(encoding="utf-8"))
    runtime = set(pkg["dependencies"]) | {"scheduler"}
    assert len(runtime) >= 5, f"只找到 {len(runtime)} 個相依 —— 這條測試沒在驗東西"

    missing = sorted(name for name in runtime if name not in notice)
    assert not missing, (
        f"這些套件打包進了 app.js 但 NOTICE 沒有列：{missing}\n"
        "補上套件名、著作權人與授權全文 —— 那是 MIT/ISC 的散布條件。"
    )
    # 授權全文要真的在，不是只有名字。
    assert "Permission is hereby granted, free of charge" in notice, "缺 MIT 全文"
    assert "Permission to use, copy, modify, and/or distribute" in notice, "缺 ISC 全文"


# ── 介面語言：`t("…")` 的 key 與 `i18n.ts` 的翻譯表兩邊對得上（2026-08-22）───
#
# 與 `tests/test_i18n.py` 守 Python 那一半的邏輯相同：`t()` 找不到翻譯回原文、
# 不炸，所以漏翻完全靜默 —— 那一句變成英文夾在中文介面裡，沒有任何一層會說話。

_T_CALL = re.compile(r'\bt\(\s*"((?:[^"\\]|\\.)*)"')
_CATALOG_ENTRY = re.compile(r'^\s*"((?:[^"\\]|\\.)*)"\s*:\s*"(?:[^"\\]|\\.)*"\s*,?\s*$', re.M)
_CJK = re.compile(r"[㐀-鿿]")


def _unescape(s: str) -> str:
    return s.encode("utf-8").decode("unicode_escape").encode("latin-1").decode("utf-8") if "\\" in s else s


def _web_t_keys() -> dict[str, set[str]]:
    keys: dict[str, set[str]] = {}
    for path in sorted((_WEB / "src").rglob("*.ts*")):
        if path.name == "i18n.ts":
            continue
        for m in _T_CALL.finditer(path.read_text(encoding="utf-8")):
            keys.setdefault(_unescape(m.group(1)), set()).add(str(path.relative_to(_WEB)))
    return keys


def _web_catalog_keys() -> set[str]:
    src = (_WEB / "src" / "i18n.ts").read_text(encoding="utf-8")
    body = src.split("const zh_TW", 1)[1]
    return {_unescape(m.group(1)) for m in _CATALOG_ENTRY.finditer(body)}


def test_every_web_t_key_has_a_translation() -> None:
    keys = _web_t_keys()
    assert len(keys) >= 60, f"只找到 {len(keys)} 個 t() —— regex 壞了，這條測試沒在驗東西"
    catalog = _web_catalog_keys()
    missing = {k: v for k, v in keys.items() if k not in catalog}
    assert not missing, (
        "這些 t() 的原文沒有中文翻譯：\n  "
        + "\n  ".join(f"{k[:70]!r}  ← {', '.join(sorted(v))}" for k, v in missing.items())
    )


def test_every_web_translation_is_actually_used() -> None:
    # 有些 key 不是字面量而是經由常數表（TIME_RANGES / SORT_LABELS / ORIGIN_META /
    # PROCEDURE_LABEL / 資料來源的 label）在執行期送進 t() —— 那些字串以 `"…"` 常數
    # 存在於原始碼裡，這裡一併當作「有人用」。
    all_src = "\n".join(p.read_text(encoding="utf-8") for p in (_WEB / "src").rglob("*.ts*") if p.name != "i18n.ts")
    stale = sorted(k for k in _web_catalog_keys() if k not in _web_t_keys() and f'"{k}"' not in all_src)
    assert not stale, f"i18n.ts 有 {len(stale)} 條翻譯沒有任何程式碼在用：{stale}"


def test_web_sources_render_no_chinese_outside_the_catalog() -> None:
    """原始碼裡的字串常數與 JSX 文字不得含中文 —— 中文只能住在 `i18n.ts` 的翻譯表。

    註解可以是中文（那是給改程式的人看的）；這裡先把註解剝掉再掃。
    """
    offenders: list[str] = []
    # `lib/mock-data.ts` 是範例**資料**（模擬的訊息摘要、矩陣出處），不是介面字串 ——
    # 比照 cause 表的 `plain`：內容的語言是另一個決定（CONTRIBUTING 有寫），不在這裡守。
    content_files = {"i18n.ts", "mock-data.ts"}
    for path in sorted((_WEB / "src").rglob("*.ts*")):
        if path.name in content_files:
            continue
        src = path.read_text(encoding="utf-8")
        src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)       # 區塊註解（含 JSX 的 {/* */}）
        src = re.sub(r"(?m)^\s*//.*$", "", src)                # 整行註解
        src = re.sub(r"(?m)\s//\s.*$", "", src)               # 行尾註解
        for line_no, line in enumerate(src.splitlines(), 1):
            if _CJK.search(line):
                offenders.append(f"{path.relative_to(_WEB)}:{line_no}: {line.strip()[:80]}")
    # 語言切換鈕上的「中文」兩字是刻意的：語言名用它自己的語言寫。
    offenders = [o for o in offenders if '"中文"' not in o]
    assert not offenders, "這些地方把中文寫死在介面裡（應走 t()）：\n  " + "\n  ".join(offenders)


#: `chrome.py` 放在 `<html>` 上的主題 class。頁面裡的任何一條 `.light` / `.dark`
#: 規則都會打中根元素。
_THEME_CLASSES = ("light", "dark")


def test_no_served_rule_targets_the_theme_classes_on_their_own() -> None:
    """伺服器端頁面的 CSS 不得有裸的 `.light` / `.dark` 規則。

    2026-09-06 的實際事故：批次總表的燈號用了 `.light`，而
    `chrome.py` 的明選淺色是 `<html class="light">`。於是
    `.light { width: 9px }` **套在 `<html>` 上**，每一頁都塌成一欄
    一個字 —— 而且只在淺色主題下發生，深色主題完全正常。

    量到的症狀正是那個數字：`html` 的計算寬度 9px、`body` 40px（只剩左右
    padding）、`.wrap` 0px。**沒有任何一層會報錯** —— CSS 沒有語法錯誤、
    HTML 標籤配對正確、建置與測試全綠，畫面就是壞的。

    合法的用法是與 `:root` 綁在一起（`:root:not(.light)`、`:root.dark`）——
    那是在講主題本身。這條只擋裸的。

    突變：把 `.vdot` 改回 `.light` → 紅。
    """
    import re

    from telcoladder.chrome import CHROME_CSS
    from telcoladder.web import _EXTRA_CSS

    css = re.sub(r"/\*.*?\*/", "", CHROME_CSS + _EXTRA_CSS, flags=re.S)
    offenders = []
    for selector in re.findall(r"([^{}]+)\{", css):
        for part in selector.split(","):
            part = part.strip()
            if ":root" in part:
                continue  # `:root:not(.light)` / `:root.dark` —— 這才是主題本身
            for cls in _THEME_CLASSES:
                # 裸的 `.light`、`.light.red`、`.x .light` 都算 —— 只要沒綁 :root
                if re.search(rf"(^|[\s>+~]|^\.){re.escape('.' + cls)}(?![\w-])", part):
                    offenders.append(part[:70])
    assert not offenders, (
        f"這些選擇器會打中 <html> 的主題 class：{sorted(set(offenders))}\n"
        "改個名字。`chrome.py` 把 light/dark 放在根元素上，裸規則會套上去，"
        "而症狀是整頁塌掉、沒有任何錯誤訊息。"
    )
