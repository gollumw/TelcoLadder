"""繁體中文。key 是程式碼裡 `_()` 的英文原文，逐字元相同。

這些中文多數就是 2026-08-22 之前程式碼裡的原句 —— 英文化時把它們搬到這裡，
不是重新翻譯的。佔位符名稱兩邊必須一致。
"""

CATALOG: dict[str, str] = {
    "stated by the exporting element in the trace file's own metadata (TS 32.423 initiator/target)":
        '匯出這份 trace 的網元在檔案中繼資料裡寫的（TS 32.423 的 initiator／target）',
    'This is a 3GPP TS 32.423 XML trace, but its {n} <msg> elements do not match the {frames} frames tshark produced, so the element types, FQDNs and per-message IMSIs it carries were not used - a wrong alignment would attach them to the wrong packets.':
        '這是 3GPP TS 32.423 的 XML trace，但它的 {n} 個 <msg> 與 tshark 產出的 {frames} 格對不上，所以檔案裡的網元型別、FQDN 與逐則 IMSI 都沒有採用 —— 對錯格會把它們貼到別的封包上。',
    "This is a 3GPP TS 32.423 XML trace. Beyond what tshark decodes, the file itself states each message's peers and subscriber: {roles} endpoint role statements, {hosts} FQDNs standing in for missing addresses, and {ids} messages tagged with the IMSI the exporting element assigned them were taken from it.":
        '這是 3GPP TS 32.423 的 XML trace。除了 tshark 解出的內容，檔案自己寫著每則訊息的對端與訂戶：從中取用了 {roles} 個端點角色陳述、{hosts} 個代替缺少位址的 FQDN、{ids} 則由匯出網元標上 IMSI 的訊息。',
    'calls /{param}, a service with exactly one consumer NF type (TS 29.5xx)':
        '呼叫 /{param} —— 這個服務只有一種網元會呼叫（TS 29.5xx）',
    'Decoded in a single pass: tshark\'s two-pass analysis fails on this file type, so cross-frame reassembly annotations ("reassembled in frame N") are absent. The dissection itself is complete.':
        '以單趟解碼：tshark 的兩趟分析在這種檔上跑不起來，所以沒有跨格重組的標註（「reassembled in frame N」）。解剖本身是完整的。',
    'Subscribers without a SUPI':
        '沒有 SUPI 的訂戶',
    'These are real subscribers whose permanent identity never appeared in cleartext - most Service-request traffic looks like this. The 5G-S-TMSI (or NGAP UE ID) is the only handle; a SUPI is assigned inside ciphered messages.':
        '這些是真實的訂戶，只是永久身分從未以明文出現 —— 多數 Service request 流量就是這樣。5G-S-TMSI（或 NGAP UE ID）是唯一的把手；SUPI 是在加密的訊息裡配發的。',
    'Identity':
        '身分',
    'Subscriber':
        '訂戶',
    'Unanswered':
        '未獲回應',
    'contradictory evidence ({param}) - left unlabelled rather than guessed':
        '證據互斥（{param}）—— 寧可不標，不猜',
    ' vs ':
        ' 對 ',
    # ── flowtable：Diameter 的重傳與未獲回應（2026-09-05） ──
    'Same direction ({src} → {dst}), same Diameter End-to-End Id ({end}), sent {n} times{tflag} - RFC 6733 keeps the End-to-End Id on retransmission, so this is a confirmed retransmission.':
        '同方向（{src} → {dst}）、同一個 Diameter End-to-End Id（{end}），送了 {n} 次{tflag} —— RFC 6733 規定重送保留 End-to-End Id，所以這是確定的重傳。',
    ', the later copy carries the T (retransmitted) flag':
        '，後面那份帶著 T（重送）旗標',
    ', without the T flag':
        '，沒有帶 T 旗標',
    'Diameter End-to-End Id {end} has a Request but no Answer between these two peers within the capture':
        'Diameter End-to-End Id {end} 在這兩個 peer 之間只有 Request、擷取範圍內沒有 Answer',
    # ── coverage／pipeline：USER DLT 與未解碼載荷的措辭（2026-09-05） ──
    '  · {frames} frames are raw payload under a user-defined link type{which} - tshark maps it to no dissector, so nothing above the link layer was decoded.':
        '  · {frames} 格是使用者自訂 link type{which} 底下的裸載荷 —— tshark 對它沒有對映任何 dissector，鏈路層以上什麼都沒解。',
    "    If you know the payload protocol, pass it: telcoladder analyze <file> --tshark-pref '{pref}' (replace diameter with the protocol; the tool tries this itself when the first frames look like a supported protocol).":
        "    知道載荷是什麼協定就明講：telcoladder analyze <file> --tshark-pref '{pref}'（把 diameter 換成那個協定；前幾格看起來像支援的協定時，工具會自己試）。",
    '  · {frames} frames are {transport} payload that tshark could not identify.':
        '  · {frames} 格是 tshark 認不出來的 {transport} 載荷。',
    ' (DLT {dlt})':
        '（DLT {dlt}）',
    'link-layer':
        '鏈路層',
    'This capture uses a user-defined link type (DLT {dlt}) that tshark maps to no dissector - every frame is raw payload with no IP or transport layer. The first frames look like {proto}, so tshark was told to decode DLT {dlt} as {proto} and the capture re-read.':
        '這份擷取檔的 link type 是使用者自訂的（DLT {dlt}），tshark 沒有對映任何 dissector —— 每一格都是沒有 IP 與傳輸層的裸載荷。前幾格看起來像 {proto}，所以已請 tshark 把 DLT {dlt} 解成 {proto} 並重新讀過。',
    # ── cli：argparse ──────────────────────────────────────────────────
    "Turn a telecom signalling capture into a per-subscriber call flow with every failure explained.":
        "把電信信令封包轉成逐訂戶的流程圖，每一個失敗都附解釋。",
    "Language for messages: en or zh_TW (default: $TELCOLADDER_LANG, else en)":
        "訊息語言：en 或 zh_TW（預設看 $TELCOLADDER_LANG，否則 en）",
    "Render a capture as a Mermaid sequence diagram": "把擷取檔轉成 Mermaid 時序圖",
    "pcap / pcapng file": "pcap / pcapng 檔",
    "write the diagram here (default: stdout)": "寫入檔案（預設印到 stdout）",
    "FILE": "檔案",
    "Also export procedure-level records as JSON, one per procedure: who, which procedure, outcome, cause and first failure, duration. Made for scripts - jq can answer 'what is the failure rate in this batch'. Byte-for-byte reproducible for the same capture.":
        "另外匯出程序級的結構化記錄（JSON）。一段程序一筆：誰、哪種程序、成功或失敗、cause 與起因、耗時。給腳本吃的 —— 用 jq 就能回答「這批擷取的失敗率」。同一份擷取檔的輸出逐位元組可重現。",
    "Messages per flow before the diagram is truncated; truncation is stated inside the diagram (default {n})":
        "每條流程最多畫幾則訊息，超過會截斷並在圖上註明（預設 {n}）",
    "RULE": "規則",
    "PREF": "偏好",
    'A tshark preference passed as -o, verbatim, to every pass (extraction, probing, coverage). Example: \'uat:user_dlts:"User 0 (DLT=147)","diameter","0","","0",""\' for a capture whose link type is USER 0 and whose payload is raw Diameter. Repeatable.':
        '傳給每一趟 tshark 的偏好設定（-o，原樣傳遞：抽取、形狀偵測、覆蓋率掃描都吃）。例如 \'uat:user_dlts:"User 0 (DLT=147)","diameter","0","","0",""\' 給 link type 是 USER 0、載荷是裸 Diameter 的擷取檔。可重複。',
    "Force a port to decode as a protocol, e.g. tcp.port==5062,sip. Needed when signalling runs on non-standard ports - tshark's heuristics change between versions. Repeatable.":
        "強制某個 port 以指定協定解碼，如 tcp.port==5062,sip。信令跑非標準 port 時必要 —— tshark 的啟發式偵測結果會隨版本改變。可重複指定。",
    "Omit frame numbers from the arrows": "不在箭頭上標封包編號",
    "Flow view: one row per message, NAS drawn UE<->AMF by protocol semantics. Looser than the default wire view but reads like a call flow. The default is the wire view: one row per packet, carrier and payload stacked on the same line.":
        "流程視圖：一則訊息一列，NAS 依協定語意畫在 UE↔AMF。比預設的線路視圖鬆，但看得出「這段程序在做什麼」。預設是線路視圖 —— 一格封包一列，載體與載荷堆疊在同一列。",
    "(with --flow) Draw NAS gNB<->AMF as captured instead of UE<->AMF":
        "（僅配合 --flow）NAS 照封包畫在 gNB↔AMF，而非畫成 UE↔AMF",
    "Narrowing the capture first (much faster on large files)": "先收窄範圍（大檔會快很多）",
    "A time range is the only condition that pushes straight down to the packet layer. A subscriber identifier expands in two steps, because most packets carry no identifier at all (ciphered NAS, already-registered UEs) and filtering on it directly would drop the whole N2 interface. The tool tells you which traffic was left out.":
        "時間範圍是唯一可以直接下推到封包層的條件；訂戶識別碼走兩段式擴展，因為多數封包根本不帶識別碼（加密的 NAS、已註冊的 UE），直接拿它過濾會把整個 N2 介面丟掉。工具會告訴你哪些流量沒被納入。",
    "SECONDS": "秒",
    "Only packets from this many seconds after the first frame (relative time)":
        "只看第一格之後這麼多秒開始的封包（相對時間）",
    "Only packets up to this many seconds after the first frame": "只看到第一格之後這麼多秒為止",
    "Only this subscriber (IMSI / MSISDN, digits only). Finds the packets that carry it directly, then expands to the TCP streams and SCTP associations those packets belong to. Transports it could not reach are listed explicitly - never silently dropped.":
        "只看這個訂戶（IMSI / MSISDN，純數字）。先找出直接帶著它的封包，再擴展到那些封包所在的 TCP 串流與 SCTP association —— **擴展不到的傳輸會明確列出來**，不會安靜地少給。",
    "EXPR": "運算式",
    "A tshark display filter applied as-is, e.g. 'ngap || http2' or 'ip.addr==10.1.2.3'. Not validated - you know better than we do what you are looking for.":
        "原樣疊上去的 tshark display filter，如 'ngap || http2'、'ip.addr==10.1.2.3'。這一欄不做任何檢查 —— 你比我們更清楚要看什麼。",
    "With a time range, do not pre-slice with editcap. Slicing is the default: -Y only saves dissection, tshark still reads the whole file; slicing saves the read. The slice is a temp file, deleted afterwards.":
        "有時間範圍時不要先用 editcap 切片。預設會切 —— `-Y` 只省解析，tshark 仍要讀完整個檔，切片才省得掉讀取。切片是暫存檔，跑完即刪。",
    "Do not probe the capture's shape first. By default one pass detects network-element traces (synthetic TCP sequence numbers) and unclaimed TCP ports, reruns with adjusted settings, and keeps the result only if the message count actually went up - saying so in the summary. Skipping it saves one pass; the cost is that an element trace decodes as NGAP only.":
        "不要自動判斷擷取檔形狀。預設會先掃一趟：偵測到網元 trace 的合成 TCP 序號、或沒被認領的 TCP 埠時，用調整過的參數重跑一次，**只在訊息數真的增加時採用**，並在摘要裡說明做了什麼。關掉可省一趟掃描，代價是網元 trace 會只解出 NGAP。",
    "Verify that tshark and its dissectors are ready": "檢查 tshark 與 dissector 是否就緒",
    "Analyse in the browser: drop a capture on the page, or paste a path":
        "在瀏覽器裡分析：拖放擷取檔，或貼上路徑",
    "Port to listen on (default {port})": "監聽的 port（預設 {port}）",
    "Address to bind. Default is 127.0.0.1 only - this server runs tshark on paths it is handed, so exposing it means exposing a capture analyser to the network.":
        "監聽位址。預設只綁 127.0.0.1 —— 這是一個會拿路徑去執行 tshark 的伺服器，改成對外監聽等於把客戶封包分析器暴露到網路上。",
    "Required when --host is not a loopback address (also read from TELCOLADDER_TOKEN). Every request must then carry it, and opening a capture by path is disabled - only uploads are accepted.":
        "--host 不是迴圈位址時必填（也讀環境變數 TELCOLADDER_TOKEN）。之後每個請求都要帶它，而貼路徑開檔會關掉 —— 只接受上傳。",
    "SECRET": "密鑰",
    "Refusing to bind {host}: this server runs tshark on paths it is handed. Off 127.0.0.1 it needs --token (or TELCOLADDER_TOKEN); with a token, only uploads are accepted.":
        "拒絕綁定 {host}：這個伺服器會拿交給它的路徑執行 tshark。離開 127.0.0.1 需要 --token（或 TELCOLADDER_TOKEN）；有 token 時只接受上傳。",
    "  Access token required on every request (?token= or the {header} header); opening by path is disabled.":
        "  每個請求都要帶存取 token（?token= 或 {header} 標頭）；貼路徑開檔已關閉。",
    "Refused: this server is reachable from the network and requires the access token.":
        "拒絕：這個伺服器可從網路連到，需要存取 token。",
    "Opening a capture by path is disabled while the server is reachable from the network.":
        "伺服器可從網路連到時，不接受以路徑開啟擷取檔。",
    "Upload the file instead - the path form only exists for a server bound to 127.0.0.1.":
        "請改用上傳 —— 貼路徑那個表單只在綁 127.0.0.1 的伺服器上存在。",
    "Opening by path is off": "貼路徑開檔已關閉",
    "this server is reachable from the network, so it only accepts uploads. Bind to 127.0.0.1 to paste a path.":
        "這個伺服器可從網路連到，所以只接受上傳。要貼路徑請綁 127.0.0.1。",
    "Content-Length is not a number.": "Content-Length 不是數字。",
    "Content-Length is negative.": "Content-Length 是負數。",
    "Form body too large ({n} bytes; the limit is {limit}).": "表單本體太大（{n} 位元組；上限 {limit}）。",
    # ── 多檔上傳與批次總表（2026-09-05）────────────────────────────────
    "Several at once is fine. Or pick files with the button below. Limit {mb} MB each.":
        "一次丟好幾份也可以。或用下面的按鈕挑檔案，單檔上限 {mb} MB。",
    "Choose files": "選擇檔案",
    "<b>Several files are analysed separately, never merged.</b> Merging captures would put two networks\u2019 connection-scoped identifiers (NGAP UE IDs, TEIDs, SEIDs) into one number space, and two unrelated subscribers would fuse into one flow - with a ladder that still draws perfectly. Correlation therefore never crosses a file.":
        "<b>多份檔案各自獨立分析，不會合併。</b>合併會把兩個網路的連線範圍識別碼（NGAP UE ID、TEID、SEID）放進同一個號碼空間，於是兩個不相干的訂戶會併成一條流程 —— 而梯形圖照樣畫得完美。所以關聯永遠不跨檔。",
    "uploading…": "上傳中…",
    "analysing…": "分析中…",
    "done": "完成",
    "Captures in this batch": "這一批的擷取檔",
    "<b>Each file is analysed on its own; nothing is merged.</b> Connection-scoped identifiers (NGAP UE IDs, TEIDs, SEIDs) are only unique inside one capture, so correlation never crosses a file. A subscriber appearing in two files is two rows, not one.":
        "<b>每一份各自分析，沒有任何合併。</b>連線範圍的識別碼（NGAP UE ID、TEID、SEID）只在一份擷取檔內唯一，所以關聯不跨檔。同一個訂戶出現在兩份檔裡就是兩列，不是一列。",
    "← Add more captures": "← 再加擷取檔",
    "Release all uploaded copies": "釋放所有上傳的複本",
    "Released. The uploaded copies are gone.": "已釋放，上傳的複本都刪掉了。",
    "No batch in this tab. Captures are remembered per tab; go back and drop the files again.":
        "這個分頁沒有批次。擷取檔清單是逐分頁記住的；回上一頁重新丟一次檔案。",
    "still analysing": "還在分析",
    "Capture": "擷取檔",
    "Verdict": "結論",
    "Failure messages": "失敗訊息",
    "Failed procedures": "失敗的程序",
    "Frames not decoded": "未解碼的格",
    "failures": "有失敗",
    "unanswered or retransmitted": "有未獲回應或重傳",
    "nothing decoded": "沒有解出信令",
    "Release an uploaded copy after this much idle time (default {seconds}). Captures opened by path are unaffected - those are never copied.":
        "互動檢視器閒置多久就釋放上傳的複本（預設 {seconds} 秒）。貼路徑開的不受影響 —— 那從來不複製。",
    "Disable the interactive viewer entirely. The viewer keeps uploaded copies in the temp directory for a while; use this if you do not want that.":
        "完全關掉互動檢視器。檢視器會把上傳的複本留在暫存目錄一段時間，不想要那個行為就用這個關掉。",

    # ── cli：執行期 ────────────────────────────────────────────────────
    "⚠ Old version - 4.0 or newer recommended; older releases may lack 5G-NAS decode fields.":
        "⚠ 版本偏舊 —— 建議 4.0 以上，較舊版本對 5G-NAS 的解碼欄位可能不全。",
    "✗ Missing dissectors: {names}": "✗ 缺少 dissector：{names}",
    "✓ dissectors  {names} all available": "✓ dissector  {names} 皆可用",
    "Note: --no-ue-lifeline has no effect in the default wire view (NAS is already drawn at the actual packet endpoints). It is meant for --flow.":
        "註：--no-ue-lifeline 在預設的線路視圖下沒有作用（NAS 本來就畫在實際封包端點上）。它是給 --flow 用的。",
    "Problem with the narrowing options: {error}": "過濾條件有問題：{error}",
    "No 5G signalling found in {name}.\nSupported: NGAP / NAS-5GS / PFCP / HTTP/2 SBI / GTP-U. If the SBI in this capture is encrypted, its contents are invisible to this tool.":
        "{name} 裡沒有找到任何 5G 信令訊息。\n目前支援 NGAP / NAS-5GS / PFCP / HTTP-2 SBI / GTP-U；若擷取內容是加密的 SBI，本工具看不到內層。",
    "Written to {path}": "已寫入 {path}",
    "\n{flows} flows, {messages} messages": "\n{flows} 條流程、{messages} 則訊息",
    " (showing {shown}; the rest truncated)": "（顯示 {shown} 則，其餘已截斷）",
    ", {failures} failed": "、{failures} 則失敗",
    "\nℹ This analysis was narrowed first:": "\nℹ 這次分析先收窄了範圍：",
    "\nℹ This capture needed decoding adjustments, applied automatically:":
        "\nℹ 這份擷取檔需要調整解碼方式，已自動處理：",
    "⚠ {count} further NAS messages are ciphered and their contents invisible (normal after Security Mode Command).\n  If a flow looks successful but actually failed, the reason may be in there - check the core network logs.":
        "⚠ 另有 {count} 則 NAS 訊息已加密，內層看不到（Security Mode Command 之後為正常現象）。\n  若流程看起來成功但實際失敗，原因可能就在其中 —— 請對照核網日誌。",

    # ── pipeline ───────────────────────────────────────────────────────
    "start of file": "檔案開頭",
    "end of file": "檔案結尾",
    "sliced out with editcap first": "已先用 editcap 切出這一段再分析",
    "filtered with a display filter": "以 display filter 過濾",
    "Time range {since} – {until} ({how}).": "時間範圍 {since} – {until}（{how}）。",
    "Your display filter was applied as well: {filter}": "另外套用了你給的 filter：{filter}",
    "{n} transport directions in this capture have TCP sequence numbers that never advance - this is a trace exported by a network element, not a wire capture. tshark would treat those packets as retransmissions and skip them; sequence analysis was disabled and the capture re-read.":
        "這份擷取檔有 {n} 個傳輸方向的 TCP 序號從頭到尾沒有前進過 —— 那是網元匯出的 trace，不是線路側錄。tshark 會把那些封包當成重傳而略過，已關閉序號分析重跑。",
    "TCP port(s) {ports} carry payload no dissector claimed; decoding as HTTP/2 yields SBI messages, so it was included.":
        "TCP 埠 {ports} 上有沒被任何 dissector 認領的載荷，試著解成 HTTP/2 之後讀得出 SBI 訊息，已納入。",
    "TCP port(s) {ports} carry payload no dissector claimed; the payload is recognisably {protocol}, so it was decoded as {protocol}.":
        "TCP 埠 {ports} 上有沒被任何 dissector 認領的載荷，內容認得出是 {protocol}，已解成 {protocol}。",
    "TCP port {port} is a built-in {default} port, but every connection on it carries {protocol}; it was decoded as {protocol} instead.":
        "TCP 埠 {port} 是內建的 {default} 埠，但上面每一條連線跑的都是 {protocol}，已改解成 {protocol}。",
    "{n} IPsec ESP frames are not encrypted (NULL encryption, recognised by tshark's heuristic - the security association that set this up is not necessarily in this capture), so their contents were decoded.":
        "{n} 格 IPsec ESP 沒有加密（NULL 加密，由 tshark 的啟發式認出；談成這條 SA 的註冊不一定在這份擷取檔裡），已解開內容。",
    "TCP port {port} is a built-in {default} port, but some connections on it carry {found}; the built-in decoding was kept, so the {found} messages on that port are not shown. If that port carries only {found}, re-run with --decode-as tcp.port=={port},{first}.":
        "TCP 埠 {port} 是內建的 {default} 埠，但上面有些連線跑的是 {found}；維持內建的解碼方式，所以那個埠上的 {found} 訊息沒有顯示。如果那個埠只跑 {found}，請加 --decode-as tcp.port=={port},{first} 重跑。",
    "decided from IPsec-protected signalling: the address with {param} protected peers is the network side, each of its peers the access side (TS 33.203)":
        "由 IPsec 保護的訊令判定：與 {param} 個對端走受保護連線的位址是網路側，它的每個對端是接取側（TS 33.203）",
    "its own address is in Contact together with a subscriber identity - used only because the IPsec evidence in this capture decided nothing":
        "它自己的位址連同訂戶身分寫在 Contact 裡 —— 只因為這份擷取檔的 IPsec 證據判不出任何角色才採用",
    "Lane names for {n} addresses come from your node map ({path}).":
        "有 {n} 個位址的泳道名取自你的節點對照表（{path}）。",
    "{n} addresses play more than one role or had ports without one; each is drawn as a single lane named after all its roles.":
        "有 {n} 個位址身兼多個角色、或有些埠判不出角色；每個位址都畫成一條泳道，名稱列出它全部的角色。",
    "Cannot read the node map {path}: {error}":
        "讀不到節點對照表 {path}：{error}",
    "The node map {path} is not valid JSON: {error}":
        "節點對照表 {path} 不是合法的 JSON：{error}",
    'The node map {path} must be a JSON object of address to node name, e.g. {{"192.0.2.1": "SBG-01"}}.':
        '節點對照表 {path} 必須是「位址 → 節點名」的 JSON 物件，例如 {{"192.0.2.1": "SBG-01"}}。',
    'A JSON object of address to node name, e.g. {"192.0.2.1": "SBG-01"}. Addresses mapped to the same name are drawn as one lane. Read only from this path - never from a default location.':
        '「位址 → 節點名」的 JSON 物件，例如 {"192.0.2.1": "SBG-01"}。對到同一個名字的位址畫成一條泳道。只從這個路徑讀 —— 不會自動讀任何預設位置。',
    "Building the packet list":
        "建立封包清單",
    "Scanning the capture's shape":
        "掃描擷取檔形狀",
    "Extracting signalling":
        "抽取信令",
    "Re-reading with adjusted decoding":
        "以調整後的解碼方式重讀",
    "Measuring coverage":
        "統計覆蓋率",
    "{s} s":
        "{s} 秒",
    "{m} min {s} s":
        "{m} 分 {s} 秒",
    "{step}… {elapsed} so far":
        "{step}…（已 {elapsed}）",
    "{step} {percent}% · about {eta} left":
        "{step} {percent}%・約剩 {eta}",
    "  · {frames} frames are earlier TCP segments of messages that were reassembled and decoded - nothing is missing there.":
        "  · {frames} 格是已重組並解出的訊息的前段 TCP 區段 —— 那裡沒有漏掉任何東西。",
    "{n} frames are earlier TCP segments of messages decoded on their last segment - not missing signalling.":
        "{n} 格是在最後一段解出的訊息的前段 TCP 區段 —— 不是漏掉的信令。",
    "  · {frames} frames are IP fragments whose other fragments are not in this capture, so those messages could not be reassembled - the capture is incomplete, not the protocol support.":
        "  · {frames} 格是 IP 分片，但同一個封包的其他分片不在這份擷取檔裡，所以組不回訊息 —— 缺的是擷取，不是協定支援。",
    "    That port is already being decoded as {protocol}, and these bytes still cannot be read - the capture is missing earlier bytes of those TCP streams (it was filtered, or started mid-stream). --decode-as will not help.":
        "    這個埠已經在解成 {protocol}，這些位元組仍然讀不出來 —— 這份擷取檔缺了那些 TCP 串流前段的位元組（擷取時過濾過，或從半途開始抓）。加 --decode-as 沒有幫助。",
    "  · {frames} frames are transport-layer pieces (TCP or SCTP) with nothing decoded above them - acknowledgements, keepalives, or segments of streams missing earlier bytes.":
        "  · {frames} 格是傳輸層的片段（TCP 或 SCTP），上面沒有解出任何東西 —— 確認封包、保活，或是缺了前段位元組的串流片段。",
    "  · {frames} frames belong to a supported protocol but hold only a piece of a message - the rest of its bytes are not in this capture, so nothing could be read from them.":
        "  · {frames} 格屬於支援的協定，但只是一則訊息的片段 —— 其餘的位元組不在這份擷取檔裡，所以讀不出任何東西。",
    "  · {frames} frames are TCP payload on port {port} that could not be read.":
        "  · {frames} 格是埠 {port} 上讀不出來的 TCP 載荷。",
    "  · {frames} more frames in {groups} smaller groups (see the packet list's protocol column).":
        "  · 另有 {frames} 格，分在 {groups} 個較小的組裡（見封包清單的協定欄）。",
    "Message count {before} → {after}. Add --no-auto-decode to turn this off.":
        "訊息數 {before} → {after}。不想要這個行為就加 --no-auto-decode。",
    "editcap (ships with Wireshark) not found; filtering with a display filter instead - same answer, but tshark still reads the whole file.":
        "找不到 editcap（Wireshark 隨附），改用 display filter 過濾 —— 答案一樣，只是 tshark 仍要讀完整個檔。",
    "Slicing failed ({error}); filtering with a display filter instead.":
        "切片沒成功（{error}），改用 display filter 過濾。",

    # ── coverage ───────────────────────────────────────────────────────
    "ℹ This capture has {total} frames; {parsed} produced messages. The other {missed} ({pct}%) did not - why, below.":
        "ℹ 這份擷取檔共 {total} 格，其中 {parsed} 格解出訊息；其餘 {missed} 格（{pct}%）沒有，原因如下。",
    " (TCP port {port})": "（TCP 埠 {port}）",
    "  · {frames} frames are TCP payload that tshark could not identify either{where}.":
        "  · {frames} 格是 tshark 也認不出來的 TCP 載荷{where}。",
    "    If that is SBI, try: telcoladder analyze <file> {hint}":
        "    若那是 SBI，試： telcoladder analyze <檔> {hint}",
    "    That port is already being decoded as HTTP/2 and still cannot be read - usually the capture started **after the TCP connection was established**, so tshark never saw the HTTP/2 header table and cannot reassemble. --decode-as will not help; change how you capture (start before the connection comes up).":
        "    那個埠已經被要求解成 HTTP/2 了，仍然讀不出來 —— 通常代表**擷取起點晚於 TCP 連線建立**，tshark 沒看到 HTTP/2 的標頭表就無法重組。加 --decode-as 沒有用，要改的是擷取方式（在連線建立前就開始抓）。",
    "  · {frames} frames are {protocol}.": "  · {frames} 格是 {protocol}。",
    "  · {frames} frames are earlier IP fragments of messages that were reassembled and decoded - nothing is missing there.":
        "  · {frames} 格是已重組並解碼的訊息的前段 IP 分片 —— 那裡沒有漏掉任何東西。",
    " between {pairs} address pair(s)": "，橫跨 {pairs} 對位址",
    "  · {frames} frames are IPsec ESP{pairs} (Gm between UE and P-CSCF is normally IPsec-protected); nothing inside can be read. tshark can decrypt them given the ESP SAs (-o esp.enable_encryption_decode:TRUE plus the SA table); otherwise capture inside the P-CSCF.":
        "  · {frames} 格是 IPsec ESP{pairs}（UE 與 P-CSCF 之間的 Gm 通常受 IPsec 保護）；裡面的內容讀不到。給 tshark ESP 的 SA（-o esp.enable_encryption_decode:TRUE 加上 SA 表）它能解開；否則要在 P-CSCF 內側擷取。",
    "  · {frames} frames are {protocol} ({what}) - recognised, but this tool has no adapter for it yet.":
        "  · {frames} 格是 {protocol}（{what}）—— 認得出來，但本工具還沒有它的 adapter。",
    "{n} frames are earlier IP fragments of messages that were reassembled and decoded on their last fragment - they are part of decoded messages, not missing signalling.":
        "{n} 格是訊息的前段 IP 分片，訊息在最後一片重組並解碼 —— 它們是已解碼訊息的一部分，不是漏掉的信令。",
    "{n} frames are IPsec ESP; nothing inside them can be read (Gm between UE and P-CSCF is normally IPsec-protected). tshark can decrypt them given the ESP SAs; otherwise capture inside the P-CSCF.":
        "{n} 格是 IPsec ESP；裡面的內容讀不到（UE 與 P-CSCF 之間的 Gm 通常受 IPsec 保護）。給 tshark ESP 的 SA 它能解開；否則要在 P-CSCF 內側擷取。",
    "Cause {table} #{value} declares outcome {outcome!r}; the only values this tool understands are {allowed}.":
        "Cause {table} #{value} 宣告的 outcome 是 {outcome!r}；本工具只認得 {allowed}。",
    "Redirected ({code}); the retried call is a separate dialog":
        "被重導（{code}）；重打的那通是另一個 dialog",
    "Redirected to {n} host(s); no answer to the redirected request was seen":
        "被指示改送 {n} 台主機；沒有看到重送後的回應",
    "  · {frames} frames are {protocol} with nothing above the transport layer (heartbeats, acknowledgements, association control) - no signalling inside them.":
        "  · {frames} 格是 {protocol}，傳輸層之上什麼都沒有（心跳、確認、關聯控制）—— 裡面沒有信令。",
    "  · The only network functions identified are {roles} - this may be an N2-only capture (SMF/UPF need N4 PFCP or SBI traffic), or the undecoded payload above may actually be SBI. The two call for different action: the first means a different capture point, the second means --decode-as.":
        "  · 判定出來的網元只有 {roles} —— 這可能是 N2-only 的擷取（SMF/UPF 需要 N4 的 PFCP 或 SBI 流量），也可能是上面那些未解碼的載荷其實就是 SBI。兩者的處置不同：前者要換擷取點，後者加 --decode-as 就看得到。",
    ", ": "、",

    # ── prefilter ──────────────────────────────────────────────────────
    "The start offset cannot be negative": "起始秒數不能是負的",
    "Time range is reversed: {since} > {until}": "時間範圍反了：{since} > {until}",
    "{value} not found in the capture - no narrowing; analysing the whole file. (The identifier may not be in this capture at all, or it may only appear inside ciphered messages.)":
        "擷取檔裡找不到 {value} —— 沒有收窄，照全檔分析。（識別碼可能根本不在這份擷取裡，也可能它只出現在加密的訊息內。）",
    "{value}: {direct} frames carry it directly; expanded to the {tcp} TCP streams and {sctp} SCTP associations they belong to.":
        "{value}：{direct} 格直接帶著它，已擴展到它所在的 {tcp} 條 TCP 串流與 {sctp} 個 SCTP association。",
    "**{frames} frames of {what} were left out** - that transport never carried this identifier and no field can tie it in. To see that side, do not narrow by identifier.":
        "**{frames} 格的 {what} 沒有納入** —— 那條路上從未出現這個識別碼，沒有任何欄位可以把它接上。要看那半邊就不要用識別碼收窄。",
    "The identifier must be 5–20 digits (IMSI is 15; MSISDN depends on the country code); got {value!r}":
        "識別碼要是 5–20 位數字（IMSI 15 碼、MSISDN 依國碼），收到：{value!r}",
    "(too many conversations; not narrowed)": "（對話數過多，未收窄）",

    # ── session ────────────────────────────────────────────────────────
    "  Session reaper failed: {error}": "  工作階段回收失敗：{error}",
    "  Post-index processing failed: {error}": "  索引後續處理失敗：{error}",
    "Refusing to delete a file without the session prefix: {path}":
        "要刪的檔案沒有工作階段前綴，拒絕動它：{path}",
    "  Could not delete temp file {path}: {error}": "  刪不掉暫存檔 {path}：{error}",
    "  Could not delete temp file; please remove it yourself: {path}":
        "  刪不掉暫存檔，請自行刪除：{path}",

    # ── Phase B：例外訊息、API、首頁、flow table、identities ──────────────
    '⚠ Could not delete the uploaded temp file: {path}\n  That is the capture you just uploaded; please remove it by hand.':
        '⚠ 刪不掉上傳的暫存檔：{path}\n  那是你剛才上傳的擷取檔，請手動刪除。',
    'Refused: the Host header is not a loopback address.':
        '拒絕：Host 標頭不是本機位址。',
    'Refused: cross-origin request.':
        '拒絕：跨來源請求。',
    'No such page.':
        '找不到這個頁面。',
    'No such resource.':
        '找不到這個資源。',
    'This session has expired or been released.':
        '此工作階段已過期或已釋放。',
    'Go back to the home page and open the capture again. Uploaded copies are deleted automatically after the idle timeout.':
        '回首頁重新開啟擷取檔即可。上傳的複本會在閒置逾時後自動刪除。',
    'Invalid frame parameter.':
        'frame 參數不正確。',
    'Missing supi parameter.':
        '缺少 supi 參數。',
    'No such API.':
        '沒有這個 API。',
    'adopted after auto-detection on {name}':
        '自 {name} 自動偵測後收編',
    'Could not write the shipped rule list ({path}): {error}. If this program was pip-installed that file is usually read-only - add the rule under "your rules" instead.':
        '寫不進出貨清單（{path}）：{error}。這份程式若是安裝上去的，那個檔通常是唯讀的 —— 請改把規則加在「你設定的」那一區。',
    'Could not save the rules: {error}':
        '規則存檔失敗：{error}',
    'No file content received.':
        '沒有收到檔案內容。',
    'The file exceeds the {mb} MB upload limit. Use "paste a path" instead - no copy, nothing written to disk.':
        '檔案超過 {mb} MB 的上傳上限。改用「貼上路徑」——不搬檔、不落地。',
    'Upload interrupted; the file is incomplete.':
        '上傳中斷，檔案不完整。',
    'Please paste the path of a capture file.':
        '請貼上擷取檔的路徑。',
    'No such file: {path}':
        '找不到這個檔案：{path}',
    'The path must be an absolute path on this machine.':
        '路徑要是這台機器上的絕對路徑。',
    '← Back to the home page':
        '← 回到首頁',
    'tshark not found - analysis is not possible yet':
        '找不到 tshark —— 現在還不能分析',
    'Drop a pcap here':
        '把 pcap 拖進來',
    'An uploaded copy is <b>kept</b> until you release it or it idles out - per-packet decoding has to read the same file across requests.':
        '上傳的複本會<b>保留</b>到你按釋放或閒置逾時 —— 逐封包解碼要跨請求讀同一份檔。',
    'or':
        '或',
    'Capture file path':
        '擷取檔路徑',
    'Open':
        '開啟',
    'Flow view - one row per message, NAS drawn UE↔AMF (the default is the wire view, one row per packet)':
        '流程視圖 —— 一則訊息一列，NAS 畫在 UE↔AMF（預設是一格封包一列的線路視圖）',
    '<b>Use this one for large files.</b> Pasting a path copies nothing, writes nothing, starts immediately - pushing hundreds of MB over HTTP to a server on the same machine buys you nothing.<br>Both routes open the interactive interface (filter, per-packet decode and bytes, ladder, correlation matrix). The packet list appears while indexing, so the first page is quick; <b>subscriber identities, the ladder and the matrix wait for the full dissection</b>.<br>For a text diagram you can paste into a document, use the CLI: <code>telcoladder analyze &lt;pcap&gt;</code> - it also takes a time range, a subscriber, and a tshark filter.':
        '<b>大檔請用這一條。</b>貼路徑不搬檔、不落地、立刻開始 —— 把幾百 MB 透過 HTTP 傳給同一台機器上的伺服器沒有意義。<br>兩條路都會開在互動介面裡（可過濾、逐封包看解碼與位元組、看梯形圖與關聯矩陣）。封包清單邊索引邊出，第一頁很快就能看；<b>訂戶身分、梯形圖與關聯矩陣要等完整解剖跑完</b>。<br>要一份可貼進文件的文字圖請用 CLI：<code>telcoladder analyze &lt;pcap&gt;</code>，它同時支援時間範圍、訂戶收窄與 tshark filter。',
    'Analysing…':
        '分析中……',
    'TelcoLadder → http://{host}:{port}   (Ctrl-C to stop)':
        'TelcoLadder → http://{host}:{port}   （Ctrl-C 結束）',
    '\n⚠ tshark not found - analysis is not possible yet:\n{error}\n':
        '\n⚠ 找不到 tshark，現在還不能分析：\n{error}\n',
    '\n⚠ Found {n} temp capture file(s) from an earlier run - or from another TelcoLadder server that is still running:':
        '\n⚠ 找到 {n} 個暫存擷取檔 —— 前次執行留下的，或另一個還在跑的 TelcoLadder 伺服器正在用的：',
    '  Those are customer captures. Delete them yourself once you are sure - this tool will not.\n':
        '  那是客戶封包。確認不需要之後請自行刪除 —— 本工具不會替你刪。\n',
    '\nDone.':
        '\n收工。',
    'Language':
        '語言',
    'Toggle theme': '切換深淺色',
    # ── nf_map 的判定依據句（viewer._basis_sentence）──
    'forwards requests verbatim ({param} distinct paths seen in and out)':
        '它把收到的請求逐字轉發（{param} 種不同路徑先進後出）',
    'requests to it name another target (3gpp-Sbi-Target-apiRoot)':
        '打向它的請求指名的是別的目標（3gpp-Sbi-Target-apiRoot）',
    'its forwarded messages carry Route-Record (RFC 6733)':
        '它轉發的訊息帶著 Route-Record（RFC 6733）',
    'initiator direction of {param} (TS 38.413)':
        '{param} 的發起方向（TS 38.413）',
    'stated in message content, relayed verbatim by the adapter':
        '訊息內容裡寫明的，由 adapter 原樣轉述',
    'initiator direction of S1AP procedure {param} (TS 36.413)':
        'S1AP 程序 {param} 的發起方向（TS 36.413）',
    'initiator of PFCP Session Establishment (TS 29.244)':
        'PFCP Session Establishment 的發起端（TS 29.244）',
    'listens on 38412, the N2 port (TS 38.412)':
        '在 38412（N2 埠）上監聽（TS 38.412）',
    'serves /{param} (TS 29.5xx service naming)':
        '提供 /{param} 服務（TS 29.5xx 服務命名）',
    'declares itself in User-Agent: {param} (TS 29.500)':
        '自己在 User-Agent 裡聲明：{param}（TS 29.500）',
    'calls {param}, a resource with exactly one consumer NF type (TS 29.5xx)':
        '呼叫 {param}，那個資源只有一種 NF 會用（TS 29.5xx）',
    "sends notifications to a callback URI registered with /{param} - only that service's producer does (TS 29.5xx)":
        '送通知到向 /{param} 登記的回呼 URI —— 只有那個服務的提供者會這麼做（TS 29.5xx）',
    'declares its NF type in the request itself: {param} (requester-nf-type / nfType, TS 29.510)':
        '請求裡自己報了 NF 型別：{param}（requester-nf-type／nfType，TS 29.510）',
    'initiator direction of {param} (RFC 6733 / TS 29.272)':
        '{param} 的發起方向（RFC 6733 / TS 29.272）',
    'No frame {frame} in the capture.':
        '擷取檔裡沒有 frame {frame}。',
    'Not a call handle: {handle}':
        '不是通話把手：{handle}',
    'This capture has no call #{n} - the handle is from an older analysis.':
        '這份擷取檔沒有第 {n} 通電話 —— 把手來自較舊的分析。',
    'Not a Diameter flow handle: {handle}':
        '不是 Diameter 流程把手：{handle}',
    'This capture has no Diameter flow #{n} - the handle is from an older analysis.':
        '這份擷取檔沒有第 {n} 條 Diameter 流程 —— 把手來自較舊的分析。',
    'Not a flow handle: {handle}':
        '不是流程把手：{handle}',
    'This capture has no flow #{n} - the handle is from an older analysis.':
        '這份擷取檔沒有第 {n} 條流程 —— 這個把手來自比較舊的一次分析。',
    'Those flows carry no packets.':
        '那幾條流程沒有任何封包。',
    'What the order of these causes means':
        '這些 cause 的出現順序代表什麼',
    'frames':
        '格',
    'From the cause table, written by people: what this ordered sequence usually means in the field. No specification states it, so no clause is cited.':
        '來自 cause 表、由人寫的：這個順序在現場通常代表什麼。沒有任何規範這樣寫，所以不附條號。',
    'Sequence rule in {table} needs at least two cause values; a single cause is not a sequence.':
        '{table} 的順序規則至少要兩個 cause 號碼；單一個 cause 不是順序。',
    'Sequence rule in {table} refers to cause(s) {missing} that the table does not carry.':
        '{table} 的順序規則引用了表裡沒有收錄的 cause：{missing}。',
    'A sequence rule must not carry {field}: what an ordered pair means is field experience, not something a specification states.':
        '順序規則不得帶 {field}：兩個號碼連在一起代表什麼是現場經驗，不是規範寫的東西。',
    'Full dissection has not finished; identity information is not available yet.':
        '完整解剖還沒跑完，身分資訊尚未可用。',
    'Unknown identity kind: {kind}':
        '未知的身分類別：{kind}',
    'No packets correspond to this identity: {value}':
        '這個身分沒有對應的封包：{value}',
    'This capture has no absolute timestamps, so time filtering is unavailable - range ignored, showing everything.':
        '這份擷取檔沒有絕對時間戳，時間過濾不可用 —— 已忽略範圍、顯示全部。',
    'No flow corresponds to this subscriber: {supi}':
        '這個訂戶沒有對應的流程：{supi}',
    'Needs the IMS adapter (not implemented yet)':
        '需要 IMS adapter（尚未實作）',
    'Needs the SIP adapter (not implemented yet)':
        '需要 SIP adapter（尚未實作）',
    'Needs the Diameter adapter (not implemented yet)':
        '需要 Diameter adapter（尚未實作）',
    'Needs the GTPv2-C adapter (not implemented yet) - control-plane TEIDs are a separate number space from the user-plane ones':
        '需要 GTPv2-C adapter（尚未實作）—— 控制面的 TEID 與使用者面是不同的號碼空間',
    'Not implemented yet':
        '尚未實作',
    '{n} SUCIs in this capture are ECIES-protected - **the SUPI / IMSI cannot be recovered, even in principle**; that is not "not found". The MSIN is simply not on the wire, so no search will hit. Search by NGAP UE ID instead, or check the AMF log.':
        '這份擷取裡有 {n} 個 SUCI 用了 ECIES 保護 —— **SUPI / IMSI 在原理上取不出來**，不是「沒找到」。MSIN 根本不在封包裡，再怎麼搜都不會有結果。請改用 NGAP UE ID 搜尋，或對照 AMF 日誌。',
    'No identity matches "{needle}". {n} further SUCI(s) in this capture are ECIES-protected and those subscribers\' IMSIs cannot be recovered - the one you want may be among them. SUPIs that could be identified: {listed}':
        '沒有符合「{needle}」的身分。這份擷取裡另有 {n} 個 SUCI 用了 ECIES 保護，那些用戶的 IMSI 取不出來 —— 你要找的可能是其中之一。已能識別的 SUPI：{listed}',
    ' ({n} in total)':
        '（共 {n} 個）',
    'No identity in this capture matches "{needle}". SUPIs on record: {listed}{more}':
        '這份擷取裡沒有符合「{needle}」的身分。已收錄的 SUPI：{listed}{more}',
    'No identifiable SUPI in this capture, and {n} NAS messages are ciphered. Registration may have happened before the capture started - the SUCI does not appear again after that. Search by NGAP UE ID instead.':
        '這份擷取裡沒有任何可識別的 SUPI，而且有 {n} 則 NAS 已加密。註冊流程可能發生在擷取開始之前 —— 那時 SUCI 不會再出現。請改用 NGAP UE ID 搜尋。',
    'No subscriber identity could be extracted from this capture. It may contain only network-level messages (NGSetup, NF management), or the registration falls outside the captured range.':
        '這份擷取裡沒有抽出任何用戶身分。可能是它只含網路層訊息（NGSetup、NF 管理），或註冊流程不在擷取範圍內。',
    'Same direction ({src} → {dst}), same message, same PFCP sequence number ({seqno}), seen {n} times - PFCP retransmits reuse the sequence number, so this is a confirmed retransmission.':
        '同方向（{src} → {dst}）、同訊息、同 PFCP sequence number（{seqno}）出現 {n} 次 —— PFCP 重送沿用同一序號，這是確定的重傳。',
    'Same direction, same NAS message repeated {n} times within {window:.0f} s - NAS timer retransmissions look like this, but so do legitimate retries; they cannot be told apart, so this is marked "suspected".':
        '同方向、同 NAS 訊息在 {window:.0f} 秒內重複 {n} 次 —— NAS 定時器重送會長這樣，但合法的重新嘗試也會；分不開，所以標「疑似」。',
    ' (the request falls within 2 s of the end of the capture - it may simply be cut off, not actually unanswered)':
        '（該請求落在擷取結束前不到 2 秒 —— 可能只是截到一半，不是真的沒回）',
    'No response seen on this HTTP/2 stream within the capture':
        '同一條 HTTP/2 stream 在擷取範圍內未見任何回應',
    'PFCP sequence number {seqno} has a Request but no matching Response within the capture':
        'PFCP sequence number {seqno} 只有 Request、擷取範圍內沒有對應的 Response',
    'The adapter classified this as a failure/reject message (cause or status code); see the cause column for details.':
        'adapter 判定為失敗/拒絕類訊息（cause 或狀態碼），詳見該列的 cause 說明。',
    '{n} failed':
        '{n} 則失敗',
    '{n} retransmission group(s)':
        '{n} 組重傳',
    '{n} unanswered':
        '{n} 則未獲回應',
    'no anomalies':
        '無異常',
    'Unattributed sessions (no subscriber identifier to join on)':
        '未歸戶 session（無訂戶識別碼可接）',
    'Plugin cause table {name!r} points at {path}, which is not a directory. The entry point must resolve to a directory Path containing *.yaml.':
        '外掛 cause 表 {name!r} 指向 {path}，但那不是一個目錄。entry point 的值必須解析成含 *.yaml 的目錄 Path。',
    'Cause table name clash: {table!r} comes from both {first} and {second} ({file}). These are hand-verified spec assets and will not be silently overridden - rename one of them.':
        'cause 表名撞號：{table!r} 同時來自 {first} 與 {second}（{file}）。這些是人工核對的規範資產，不會靜默覆蓋 —— 請把其中一張改名。',
    "{table} #{value} (not in this tool's cause table yet)":
        '{table} #{value}（本工具尚未收錄此 cause）',
    'Plugin adapter {name!r} is missing required attributes: {attrs}. The contract is in telcoladder/adapters/__init__.py.':
        '外掛 adapter {name!r} 缺少必要屬性：{attrs}。契約見 telcoladder/adapters/__init__.py。',
    "decode-as clash: {selector!r} is claimed by both {first!r} and {second!r} for different protocols. tshark will apply only one; the other adapter receives nothing and nothing reports it. Specify explicitly with the CLI's --decode-as.":
        'decode-as 撞號：{selector!r} 同時被 {first!r} 與 {second!r} 指向不同協定。tshark 只會採用其中一條，另一個 adapter 會一格都收不到而且不報錯。請改用 CLI 的 --decode-as 明確指定。',
    'Unidentified flow':
        '未識別的流程',
    '⚠ Truncated: {dropped} more messages not shown ({total} in total)':
        '⚠ 已截斷：另有 {dropped} 則訊息未顯示（共 {total} 則）',
    'Near the end of the capture - may simply be cut off':
        '落在擷取結尾附近，可能只是截到一半',
    '{gap} s after {message} with no reply: matches the default of {timer} ({seconds} s, {spec}) - consistent with that timer expiring':
        '{message} 之後 {gap} 秒沒有回應：吻合 {timer} 的預設值（{seconds} 秒，{spec}）—— 與該定時器到期一致',
    'Where the failures are':
        '失敗集中在哪裡',
    'Cell':
        '細胞',
    'Element':
        '網元',
    'Dimension':
        '維度',
    'Value':
        '值',
    "tshark's PDML could not be parsed: {error}":
        'tshark 的 PDML 解析失敗：{error}',
    'tshark failed to decode {name} (exit {code}):\n{stderr}':
        'tshark 解碼 {name} 失敗（exit {code}）：\n{stderr}',
    'Malformed rule: {rule!r}. Expected something like `tcp.port==8080,http2` - "selector==value,protocol".':
        '規則格式不對：{rule!r}。應該長得像 `tcp.port==8080,http2` ——「選擇器==值,要解成的協定」。',
    'tshark rejected this rule: {rule}':
        'tshark 不接受這條規則：{rule}',
    'File not found: {path}':
        '找不到檔案：{path}',
    'tshark failed to read {name} (exit {code}):\n{stderr}':
        'tshark 讀取 {name} 失敗（exit {code}）：\n{stderr}',
    'tshark failed to fetch raw bytes for {name} (exit {code}):\n{stderr}':
        'tshark 取 {name} 的原始位元組失敗（exit {code}）：\n{stderr}',
    "tshark's JSON could not be parsed: {error}":
        'tshark 的 JSON 讀不動：{error}',
    'tshark gave us no stdout':
        'tshark 沒有給我們 stdout',
    "Could not read the first frame's timestamp, so the time range cannot be converted: {path}":
        '讀不到第一格的時間戳，無法換算時間範圍：{path}',
    'editcap slicing failed (exit {code}): {stderr}':
        'editcap 切片失敗（回傳 {code}）：{stderr}',
    '{env} points at {path}, but that is not an executable tshark.\nFix the variable, or unset it and let TelcoLadder search on its own.':
        '環境變數 {env} 指向 {path}，但該路徑不是可執行的 tshark。\n請修正該變數，或 unset 後讓 TelcoLadder 自動搜尋。',
    'tshark not found. TelcoLadder needs it to decode packets.\n\n  macOS   : brew install --cask wireshark\n            (or install Wireshark.app from https://www.wireshark.org/download.html)\n  Windows : winget install WiresharkFoundation.Wireshark\n            (or choco install wireshark, or the installer from the URL above)\n  Debian  : sudo apt install tshark\n  Fedora  : sudo dnf install wireshark-cli\n\n':
        '找不到 tshark。TelcoLadder 需要它來解碼封包。\n\n  macOS   : brew install --cask wireshark\n            （或從 https://www.wireshark.org/download.html 安裝 Wireshark.app）\n  Windows : winget install WiresharkFoundation.Wireshark\n            （或 choco install wireshark，或從上述網址下載安裝程式）\n  Debian  : sudo apt install tshark\n  Fedora  : sudo dnf install wireshark-cli\n\n',
    'The Windows installer **does not add Wireshark to PATH by default**, so not finding it after installing is normal;\nthe standard install directories were already searched - if you installed elsewhere, use the environment variable below.\n\n':
        'Windows 的安裝程式**預設不把 Wireshark 加進 PATH**，裝完仍找不到是正常的；\n上面已經找過標準安裝目錄，若你裝在別處請用下面的環境變數指定。\n\n',
    'If it is installed somewhere non-standard, set {env} to the tshark executable.\nSearched: PATH, {searched}':
        '若已安裝但在非標準路徑，請設定 {env} 指向 tshark 執行檔。\n已搜尋：PATH、{searched}',
    'Listing entry points for {group} failed ({error}) - protocols provided by plugins will not be loaded this time; built-in protocols are unaffected.':
        '列舉 {group} 的 entry point 失敗（{error}）—— 外掛提供的協定這次不會被載入，內建協定不受影響。',
    'Plugin {name!r} (group {group}, from {value}) failed to load: {error}\nThe protocol it provides will not be parsed at all. Fix it or remove the package - ignoring it would make results look merely "shorter" rather than failing.':
        '外掛 {name!r}（group {group}，來自 {value}）載入失敗：{error}\n這個外掛提供的協定將完全無法解析。請修好它，或移除該套件 —— 忽略它會讓分析結果看起來只是「比較短」，而不是報錯。',

    # ── summary：給 agent 讀的診斷摘要（2026-08-23）────────────────────────
    "Signalling summary: {source}": "信令摘要：{source}",
    "Frames: {decoded} decoded of {total}; {messages} messages in {flows} flows; protocols: {protocols}.":
        "封包：{total} 格中解出 {decoded} 格；{messages} 則訊息、{flows} 條流程；協定：{protocols}。",
    "(total unknown)": "（總數未知）",
    "Capture duration: {duration}s end to end.": "擷取檔長度：整份 {duration} 秒。",
    "Signalling span: {span}s from the first to the last decoded message - this is **not** the capture's length; use the duration above when choosing a time window.":
        "信令跨度：第一則到最後一則解出的訊息相隔 {span} 秒 —— 這**不是**擷取檔的長度；要挑時間窗請用上面那個。",
    "First message at {iso} (UTC).": "第一則訊息於 {iso}（UTC）。",
    "No absolute timestamps in this capture.": "這份擷取檔沒有絕對時間戳。",
    "Not visible to this tool": "這個工具看不見的",
    "{n} NAS messages are ciphered; their contents (including any reject) cannot be read.":
        "{n} 則 NAS 訊息已加密，內容（包括任何 reject）讀不出來。",
    "{n} SUCIs are ECIES-protected; those subscribers' SUPI cannot be recovered from the wire.":
        "{n} 個 SUCI 受 ECIES 保護，那些訂戶的 SUPI 從線路上還原不出來。",
    "{n} of {total} frames produced no message (reasons below).":
        "{total} 格裡有 {n} 格沒有解出訊息；原因見下方的覆蓋率說明。",
    "{n} HTTP/2 streams have headers tshark could not decode (HPACK gap); messages on them are invisible.":
        "{n} 條 HTTP/2 stream 的標頭 tshark 解不出來（HPACK 缺口），上面的訊息看不見。",
    "Everything decoded; nothing was narrowed or adjusted.": "全部解開了；沒有收窄，也沒有自動調整。",
    "Network elements": "網元",
    "Role": "角色",
    "Address": "位址",
    "Ports": "埠",
    "Messages": "訊息數",
    "(unknown)": "（判不出）",
    "Subscribers": "訂戶",
    "Flows": "流程數",
    "Failures": "失敗",
    "Other identifiers": "其他識別碼",
    "PDU sessions": "PDU session",
    "No subscriber identity could be extracted.": "抽不出任何訂戶身分。",
    "Identities not linked to a SUPI": "接不到 SUPI 的身分",
    "Procedures": "程序",
    "Procedure": "程序",
    "Outcome": "結局",
    "Frames": "封包範圍",
    "Duration": "耗時",
    "Cause / note": "cause／但書",
    "No procedure could be segmented (no NAS/NGAP opener seen).": "切不出任何程序（沒看到 NAS／NGAP 的開段訊息）。",
    "No failure message in this capture. That does not prove success - see the section above for what could not be read.":
        "這份擷取檔沒有失敗訊息。這不證明成功 —— 看不見的東西列在上一節。",
    "Causes across the capture": "整份擷取檔的 cause 彙總",
    "Cause": "cause",
    "Count": "次數",
    "SUPIs": "SUPI",
    "recovered after {n} failure(s)": "中途 {n} 次失敗後成功",
    "(explained above)": "（說明見上）",
    "Only N2 (gNB<->AMF) signalling is in this capture - nothing from SBI or N4. A rejection decided inside the core (SMF, UDM, PCF) does not appear here, and after Security Mode Command the NAS reply carrying it is ciphered too.":
        "這份擷取檔只有 N2（gNB↔AMF）信令 —— 沒有任何 SBI 或 N4。核網內部（SMF、UDM、PCF）做出的拒絕不會出現在這裡，而 Security Mode Command 之後帶著它回來的 NAS 也是加密的。",
    # ── cli：summarize ──────────────────────────────────────────────────
    "One-page diagnostic summary for an AI agent or a ticket: what the capture contains, what could not be read, network elements, subscribers, procedures, every failure with its 3GPP cause reference":
        "一頁診斷摘要，給 AI agent 或工單用：擷取檔裡有什麼、看不見什麼、網元、訂戶、程序、每一個失敗與它的 3GPP cause 出處",
    "write the summary here (default: stdout)": "摘要寫入檔案（預設印到 stdout）",
    "Emit JSON instead of Markdown. Same facts, stable field set; summary_version changes only on breaking changes. Byte-for-byte reproducible for the same capture.":
        "輸出 JSON 而不是 Markdown。同一組事實、固定的欄位集合；summary_version 只在破壞性變更時遞增。同一份擷取檔的輸出逐位元組可重現。",
    "Run as an MCP server on stdin/stdout so an AI agent can call summarize_capture, list_subscribers, get_subscriber_callflow and diagnose_failures as tools. Local only: the client spawns this process; there is no network listener. Register with: claude mcp add telcoladder -- telcoladder mcp":
        "以 MCP 伺服器模式跑在 stdin/stdout 上，讓 AI agent 把 summarize_capture、list_subscribers、get_subscriber_callflow、diagnose_failures 當工具呼叫。只在本機：由客戶端 spawn 這個行程，沒有任何網路監聽。註冊：claude mcp add telcoladder -- telcoladder mcp",
    "Still reading the capture - {seconds}s so far. Large files take a while; narrow with since/until if this is too slow.":
        "仍在讀取擷取檔 —— 已經 {seconds} 秒。大檔要跑一陣子；太慢的話用 since／until 收窄。",
    "TelcoLadder MCP server ready on stdio ({n} tools). Diagnostics go to stderr.":
        "TelcoLadder MCP 伺服器已在 stdio 上就緒（{n} 個工具）。診斷訊息一律走 stderr。",
    'Not a pcap file (too short).':
        '不是 pcap 檔（太短）。',
    'Not a classic pcap file; convert pcapng with editcap -F pcap first.':
        '不是傳統 pcap 檔；pcapng 請先用 editcap -F pcap 轉換。',
    'This is a pcapng file and editcap was not found; convert it to pcap first.':
        '這是 pcapng 檔而且找不到 editcap；請先轉成 pcap。',
    'The capture has no frames.':
        '這份擷取檔沒有任何一格。',
    '(compressed bodies can be zeroed with --blank-opaque-bodies)':
        '（壓縮的 body 可用 --blank-opaque-bodies 歸零）',
    'tshark failed while reading the capture: {error}':
        'tshark 讀取擷取檔時失敗：{error}',
    '{n} frame(s) with {what} (first: {frames})':
        '{n} 格有 {what}（最先的幾格：{frames}）',
    'The verification could not see {cats} in the input - it cannot vouch for the output.':
        '自證在輸入裡找不到 {cats} —— 這支檢查看不見它，也就不能為輸出擔保。',
    'Output still carried original values and was deleted: {detail}':
        '輸出仍帶著原值，已刪除：{detail}',
    'Refusing to write an output that still carries identities: ':
        '拒絕寫出仍帶識別碼的輸出：',
    'Output must not be the input file.':
        '輸出不可以是輸入檔本身。',
    'Rewrite a capture so it can be shared: subscriber identities, addresses, hostnames, PLMN and cell identifiers become keyed pseudonyms of the same length; checksums are recomputed; the output is re-read and refused if any original value is still visible. Compressed bodies cannot be rewritten in place and are refused unless --blank-opaque-bodies.':
        '把擷取檔改寫成可以交給別人的樣子：訂戶識別碼、位址、主機名、PLMN 與 cell 識別碼換成同長度的 keyed 假名；校驗和重算；輸出會重新解析一次，任何原值仍看得見就拒絕。壓縮的 body 無法原地改寫，除非給 --blank-opaque-bodies 否則拒絕。',
    'Capture to anonymize (pcap; pcapng is converted with editcap)':
        '要脫敏的擷取檔（pcap；pcapng 會用 editcap 轉換）',
    'Where to write the anonymized capture':
        '脫敏後的擷取檔要寫到哪裡',
    'Pseudonym key (hex, 16+ bytes). The same key maps the same values the same way across captures. Generated and printed once when omitted; never written to disk.':
        '假名金鑰（十六進位，至少 16 位元組）。同一把 key 跨檔把同一個值對到同一個假值。省略時自動產生並只印一次；永不落檔。',
    'Zero the bytes of HTTP/2 bodies that are compressed (gzip/deflate) instead of refusing. The messages stay, their bodies become empty.':
        '把壓縮（gzip／deflate）的 HTTP/2 body 位元組歸零而不是拒絕。訊息還在，body 變成空的。',
    'PATH':
        '路徑',
    'Write the JSON report here instead of stdout':
        '把 JSON 報告寫到這裡而不是 stdout',
    'Force a port to decode as a protocol, e.g. tcp.port==5062,sip. A payload nobody decodes is a payload nobody rewrites. Repeatable.':
        '強制某個埠解成某個協定，例如 tcp.port==5062,sip。沒有人解的載荷就是沒有人改的載荷。可重複。',
    'A tshark preference passed as -o, verbatim. Repeatable.':
        '原樣以 -o 傳給 tshark 的偏好設定。可重複。',
    '--key must be at least 16 bytes (32 hex digits).':
        '--key 至少要 16 位元組（32 個十六進位數字）。',
    '--key must be hexadecimal.':
        '--key 必須是十六進位。',
    'Key (shown once, keep it to anonymize related captures consistently): {key}':
        '金鑰（只顯示這一次；留著它，相關的擷取檔才能脫敏得一致）：{key}',
    '{n} flow segment(s) were joined to their subscriber through an N2 tunnel that an SBI message reported or forwarded - an inference from the wire, not a key the segments share.':
        '{n} 段流程是靠 SBI 訊息轉述（回報或轉送）的 N2 隧道接回訂戶的 —— 這是從線路推論出來的，不是這些段落共用自己的鍵。',
    '{n} such join(s) were refused because they would have merged two different subscribers; those segments stay separate.':
        '另有 {n} 次這樣的接合被拒絕，因為它會把兩個不同的訂戶併在一起；那些段落維持分開。',
    '{n} flow(s) hold more than one SUPI that only an S-TMSI or a GTPv2-C sequence number ties together - neither is unique across MMEs or over time, so check whether each is really one subscriber.':
        '{n} 條流程帶著不只一個 SUPI，而且只靠 S-TMSI 或 GTPv2-C 序號接在一起 —— 這兩者跨 MME、跨時間都不保證唯一，請確認每一條是否真的是同一個訂戶。',
    '{n} flow segment(s) were joined to their subscriber because an SBI resource id literally contains a SUPI this capture shows elsewhere - the id is assigned by a network function in a format no specification fixes, so this is an inference.':
        '{n} 段流程是因為 SBI 資源 id 裡逐字夾著一個這份擷取檔別處出現過的 SUPI 而接回訂戶的 —— 那個 id 是網元自己配發的，格式沒有任何規範固定，所以這是推論。',
    'line 1: expected a top-level `applications:` list':
        '第 1 行：需要最上層的 `applications:` 清單',
    'line 1: the header must contain a `name` column (columns: name, kind, dpi)':
        '第 1 行：標頭必須有 `name` 欄（欄位：name、kind、dpi）',
    '{name} contains a control or non-ASCII byte':
        '{name} 含有控制字元或非 ASCII 位元組',
    'the extension must be .yaml, .yml or .csv':
        '副檔名必須是 .yaml、.yml 或 .csv',
    '{name} ({kind}) is provisioned but has no entry in the list':
        '{name}（{kind}）已被核心下發，但清單裡沒有這個名稱',
    '{name} is not in the list, but equals {entry} after: {how}':
        '{name} 不在清單裡，但經過「{how}」後與 {entry} 相同',
    '{name} is provisioned as {kind} but listed as {listed}':
        '{name} 以 {kind} 下發，但清單裡登記為 {listed}',
    '{name} is also named by a rejection ({codes})':
        '{name} 同時被拒絕類的發現指名（{codes}）',
    'Application mapping against {source} ({count} entries)':
        '應用對應檢查，對照 {source}（{count} 筆）',
    'no application identifier was provisioned in this capture':
        '這份擷取檔裡沒有下發任何應用識別碼',
    'entry {index} is not a mapping with name / kind / dpi':
        '第 {index} 筆不是含 name / kind / dpi 的對應',
    'line {line}: more values than header columns':
        '第 {line} 行：值的個數比標頭欄位多',
    'line {line}: `name` is missing or empty':
        '第 {line} 行：`name` 缺少或是空的',
    'line {line}: kind {kind!r} is not one of {kinds}':
        '第 {line} 行：kind {kind!r} 不是 {kinds} 其中之一',
    'line {line}: {name!r} as {kind} is already listed on line {first}':
        '第 {line} 行：{name!r}（{kind}）已經在第 {first} 行登記過了',
    'cannot read the file ({reason})':
        '讀不了這個檔案（{reason}）',
    '{name} ({kind}, line {line}) is in the list and was not seen in this capture':
        '{name}（{kind}，第 {line} 行）在清單裡，但這份擷取檔裡沒看到',
    'A4 {name} ({kind}, line {line}): not seen in this capture':
        'A4 {name}（{kind}，第 {line} 行）：這份擷取檔裡沒看到',
    'not valid YAML ({reason})':
        '不是有效的 YAML（{reason}）',
    'nearest entry {entry} ({how})':
        '最接近的條目 {entry}（{how}）',
    'DPI application: {dpi}':
        'DPI 應用：{dpi}',
    'Trace the policy chain: what the PCRF / PCF decided over Gx, Sd or N7, whether the PGW-U / UPF was told over Sx / N4, and where it stopped. Every verdict is a rule over decoded packets: no network access, no AI, the same output on any machine.':
        '追蹤策略鏈：PCRF / PCF 在 Gx、Sd 或 N7 上決定了什麼、PGW-U / UPF 有沒有在 Sx / N4 上被告知、卡在哪一跳。每一個判定都是對已解碼封包的規則，不連網、不用 AI，任何機器上輸出都一樣。',
    'write the result here (default: stdout)':
        '把結果寫到這裡（預設：stdout）',
    'Emit JSON instead of text. Same facts, stable field set; policy_version changes only on breaking changes.':
        '輸出 JSON 而不是文字。事實相同、欄位固定；policy_version 只在不相容變更時才改。',
    'Mark a hop slower than this many seconds. HOP is one of ccr-cca, rar-raa, tsr-tsa, n7, n4, decision-to-n4. There is no default: without it every latency is listed as a number and none is judged. Repeatable.':
        '把比這個秒數慢的一跳標出來。HOP 是 ccr-cca、rar-raa、tsr-tsa、n7、n4、decision-to-n4 其中之一。沒有預設值：不給的話每一個延遲只列數字，不做判斷。可重複。',
    'A YAML or CSV list of the application names your DPI defines (columns: name, kind, dpi). Every name the core provisions in the capture is compared with it. Read locally; no vendor format is assumed.':
        'YAML 或 CSV 清單，列出你的 DPI 定義的應用名稱（欄位：name、kind、dpi）。擷取檔裡核心下發的每個名稱都會與它比對。只在本機讀取，不假設任何廠商格式。',
    '--threshold takes HOP=SECONDS where HOP is one of {names}; got {item!r}.':
        '--threshold 的格式是 HOP=SECONDS，HOP 必須是 {names} 其中之一；收到 {item!r}。',
    '--threshold {hop}: {value!r} is not a number of seconds.':
        '--threshold {hop}：{value!r} 不是秒數。',
    'no policy session shares its UE address and APN':
        '沒有任何策略 session 與它共用 UE 位址和 APN',
    'UE address and APN':
        'UE 位址與 APN',
    'UE address (APN not stated on both sides)':
        'UE 位址（兩邊沒有都寫 APN）',
    'enforcement is not programmed over N4 on this interface':
        '這個介面的執行不是透過 N4 設定的',
    'the capture starts after this session did; rules installed before it are not visible':
        '擷取檔是在這個 session 開始之後才開始的；在那之前裝的規則看不到',
    'no PFCP session in the capture':
        '擷取檔裡沒有 PFCP session',
    'same subscriber flow':
        '同一條訂戶流程',
    'the policy session states no UE address':
        '這個策略 session 沒有寫 UE 位址',
    'no answer in the capture':
        '擷取檔裡沒有回應',
    'Rejected on {hop}: {cause}':
        '在 {hop} 被拒絕：{cause}',
    'installed in {message}':
        '在 {message} 裡安裝',
    'removed in {message}':
        '在 {message} 裡移除',
    '{evidence} in {message}':
        '{message} 裡的 {evidence}',
    'ambiguous with other PFCP sessions for {id}':
        '與 {id} 的其他 PFCP session 分不開',
    'enforcement not visible: {reason}':
        '執行端看不到：{reason}',
    'rule {rule}: rule-level enforcement not visible on the wire':
        '規則 {rule}：規則層級的執行在線路上看不到',
    '{iface} is not programmed over N4':
        '{iface} 不是透過 N4 設定的',
    '{count} PFCP sessions share this subscriber flow':
        '{count} 個 PFCP session 共用這條訂戶流程',
    'no PFCP session with UE address {ip} open at the same time':
        '沒有同時開著、UE 位址為 {ip} 的 PFCP session',
    '{count} PFCP sessions share UE address {ip} and APN at the same time':
        '同一時間有 {count} 個 PFCP session 共用 UE 位址 {ip} 與 APN',
    'Remove of rule {rule}, which this session never installed':
        '移除規則 {rule}，但這個 session 從沒安裝過它',
    'Install of rule {rule} again with exactly the content already installed':
        '再次安裝規則 {rule}，內容與已安裝的完全相同',
    'Decided and acknowledged in {message}, but the PFCP session shows no Establishment or Modification after it: {rules}':
        '在 {message} 裡決定並獲得確認，但 PFCP session 在那之後沒有 Establishment 或 Modification：{rules}',
    'Rule {rule} was removed in {message} but the PFCP Modification that followed does not deactivate it':
        '規則 {rule} 在 {message} 裡被移除，但接著的 PFCP Modification 沒有停用它',
    '{id}: not paired with any Gx / N7 session ({why})':
        '{id}：沒有與任何 Gx / N7 session 配對（{why}）',
    'the answer to {message} may be in HTTP/2 headers that could not be decoded':
        '{message} 的回應可能在解不出來的 HTTP/2 標頭裡',
    'No answer in the capture to {message}':
        '擷取檔裡沒有 {message} 的回應',
    'Rule {rule} reported {status}{failure}':
        '規則 {rule} 被回報為 {status}{failure}',
    '{source} {a} on {hop} is {b} on N4 ({how})':
        '{source} {a}（{hop}）在 N4 上是 {b}（{how}）',
    'Not visible in this capture:':
        '這份擷取檔裡看不到：',
    'Policy chain: {name}':
        '策略鏈：{name}',
    '{policy} policy sessions, {n4} PFCP sessions; findings: {findings}':
        '{policy} 個策略 session、{n4} 個 PFCP session；發現：{findings}',
    'none':
        '無',
    'hops:':
        '各跳：',
    'rules:':
        '規則：',
    'not paired':
        '未配對',
    'rule-level enforcement not visible on the wire':
        '規則層級的執行在線路上看不到',
    'enforcement: {id} (paired by {evidence})':
        '執行端：{id}（依 {evidence} 配對）',
    'not visible: {what}':
        '看不到：{what}',
    'paired with {id}':
        '與 {id} 配對',
    'enforcement: ambiguous - {ids} ({reason})':
        '執行端：分不開 - {ids}（{reason}）',
    'enforcement: not visible ({reason})':
        '執行端：看不到（{reason}）',
    '  SLOW (> {limit} s)':
        '  偏慢（> {limit} 秒）',
    'on N4 via {via}':
        '在 N4 上靠 {via}',
    'trailing NUL removed':
        '去掉結尾的 NUL',
    'surrounding whitespace trimmed':
        '去掉前後空白',
    'case folded':
        '不分大小寫',
    'separators - _ . unified':
        '把 - _ . 視為同一種分隔符',
    'never pushed to N4 (C1)':
        '從未推到 N4（C1）',
    'not paired with a PFCP session':
        '沒有配到 PFCP 會話',
    'no accepted decision to push':
        '沒有已被接受的決策需要推送',
    'no Gx / N7 session is paired with this PFCP session':
        '沒有任何 Gx／N7 會話與這個 PFCP 會話配對',
    'This capture has no policy session {id}.':
        '這份擷取檔沒有政策會話 {id}。',
    'The list was not accepted:':
        '這份清單沒有被接受：',
}
