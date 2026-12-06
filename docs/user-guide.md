# TelcoLadder User Guide — Reading Real Captures

> For people bringing **captures from real networks**. The README describes
> the product; this guide covers operation and — just as important — what
> the tool **cannot decode yet**, so you find out here rather than on site.

> The tool's output is English by default. Traditional Chinese is available
> with `--lang zh_TW`, `export TELCOLADDER_LANG=zh_TW`, or the EN/中文
> switch in the browser's top bar. **The system locale is deliberately
> ignored** — the same command must print the same words on any two
> machines, because output gets pasted into tickets.

---

## 0. The red line before you start (one minute)

**Packets from company or customer networks never enter version control.**

- Working captures go in **`local/`** (the whole directory is in
  `.gitignore`) or anywhere outside the repo (on Windows, e.g.
  `C:\captures\` — keeping them apart from the repo is safest).
- `.gitignore` blocks all `*.pcap` / `*.pcapng` / `*.cap` by default,
  whitelisting only `tests/fixtures/` — even a stray `git add -A` cannot
  add them. But do not rely on it; make `local/` the habit.
- Analysis is 100% local: no network calls. The web interface is fenced by
  `Content-Security-Policy: default-src 'none'` — not self-discipline,
  browser-enforced. Your packets never leave the machine.
- Files uploaded in web mode live in the system temp directory (mode
  0600), **retained until you press Release or the idle timeout fires**
  (default 15 minutes) — per-packet drill-down re-reads the same file
  across requests, so "delete right after analysis" is impossible there.
  **For large files use paste-a-path** — zero copies, nothing lands on
  disk.

---

## 1. Pre-flight: see what your capture actually contains

TelcoLadder decodes the **5G SA core, the 4G/EPC control plane and IMS
signalling** (the table below is the exact list). Real captures are
usually mixed; spend 10 seconds confirming the contents rather than
staring at "no 5G signalling found":

```bash
tshark -r your.pcap -q -z io,phs 2>/dev/null | head -40
```

> Since 2026-08-18 **the tool does this itself** — after analysis it
> reports how many frames it decoded and what the rest look like. This
> section stays because **looking before you start** beats explaining
> after.

Check the protocol tree for these names:

| You see in the capture | Can TelcoLadder decode it |
|---|---|
| `ngap` (SCTP 38412) | ✅ full support — N2 signalling, cause highlighting, spec clauses |
| `nas-5gs` | ✅ cleartext fully; **ciphered after Security Mode Command — shell visible, contents not** (the tool says so; §5) |
| `http2` (SBI) | ⚠ cleartext h2c decodes (SUPI correlation, SCP relay detection included); **TLS-encrypted does not** — real networks mostly run TLS |
| `pfcp` (UDP 8805) | ✅ N4 session messages; causes catalogued (29 entries, oracle-pinned, no clause numbers) |
| `s1ap` / `nas-eps` / `gtpv2` | ✅ **4G/EPC control plane** (2026-08-24): S1AP carrying NAS-EPS, GTPv2-C on S11 and S5/S8; the IMSI joins S1-MME and S11 into one subscriber flow. All 236 causes catalogued, no clause numbers |
| `sgsap` | ✅ SGsAP on SGs, MME ↔ MSC/VLR (2026-09-12): combined-attach location updates, CS fallback paging, SMS over SGs, IMSI detach. Every message carries the IMSI, so it joins the subscriber's flow; roles come from the message type (Reset and Status, which either side may send, get none). Its own *SGs (CSFB/SMS)* tab, and the *Access & Mobility (S1-MME)* tab shows it too. No cause table yet |
| `megaco` | ✅ H.248/MEGACO between a media gateway controller and its gateway (Add/Modify/Subtract/Notify and replies; Error descriptors as catalogued failures). Joins the SIP call through the SDP media endpoint; ends labelled `MGC`/`MGW`, no reference point claimed |
| `sip` / `diameter` | ✅ SIP (Gm; keyed on `From`, never `To`) and Diameter (S6a/S6d, Cx/Dx, Gx, Rx, Sh, S6b, SWx with roles and causes; other applications decode with their Application-Id but get no role inference — §7). One number's Diameter joins into one flow through the MSISDN the wire states in international form (Sh `MSISDN`, Cx `Public-Identity`, Rf/Gy E.164 `Subscription-Id`); local forms are never completed with a country code. The charging ID (ICID) is shown but never joins flows — it belongs to caller and callee at once. Raw exports with no IP layer (link type USER 0) are detected and mapped, §8 |
| `dns` (ENUM only) | ✅ ENUM NAPTR lookups under `e164.arpa` (2026-09-13): the query name is the number written backwards, so the lookup joins the flow of that number's HSS and charging messages. NXDOMAIN is a routing answer, not a failure. Other DNS is not collected. Its own *ENUM (DNS)* tab |
| `gtp` (user plane) | ✅ **N3 tunnel attribution** (2026-08-21) — G-PDUs join subscriber flows by (destination, TEID), QFI is read. **No usage KPIs yet**: no throughput, no sequence gaps, no Echo RTT; every G-PDU is one row, so pair large files with `--since/--until` |

`tshark` is **not on the default PATH** on either major platform
(TelcoLadder finds it itself, but for the manual pre-flight you need the
full path):

- **Windows**: `"C:\Program Files\Wireshark\tshark.exe"`
- macOS: `/Applications/Wireshark.app/Contents/MacOS/tshark`

---

## 2. Installation and environment check

**Windows and macOS/Linux are both CI-verified platforms.** Every push runs
the full suite on Ubuntu with three Python versions plus macOS and Windows on
3.13 — regressions on any platform surface immediately. The suite's size is
not quoted here because a number in prose goes stale the week after it is
written; the CI badge on the README is live.

### Windows (first install)

PowerShell:

```powershell
winget install WiresharkFoundation.Wireshark
winget install Python.Python.3.12          # skip if you have 3.11+

git clone https://github.com/gollumw/TelcoLadder.git
cd TelcoLadder
py -m venv .venv
.venv\Scripts\pip install -e .
.venv\Scripts\telcoladder check
```

Afterwards: `.venv\Scripts\Activate.ps1` then `telcoladder`, or call
`.venv\Scripts\telcoladder` directly. Three Windows-specific items,
already handled — nothing to do:

- The Wireshark installer **leaves "Add to PATH" unchecked by default —
  leave it**; TelcoLadder searches `Program Files` itself (only a
  non-standard location needs
  `setx TELCOLADDER_TSHARK "D:\...\tshark.exe"`).
- Console encoding (cp950) → output is pinned to UTF-8; `>` redirection
  does not crash.
- Quotes from Explorer's "Copy as path" pasted into the web page → eaten
  automatically.

### macOS (first install)

```bash
brew install --cask wireshark          # skip if Wireshark.app exists

git clone https://github.com/gollumw/TelcoLadder.git
cd TelcoLadder
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/telcoladder check
```

Afterwards: `source .venv/bin/activate` then `telcoladder`, or call
`.venv/bin/telcoladder` directly.

There is **no need** to put tshark on the PATH — the Homebrew cask does
not, and TelcoLadder searches `/Applications/Wireshark.app` itself (only
a non-standard location needs `export TELCOLADDER_TSHARK=/path/to/tshark`).

On both platforms: `✓ tshark` and `✓ dissector` means ready. When tshark
is missing, the error message itself is the installation instruction.

---

## 3. Three ways to use it

### 3a. The browser (recommended starting point)

```bash
telcoladder serve
```

Open <http://localhost:3005>, **drag pcaps in** (several at once is
fine), or **paste a path** (use this for large files — zero copies,
starts immediately). Analysis is synchronous — a large file looks stuck
while it runs.

Drop several and you get a **batch table**: one row per file with its
verdict light, subscribers, failure messages, failed procedures,
unanswered requests and undecoded frames, so you can see which two of
twenty need looking at. Click a row to open that capture.

**Files in a batch are analysed separately and never merged.** Merging
would put two networks' connection-scoped identifiers (NGAP UE IDs,
TEIDs, SEIDs) into one number space — every base station allocates them
from 1 — so two unrelated subscribers would fuse into one flow, with a
ladder that still draws perfectly. Correlation therefore never crosses a
file: a subscriber appearing in two captures is two rows, not one. If
your files really are one capture split by a ring buffer, merge them
yourself first with `mergecap` and open the result.

They upload one at a time, each analysed before the next starts, so
twenty files do not become twenty concurrent tshark runs. The batch page
has a **Release all uploaded copies** button — worth using when the
captures are someone else's data, rather than waiting out the idle
timeout.

The page opens on an **Overview**: the worst traffic light among the
subscribers (red / amber / green — the same lights as the session table
in §10, no score, no weighting), what the capture *cannot* show (ciphered
NAS, undecoded frames, an N2-only file), the counts of failed procedures,
unanswered requests and retransmissions, and one card per failure cause
carrying the 3GPP citation, the plain-language explanation and the
common field root causes from the cause table — with one-click jumps
into that subscriber's ladder or the packet itself. The **Call Flow
Ladder** is the second layer (one subscriber, one procedure at a time;
the "Anomalies & stalls only" switch keeps just failed messages and gaps
over 1 s). **Data Mining** is the third: the full Wireshark-style
packet list.

That third layer is the full interface: a complete packet list (not just
signalling, Wireshark-native columns), real tshark display filters,
click a row for the full protocol decode tree and raw bytes, the
subscriber/identity pane (searchable by trailing IMSI digits; one click
narrows the list to that person), the call-flow ladder (lanes grow and
shrink with the actual NEs; Domain switching), the PDU-session
correlation matrix (**every cell carries provenance**: which message,
which frame), and Wireshark-style Decode As. When an identity search
finds nothing it states the **reason** — "not in this capture", "the
SUCI is ECIES-protected so it is unobtainable in principle", and "needs
a not-yet-implemented adapter" are three different things.

Uploaded files auto-release after 15 idle minutes (`--idle-ttl`
adjusts); to keep any file from landing on disk at all, use
`--no-viewer` — the CLI is then the only path.

The server binds 127.0.0.1 only. Binding another address (`--host`) is
refused unless you also pass `--token` (or set `TELCOLADDER_TOKEN`);
with a token every request must carry it, and **opening by path is
disabled** — on a network, handing arbitrary paths to tshark is remote
file reading, so only uploads are accepted.

### 3b. Produce Mermaid (paste to GitHub / commit)

```bash
telcoladder analyze your.pcap -o flow.mmd     # or omit -o to print to the terminal
```

Pasted into GitHub markdown, it renders as the diagram. Quick preview:
<https://mermaid.live>.

> **`--html` retired on 2026-08-21.** It drew its own SVG in Python, so
> every layout rule — lane order, colour grouping, slow-gap thresholds —
> existed twice: once there, once in the browser interface. Two
> implementations of one judgement inevitably drift, and drift **raises
> no error**. Presentation now has one surface (the browser); file
> deliverables are `.mmd` and the summary below — both plain text with
> no layout logic to drift.

> **Failures on the ladder show three layers** (since 2026-08-23):
> provenance (name, number, spec, clause), plain language (what actually
> happened), and the most common field root causes. Click any red arrow
> and they appear under the event detail on the right. Before this, only
> provenance showed — the backend sent a fallback chain, and provenance
> always has a value, so the plain language never reached the browser
> (the CLI always printed it).

### 3c. For AI agents or tickets: the one-page summary and MCP (since 2026-08-23)

```bash
telcoladder summarize your.pcap                    # Markdown, to the terminal
telcoladder summarize your.pcap -o summary.md      # to a file
telcoladder summarize your.pcap --json             # the same facts as JSON
```

One page, in order: what the file contains (frames decoded, messages,
flows), **what the tool cannot see** (ciphered NAS, ECIES SUCIs,
undecoded frames and their ports, whether `--decode-as` can recover
them, the narrowing you applied, auto-adjusted decoding), network
elements and roles, each subscriber and their PDU sessions, each
procedure's outcome and duration, and every failure with its 3GPP cause
provenance (table, number, spec name, clause — all looked up, none
generated).

**The "what cannot be seen" section is always present and always
precedes the conclusions**: without it, a model (or person) reading the
summary tells a whole story from half a diagram. Unobserved fields are
`null` — not 0, not estimates. Two runs on one file are byte-identical —
diffable, committable.

To let agents (Claude Code, Cursor, …) mount it as a tool:

```bash
claude mcp add telcoladder -- telcoladder mcp
```

Four tools: `summarize_capture` (call this first), `list_subscribers`,
`get_subscriber_callflow` (the **same event stream** as the browser
ladder), `diagnose_failures`. stdio only — the agent spawns the process
locally, nothing listens on the network; it runs tshark on paths you
supply, which is why there is deliberately no HTTP version. Analyses are
cached in memory per file — no copies, nothing lands on disk.

**Large files.** Dissection time is linear in file size, and on a large
capture it runs beyond most MCP clients' default timeouts.
When the client supplies a `progressToken`, the server sends a progress
notification every two seconds (the spec says receiving progress should
reset the timeout), so the agent side remains ask-once-get-one-answer.
Heartbeats report elapsed seconds, never percentages — analysis runs one
to three passes and frame counts regress; inventing a denominator is
lying.

All four tools also accept `since` / `until` / `filter` so agents can
shrink their own work; **whatever was narrowed always appears in the
"what cannot be seen" section** — an answer never quietly describes only
a part. **`--subscriber` is deliberately not offered**: it excludes the
whole N2 interface, a trade-off an agent must not make implicitly (for
one subscriber, use `get_subscriber_callflow`).

**Before picking a time window, read `duration_s`, not
`signalling_span_s`.** The former is the file's length, the latter how
long the decoded messages span — they can differ by three orders of
magnitude (`ki-mismatch`: 13.632 s vs 0.019 s, signalling at second 8).
The summary prints both precisely so nobody picks an empty window.

Two stated gaps: the summary lists only identifiers adapters actually
extract — no 5G-GUTI/TMSI column, because nothing reads them yet; and
cause explanations were Chinese-only until the bilingual tables landed
(spec names and clauses were always language-neutral).

---

### SMF-side captures with no NGAP

A trace taken at the SMF has SBI, PFCP and GTP-U but no N2, and the only
thing that ties a PFCP session to a subscriber is the GTP-U tunnel
endpoint the two sides share. Without NGAP that bridge has nothing to
stand on, and the User Plane stays empty for everyone.

It works anyway, because the same two facts travel inside SBI: the
`PDUSessionResourceSetupRequestTransfer` is the second part of a
`multipart/related` body, and it carries the TEID and the transport
address in the same fields N2 uses. Those become the same key, so the N4
session joins its subscriber with no NGAP in the file at all.

**One half is still missing.** The gNB's downlink endpoint travels in a
frame that carries nothing else, and the tool emits no message for it, so
downlink GTP-U in an SMF-only capture stays unattributed. Uplink joins.

---

### Signalling that belongs to nobody

Some flows have no subscriber to hang on. Diameter's `CER`/`CEA` and
`DWR`/`DWA` carry neither a Session-Id nor a User-Name by RFC 6733 —
they are node-to-node business, sent before any user data — and a
capture can also hold sessions this tool simply cannot tie to anyone.

The session drawer lists them as **one row**, labelled as not a
subscriber, and that row opens in the ladder like any other. Its lanes
are the peers (`MME`, `HSS`, or an Origin-Host when the role cannot be
inferred). "Only this session" narrows the packet list to it.

This matters on a DRA, where most of what you look at is exactly this
traffic: peers coming up, watchdogs, and answers that never reach a
subscriber.

---

## 4. Two views: when to use which

**The default is the wire view**: one frame per row, carrier and payload
stacked (`DownlinkNASTransport ▸ Authentication request`). A whole
registration scans in one screen — the density daily packet readers
want.

```bash
telcoladder analyze your.pcap --flow    # flow view
```

**`--flow` is the flow view**: one message per row, NAS drawn
semantically at UE↔AMF. Looser, but the procedure's shape is readable —
for whoever wants to understand the flow (or present it).

Both views' time columns carry **absolute seconds** (for jumping back to
Wireshark — the `#N` on an arrow is the frame number;
`frame.number==N` goes straight there) and **inter-row Δ intervals**.
**The interval is the diagnostic**: signalling rhythm is
millisecond-scale, and a second-scale gap (auto-coloured) almost always
means a timer waiting — usually the fault line itself.

---

### When the order of two causes is the answer

A single cause number often answers nothing. `ki-mismatch` ends with
`#111 Protocol error, unspecified` — the least informative code there is.
But `#21 Synch failure` **followed by** `#111` is almost always a Ki or
OPc mismatch, while `#21` followed by success is a routine
resynchronisation. Same number, opposite conclusions.

The cause tables carry these ordered rules (`sequences:` beside
`causes:`). When a run of consecutive failures inside one procedure
matches one, the summary, the xDR and the overview all state what it
means and cite the frames it was seen in.

**No clause is printed with it, and the loader refuses a rule that
carries one.** No specification says what an ordered pair means — that is
field experience, written by a person, and a citation would be invented.

---

### Scenarios, not protocols (2026-09-12)

A procedure is named after **what the subscriber was doing**, never after the
protocol that carried it:

- **A Diameter exchange inside a scenario's window belongs to that scenario.**
  The ULR/AIR of an attach, the CLR of an idle move — they are part of that
  attach or that move, and their outcome is part of it too: an HSS answer of
  "unknown user" makes *that attach* a failure, even though every NAS and S1AP
  message in the window looks fine.
- **A Diameter exchange inside no window stands on its own** as an
  HSS-initiated scenario — `hss-cancel-location`, `hss-insert-subscriber-data`
  and so on — **in the generation its interface belongs to**: S6a/S6d and Gx are
  4G, Cx/Dx and Sh are IMS. The Application-Id on the wire decides that, not the
  command name. A capture that contains only Diameter is
  therefore all HSS-initiated scenarios, which is the honest reading: it shows
  no scenario at all. There is no longer a separate "Diameter" generation in
  the grouping. (The ladder's Diameter *tab* is unchanged; that is about which
  interface a message rode, not about what the subscriber was doing.)
- **4G scenarios**: a service request is marked *network-triggered* when a
  Downlink Data Notification or a Paging started it — the first fork when
  someone asks why the UE woke up — and dedicated bearer setup, modification
  and release are named as such rather than left as loose messages.
- **A handover that ends in a Relocation Cancel or HandoverCancel is
  `cancelled`**, the fifth outcome. It is not counted as a failure: someone
  called it off, the network did not break. On the same MME trace six handovers
  changed from "failed" to "cancelled".

### Behavior capsules, slowness and what led to a failure (2026-09-16)

Each radio connection chip now reads as a capsule:
**[lamp] #n · intent · result or cause · time**. The lamp is red when any
behavior in the connection failed, amber when one was slow, incomplete or
cancelled, green otherwise. The intent is the first behavior's —
*initial registration*, *paged service request*, *inter-system handover (N26)*,
*inter-MME handover (S10)*, *path switch (Xn/X2)*, *VoLTE call*, *EPS fallback*,
*CS fallback*, *IMS session* or *internet session*, *released by the RAN* or
*by the core*. **Failed & slow only** hides everything else in the panel.

**Slow** is judged in your browser against thresholds you set with the ⚙️
button on the ladder (defaults: handover 1.5 s, VoLTE post-dial delay 3.0 s,
registration 1.0 s). They are saved in this browser only; changing them
recolours the capsules without re-reading the capture. A handover is measured
as preparation plus execution, a call by its post-dial delay (INVITE to the
first 180/183), a registration by its duration — and only when it succeeded,
because a failed registration's duration is usually a timer waiting.

Select a failed or slow behavior and the inspector shows two cards:

- **Latency breakdown** — the milestones that were measured: preparation and
  execution for a handover; post-dial delay, time to answer and a Cx
  Multimedia-Auth round trip inside the call; registration time.
- **What led to this failure** — the request that opened the segment, the last
  message a core function sent before the first failure, the first failure and
  the final one. Click a step to jump the ladder there, or **Rewind to the
  start**. This is the order of messages within one segment, not proven
  causation: a capture shows timing, not why a network function decided.

S10 inter-MME handover, the Xn/X2 path switch, CS fallback and the Cx delay are
written from message names and tested only on synthetic messages — no capture
in this repository contains them.

### One radio connection at a time (2026-09-16)

**By radio connection** is a third way to group the procedure panel. Each chip
is one connection: from the InitialUEMessage the base station sent to the
release completion after it (`UEContextReleaseResponse` on NGAP,
`UEContextReleaseComplete` on S1AP). The chip lists the procedures that start
inside it — for example *#1 · Registration, PDU session establishment · 53 msgs* —
and selecting it shows only that connection's messages, core-side SBI included.

A connection whose release is not in the capture stops just before the next
InitialUEMessage and is marked *no release seen*. Messages between two
connections, such as the Paging and the SMF notification that start the next
one, belong to neither.

The side of a segment now also reads the NAS request it opens with: a request
only a UE can send (registration, service, PDU session establishment,
modification or release, attach, TAU, PDN connectivity …) is radio side even
when the core relays it. A deregistration says its direction in its name; a 4G
Detach request is radio side when the base station carries it up and core when
the MME sends it down.

### Who started it, and only that conversation (2026-09-15)

The procedure panel on the ladder has two ways to group segments:
**By scenario** (registration, handover, session …) and **By who started it**:

- **Radio side (UE, base station)** — the first message came from the UE or a
  gNB/eNB: a registration, a PDU session or TAU request, a UE-started service
  request, a gNB's HandoverRequired, a release the base station asked for.
- **Core network** — anything else: Paging or a Downlink Data Notification, a
  release command, bearer setup, Diameter, a call leg the core sends to the UE.
- A segment whose first sender has no role is listed as not identified; it is
  not guessed.

Selecting a segment shows **only that segment's own messages** — from its
first request to its completion — not everything that happened in the same
frames. When other messages from the same subscriber fall inside that time, the
panel says how many and offers to show them dimmed.

### Lane order (2026-09-15)

Lanes run from the radio side on the left to IMS on the right, and a network
function that is not in the capture is not drawn:

- **Radio side**: UE, gNB, eNB.
- **5G core**: AMF, SMF, then AUSF, UDM, UDR, PCF, BSF, NSSF, NRF, SCP, CHF,
  SMSF, NEF — the user plane, UPF, last.
- **4G core**: MME, DRA, SLF, HSS, AAA, SGW, PGW, PCEF, PCRF — then MSC/VLR.
  There is one HSS lane; IMS Cx and Sh exchanges are drawn to it as well.
- **IMS**: P-CSCF (with the AF), I-CSCF, S-CSCF, ENUM, AS, MGC, MGW.

The same order is used by the CLI, Mermaid and the summary.

### One lane per network function (2026-09-15)

A core network function seen on several addresses — an AMF pool, an MME or
SMF with separate interfaces — is drawn as **one lane** in the browser, named
`AMF ×11`. Click the lane name to show each address as its own lane, click any
of them to fold it back, or use **Expand all network functions**. A message
between two addresses of the same function is drawn as a loop on that lane,
with both addresses on hover.

UEs and base stations are never folded: a call's caller and callee, and a
handover's source and target gNB, stay on separate lanes. Folding changes only
where arrows are drawn — the order of messages never changes — and the CLI,
Mermaid and xDR output keep one lane per host.

### Reading a capture at a glance (2026-09-14)

- **Tabs**: Overview · Packets · Call Flows · Calls (VoLTE/VoWiFi) · Diameter.
  A capture with only Diameter opens on **Diameter**; a capture with no SIP
  keeps the Calls tab visible but disabled, with the reason on hover.
- **Scenario breakdown** (Overview): one row per kind of procedure with its
  total, succeeded, failed and other outcomes, and the most common cause as the
  engine states it. Rows with failures come first; "Open the first failure"
  jumps to that subscriber's ladder at that segment. The rows add up to the
  procedure count above them.
- **Segment chips** show the DNN/APN when the segment carries exactly one, and
  a failed segment's cause directly on the chip. In an expanded group the
  failed segments come first.
- **Copy Mermaid** on the ladder copies the same text as
  `telcoladder analyze -o flow.mmd` for that subscriber - it is produced by the
  same renderer on the server, not redrawn in the browser. **Export SVG**
  downloads the ladder as drawn, with its colours written into the file.
- **Failure messages only** (Packets) applies a filter of the exact frames on
  the Overview's failure cards. Protocol buttons stay supplied by the capture
  itself - a fixed list would show buttons for protocols the file does not have.

### Who made a call, who only registered (2026-09-14)

The Overview's **Discovered Sessions** drawer groups subscribers into four:

| Group | What puts a subscriber there |
|---|---|
| Voice calls (VoLTE / VoWiFi) | one of its flows is a leg of a call, or its number is a call's caller or callee (international form) |
| IMS registration and lookups | no call, but IMS procedures (SIP registration, Cx/Sh) or SIP messages |
| General sessions (4G/5G) | everything else with a subscriber identity: attach, PDN/PDU, mobility |
| Unattributed | messages with no subscriber identity to join on |

A call card lists every call that subscriber took part in: caller → callee,
start and end time, final status and cause; failed or incomplete calls come
first, in red. **Times are UTC**, so the same capture shows the same instant on
any machine. The Calls page has the same Start and End columns and lists
problem calls first.

**VoLTE, VoNR and VoWiFi come only from the wire**: the access type in
`P-Access-Network-Info`. A subscriber is tagged from the requests it sent
itself; a call's callee from the responses to its INVITE. When the SIP carries
no such header the drawer says so - nothing is inferred from GTP RAT types or
ePDG addresses.

### Calls (SIP) are procedures too

Since 2026-09-06 a SIP dialog is one procedure: `sip-call` for an INVITE
dialog, `sip-register` for a registration, `sip-<method>` otherwise. A call
carries its own fields — `ring_s` (INVITE → first 180/183), `answer_s`
(INVITE → 200 OK), `talk_s` (200 OK → BYE), `released_by` (caller or callee,
from the BYE's tag), `release_cause` (the `Reason` header, Q.850 or SIP, or
the final response) and `final_status`.

A call has **four** outcomes. Besides success / failure / incomplete there is
**`ended-by-user`**: the callee was busy (486), declined (603), was not
reachable (480), or the caller cancelled (487). The network delivered the
call; a party ended it. Those are not red — the classification lives in the
cause table (`outcome: user` in `sip_status.yaml` and `q850.yaml`), not in
code, and the Overview counts them separately.

H.248 (MEGACO) between a media gateway controller and its gateway is on
the ladder too, under the *Media control (H.248)* tab: Add / Modify /
Subtract / Notify with their replies, an Error descriptor as a catalogued
failure. The gateway's media address and port from the Add reply are the
same pair the SIP SDP carries, so the H.248 leg joins the call it belongs
to. The two ends are labelled `MGC` / `MGW` — H.248 alone cannot tell Iq
(P-CSCF↔IMS-AGW) from Mn (MGCF↔IM-MGW) from Mp (MRFC↔MRFP), so no
reference point is claimed.

At a core capture point one SIP message is seen on every leg it crosses
(UE→P-CSCF→S-CSCF→AS→…). The procedure's `messages` counts every
observation; `failures` counts each failure once — the same rule as the
Diameter End-to-End Id.


#### One call, several legs, and the full end-to-end ladder (2026-09-13)

An application server acting as a B2BUA starts a new SIP dialog, with a new Call-ID, for each side
of the call it relays. Those dialogs are the **legs** of one call. The *Calls* view merges legs
that carry the same charging ID (`icid-value` in `P-Charging-Vector`) **and** overlap in time.
The time check matters because some servers reuse an ICID. A call with no ICID stays one row per
dialog, as before.

A call's ladder opens with **SIP only**, which is the same message count as its row in the table.
**Full end-to-end** adds the other signalling for that call, and only where the wire gives a
reason to:

| Protocol | Joined to the call when |
|---|---|
| H.248 | its media endpoint is one the call's SDP names, or it shares an H.248 context or transaction with one that does |
| Rf (charging) | its `IMS-Charging-Identifier` is the call's ICID; answers follow by Session-Id |
| Sh / Cx / ENUM | its flow carries the caller's or callee's **international** number, **and** the message falls inside the call's time span |

Diameter seen during the call that carries no subscriber identity at all is **counted, not
attached**. Typically these are answers whose requests are not in the capture, because the capture
point did not see those TCP bytes. The view lists their frame numbers. Other numbers' lookups in the
same seconds stay out.

A Cx answer that carries only an IMSI-derived identity cannot be matched to any number in the call,
so it is neither attached nor counted as unattributed. `tests/fixtures/volte-e2e-call/` exercises
each rule with a negative control beside it: another number's lookups, another ICID, a lookup after
the call ended, and an answer whose request was not captured (`tests/test_volte_e2e_call.py`).

#### Which end is the UE (2026-09-13)

Lanes are labelled `UE` and `P-CSCF` from three kinds of evidence, strongest first:

1. **Security agreement headers.** `Security-Client` and `Security-Verify` are sent only by a UE,
   and `Security-Server` only by a P-CSCF.
2. **IPsec fan-out.** SIP carried inside ESP runs between a UE and its P-CSCF. The address with
   protected signalling to two or more peers is the P-CSCF, and each of its peers is a UE.
3. **`Contact`, as a fallback.** It is used only when fan-out decides nothing, for example a capture
   with a single UE and no registration. The sender counts as the UE only when `Contact` carries its
   own address together with a subscriber identity: an IMSI-derived user part or `+sip.instance`.

A B2BUA, whether an application server or an SBG acting as P-CSCF, writes its **own** address in
`Contact` when it opens a leg. The old rule therefore labelled core nodes as UE, and on a call
through a B2BUA it swapped the P-CSCF and the callee.

#### One lane per host, and naming hosts yourself (2026-09-13)

Roles are decided per address **and port**: one address can play different elements on different
ports. Lanes, however, are drawn **one per host**:

- **All roles of one address share one lane**, named after all of them in call-flow order. A P-CSCF
  that also controls H.248 is one `P-CSCF / MGC` lane. Its ports without a role join that lane too.
- **Different hosts never share a lane.** When two addresses get the same automatic name, each lane
  gets its address appended: `UE (192.0.2.10)` and `UE (192.0.2.20)` for caller and callee, or
  `eNB (…)` for two base stations.
- **Lane names are display only.** Reference points, IPsec ownership and ordering still use the
  roles.

A capture cannot tell that two addresses are one box. An SBG's access and core sides are the usual
example. You can say so with a node map, a JSON object of address to node name:

```json
{"192.0.2.1": "SBG-01", "198.51.100.1": "SBG-01"}
```

Pass it with `--node-map PATH` to `analyze`, `summarize` or `serve`. Addresses mapped to the same
name are drawn as one lane, and the summary says a node map was used. **It is read only from the
path you give**: there is no default location, so the same capture draws the same way on any
machine. The file names real addresses of your network, so keep it out of version control.
## 5. Five things to know when interpreting

**1. Cause clauses are looked up, never AI-generated.** The
`3GPP TS 24.501 §9.11.3.2` on the diagram comes from a human-verified
static table. Unknown entries print `not in this tool's cause table
yet` — it prefers silence to guessing.

**2. Take "⚠ N more NAS messages are ciphered" seriously.** NAS after
Security Mode Command is network-ciphered — normal — but **a failure can
hide entirely inside**. In `tests/fixtures/unknown-dnn/` a nonexistent-DNN
rejection (cause #91) sits wholly in the ciphered section and the diagram
looks fine. When you see this warning and the symptoms disagree, check the
core-network logs.

**3. "No anomaly" is not "no failure".** The session table's lights
speak only to **visible** evidence: green is "nothing anomalous
observed", not "this person is fine". The real gatekeeper is at the top
of the screen — when the capture holds ciphered NAS or ECIES-protected
SUCIs, a banner **counts what cannot be read**, and its sole reason to
exist is stopping a clean procedure list from reading as "all clear".

**4. A bare IP is not a bug; it is honesty.** On contradictory or
insufficient evidence, TelcoLadder shows the IP instead of guessing an
NE name. The SCP in indirect-communication deployments is labelled
correctly (the protocol itself says where messages are going), but
nodes whose evidence all predates the capture start (NRF/NSSF) stay
blank — zero evidence, no guess.

**5. On non-standard ports the tool tries by itself — and you have the
last word.** tshark's heuristics vary by version, and HTTP/2 is entirely
unrecognisable when the capture starts after connection establishment.
TCP ports claimed by no dissector are automatically tried as HTTP/2
(§8); to specify or override:

```bash
telcoladder analyze your.pcap --decode-as tcp.port==8080,http2
```

Your rules apply after the automatic ones and override them. Common
deployments' SBI ports are built in (heuristic hints, not normative
values).

---

### Getting back to Wireshark

Every failure card and every failed procedure carries a **Wireshark
filter** button. It copies a `frame.number` filter covering exactly the
frames that row is about, so pasting it into Wireshark shows what the
page showed.

It is deliberately not an identifier filter such as
`ngap.RAN_UE_NGAP_ID == 1`. That compares one field on one message, while
this tool attributes at flow level, and those IDs are only unique inside
one connection and get recycled — so it would also select another
subscriber's packets, and miss the frames that carry none of those IDs.

Past 200 frames no filter is offered. A truncated filter looks perfectly
normal and nothing says which frames it dropped.

---

## 6. Quick troubleshooting

| Symptom | Cause and remedy |
|---|---|
| "no 5G signalling messages found" | the capture holds no NGAP/NAS/cleartext SBI/PFCP. Back to §1 pre-flight — usually 4G, IMS, or TLS |
| **The diagram is much shorter than expected, or only gNB↔AMF appears** | **read what the tool itself said first** — after analysis, stderr prints its adjustments (§8) and coverage ("N frames total, M decoded"). It distinguishes four cases: ① those protocols are not in the file (change the capture point) ② present but undecoded (**handled automatically**) ③ this is an NE trace (**handled automatically**, §8) ④ already decoding yet unreadable (**the capture started after connection establishment; parameters will not help — re-capture**) |
| SMF / UPF never appear | **first check whether the file is an NE trace (§8)** — the tool handles and states it. Otherwise, they can only appear via **N4 (PFCP, UDP 8805)** or **SBI**; the N2 interface never carries them — our own `5gc-e2e` fixture needed **three capture points merged** for the full picture |
| lanes are IPs, not NE names | §5-4 — insufficient evidence. Capturing earlier (including connection establishment) usually helps |
| two users appear mixed in one flow | should not happen — tests guard it. If you hit it, keep the capture (de-identified) and report |
| a large file looks stuck | synchronous analysis has no intermediate progress. **Slice a time range first** (§9, `--since` / `--until`; slicing via editcap is the default). Ctrl-C aborts |
| after `--subscriber` the diagram halves | expected, and the tool says so: most packets carry no identifier (NAS ciphered, UE registered), so the N2 half cannot be attached. §9c — use a time range for that half |
| tshark not found on Windows | the installer skips PATH by default; TelcoLadder searches `Program Files` itself — a non-standard location needs `TELCOLADDER_TSHARK` |

---

## 7. Today's capability boundary (the honest version)

- **One deployment shape verified**: Open5GS with an SCP. A different
  vendor changes the service mix, path shapes, and SBI ports — the
  symptom is a shorter diagram, not an error. A real capture that fails
  to decode is a valuable sample (§6's last row).
- **Diameter covers eight interfaces**: S6a/S6d, Cx/Dx, Gx (2026-08-23),
  Rx, Sh, S6b, SWx (2026-09-05) and Sd (2026-12-06),
  plus the base messages (CER/DWR/DPR). These have NE role inference
  (AF, AS, AAA, PGW join the role vocabulary); the remaining 3GPP
  applications resolve their Application-Id and show command names, but
  **roles cannot be inferred** — an honest "not yet", not a silent error.
  An address that collects two mutually exclusive roles (one endpoint
  answering both Gx CCR and Gx RAR, typically a simulator) stays
  unlabelled, and the summary's `role_basis` and the browser now say
  *why* (`contradiction: PCEF vs PCRF`) instead of looking like "no
  evidence".
- **Diameter causes carry no clause numbers.** Names are pinned entry by
  entry against tshark's own tables, but **the clauses were not
  human-verified**, so only the spec (`3GPP TS 29.230`, `RFC 6733`)
  prints. A missing clause is inconvenient; a wrong one gets believed
  (§0's red line).
- **Diameter procedures segment by `Session-Id`**, not the 5G window
  rules — RFC 6733 marks the boundary on the wire. Stateless interfaces
  like S6a therefore yield one transaction per segment — the protocol's
  own behaviour. Messages without a Session-Id (CER/DWR/DPR) are
  connection maintenance and never enter the procedure list. A request
  relayed through a DRA is observed twice on the wire and **counts as
  one failure** (deduped on the End-to-End Id RFC 6733 §6.2 requires
  relays to preserve).
- **PFCP causes are catalogued (29 entries since 2026-08-29) but carry no
  clause numbers** — the same rule as Diameter: names are oracle-pinned,
  clauses print only once a human has transcribed them.
- Performance: extract/parse measures ~38–56k packets/sec;
  **correlate/render scaling under many subscribers is unmeasured**.
- **Cause explanations in the summary and MCP were Chinese-only** (§3c);
  spec names and clauses unaffected.

---

## 7b. Subscribers without a SUPI (most real traffic)

A UE that comes back from idle sends a **Service request**, which carries a
5G-S-TMSI and never a SUCI. On a live network most signalling looks like
that, so most subscribers have no SUPI anywhere in the capture. Since
2026-09-05 the tool treats the 5G-S-TMSI (from NGAP's FiveG-S-TMSI IE and
from the NAS 5GS mobile identity, including the 5G-GUTI in a periodic
Registration request) as a subscriber identity: such subscribers appear in
the browser drawer as `5G-S-TMSI <set>-<pointer>-<tmsi>`, in `summarize`
under **Subscribers without a SUPI**, in xDR's new `subscriber` column, and
`get_subscriber_callflow` / `/callflow` accept `identity=fiveg_s_tmsi:<raw>`.

Two limits, stated: the key is scoped to the NG connection (the same TMSI on
another gNB↔AMF association is another subscriber - the safe direction),
and a TMSI **re-allocated inside the same capture** merges two people,
because the re-allocation happens in ciphered messages the tool cannot see.

**4G works the same way, with a wider key.** The S-TMSI (MME code + M-TMSI,
from S1AP's S-TMSI and Paging UEPagingID and from the NAS GUTI) joins a
paged UE and a UE returning from idle on another eNB to its subscriber; it
appears as `S-TMSI <mmec>-<m-tmsi>` and `identity=s_tmsi:<raw>`. Unlike the
5G key it is **capture-wide**, because Paging goes out on many S1 connections
and the answer comes back on another one. The cost: two MMEs outside one pool
can hand out the same pair. The tool does not refuse such joins; it counts
them - the "not visible" section says how many flows hold two SUPIs that only
an S-TMSI (or a GTPv2-C sequence number, which pairs a TEID-0 response with
its request) ties together.

## 8. Two kinds of source file: wire captures vs NE traces

> **A third kind (2026-09-05): raw protocol exports.** Some elements write
> Diameter (or another protocol) straight into a pcap with a user-defined
> link type (`USER 0`, DLT 147) and no IP or transport layer at all.
> tshark decodes nothing there until it is told what the payload is. The
> tool now reads the link type, sniffs the first frames, and when one
> adapter claims them re-reads the file with the right `-o uat:user_dlts`
> mapping (the summary says so, and `--no-auto-decode` turns it off). If
> nothing claims the payload, the coverage note prints the exact
> `--tshark-pref '...'` to pass by hand. Such a file carries no addresses:
> endpoints come from the protocol itself (Diameter's Origin-Host).
>
> **A fourth kind: 3GPP TS 32.423 XML traces.** Elements also export
> signalling as `<traceCollecFile>` XML; Wireshark turns each `<msg>` into an
> EXPORTED_PDU frame, so the file analyses directly. tshark keeps only the
> address and port of each `<initiator>`/`<target>` and drops the rest. The
> tool reads the XML alongside and takes three facts the file states
> outright: the element type of each peer (`type="AMF"`, basis
> `trace-hint`), the FQDN of peers that have no address (otherwise a
> `0.0.0.0` lane), and the `<ue idType="IMSI">` every message is tagged
> with — which is how PFCP and GTP messages in an SMF-side trace join their
> subscriber. It applies only when the number of `<msg>` elements equals the
> number of frames tshark produced; otherwise it says so and uses nothing.
> The decode tree on these files is
> single-pass (tshark's two-pass mode fails on the XML reader) and says so.

The easiest thing to step on with real packets — and it **raises no
error at all**.

### The difference

| | Wire capture | NE trace |
|---|---|---|
| origin | tcpdump / Wireshark on the network | the AMF/SMF trace feature's export, usually filtered by IMSI |
| filename | yours | commonly `ue_trace.IMSI<15digits>.pcap` shapes |
| TCP sequence numbers | advance with the payload | **synthetic, frozen for the whole stream** (for example all zeros) |
| addresses | real | N2 and SBI often live in two unrelated fake address spaces |

**The problem is the sequence-number row.** tshark sees the second
frame's sequence unmoved, calls it a retransmission, and skips — so only
each direction's first frame decodes. All of SBI vanishes, any HTTP
error it carried with it, and the message count that remains looks
perfectly normal. `tests/fixtures/ne-trace/` reproduces it.

### Frames that produced no message (2026-09-13)

The summary no longer says the rest is "not in a supported protocol". It gives each frame one reason,
and the reasons add up to the headline:

- **Earlier IP fragments or TCP segments of messages that were reassembled and decoded.** Nothing
  is missing.
- **IP fragments whose other fragments are not in the capture.** The capture is incomplete; the
  protocol is supported.
- **TCP payload on a port that is already decoded, yet unreadable.** Earlier bytes of that stream
  were not captured, so `--decode-as` will not help.
- **Protocols the tool has no adapter for.** These are named.
- **Transport-layer pieces.** Acknowledgements, keepalives, and segments of streams missing earlier
  bytes.

`tests/fixtures/volte-e2e-call/` carries a TCP stream whose earlier bytes were not captured and an
IP datagram missing a fragment, so those reasons each have a case.

### Waiting for a large file (2026-09-13)

While a capture loads, the page shows which step is running. It gives a percent and an estimate of
the time left **for that step only**:

- **Building the packet list:** frames indexed against the total that `capinfos` reports.
- **Extracting signalling, and a decode retry if one runs:** the frame number reached against the
  same total.
- **Scanning the capture's shape** and **measuring coverage** run as single tshark passes that report
  nothing until they finish, so they show the seconds elapsed instead of a percent.

The page gives no overall time left. Analysis runs one to three passes, and whether a retry is needed
is known only after the first pass, so any overall figure would be a guess.

### The tool now handles it itself

A pre-scan runs before analysis; on detection it reruns with adjusted
parameters and states so in the summary:

```
ℹ This capture needed adjusted decoding; handled automatically:
  · 2 transport directions have TCP sequence numbers that never advance —
    this is an NE-exported trace, not a wire capture. tshark would treat
    those packets as retransmissions and skip them; re-ran with sequence
    analysis disabled.
  · TCP ports 7070, 8080, 80, 81 carry payload claimed by no dissector;
    decoding them as HTTP/2 yields readable SBI messages — included.
  · Messages 211 → 380. Pass --no-auto-decode to disable this behaviour.
```

Three things worth knowing:

- **The verdicts are hard evidence, not guesses.** Frozen sequence
  numbers and unclaimed payload are both observable facts. The tool
  states its basis precisely so you can rebut it.
- **Trial and error cannot hurt you.** The rerun is **adopted only when
  the message count genuinely increases and no protocol loses a single
  message**; a wrongly guessed port decodes nothing, the whole rerun is
  discarded, and you never even see a hint.
- **The pre-scan looks at the payload, not only at the port.** An
  unclaimed port whose connections start with a Diameter header or a SIP
  start line is decoded as that protocol, not guessed as HTTP/2. A port
  that has a built-in rule (7777 is SBI's) is re-decoded only when *every*
  sampled connection on it is recognisably something else — for example
  when 7777 is the P-CSCF's IPsec-protected port, where the caller's whole
  SIP leg would otherwise disappear as HTTP/2 (`tests/fixtures/volte-e2e-call/`).
  A port that mixes
  the two keeps the built-in rule, and the summary says how to override it.
- **NULL-encrypted IPsec is opened.** Gm between UE and P-CSCF may be
  integrity-protected only. When tshark's ESP NULL heuristic finds a
  readable layer inside, the analysis turns it on and says so; encrypted
  ESP stays opaque and nothing changes.
- **The cost is one extra scan.** Clean captures pay about half a pass;
  NE traces take three. `--no-auto-decode` skips it — but then an NE
  trace decodes only NGAP.

### What it still cannot fix

- **Correlation across the two halves.** The NE puts N2 and SBI into two
  fake address spaces, NAS is ciphered, so "this NGAP flow" and "this
  PDU session" share **no identifier**. The result is two groups — one
  keyed by `amf_ue_ngap_id`, one by SUPI and PDU session. Both correct,
  just unjoined — no bridge, no forced join (§5-4's principle).
- **TLS-encrypted SBI.** Source-independent: unreadable is unreadable.

---

## 9. Making large files faster

Three knobs with **deliberately different strengths — do not conflate
them**.

### 9a. Time range — exactly what you expect

```bash
telcoladder analyze your.pcap --since 120 --until 180
```

Seconds are relative to the first frame. **By default the range is
sliced out with `editcap` first** — `-Y` saves only parsing while tshark
still reads the whole file; slicing saves the read, and every pipeline
pass (shape probe, extraction, any rerun) benefits. The slice is a temp
file deleted afterwards; `--no-slice` avoids any intermediate file.

Without `editcap` (it ships with Wireshark) it falls back to a display
filter — same answer, slower.

### 9b. Your own tshark filter — we do not judge for you

```bash
telcoladder analyze your.pcap --filter 'ngap || http2'
telcoladder analyze your.pcap --filter 'ip.addr==198.51.100.7'
```

Stacked verbatim, unchecked. You already use Wireshark; this beats any
UI we could design.

### 9c. Subscriber identifier — best effort, but the books always balance

```bash
telcoladder analyze your.pcap --subscriber 001011234567891
```

**Read this one carefully. It cannot deliver "every packet of this
person, none missing" — and that is not implementation laziness.**

Take a per-IMSI trace of one subscriber:

| Condition | Hits |
|---|---|
| `frame contains "<IMSI>"` | only the frames that carry the IMSI in cleartext |
| `e212.imsi == "<IMSI>"` | possibly **none** |
| the subscriber's actual NGAP packets | **far more than either** |

Once the UE is registered and running Service requests, SUCI/IMSI never
reappears on the air interface and NAS is ciphered — **the N2 half
carries no identifier in any frame**. Filtering directly on the IMSI
yields only the cleartext frames, with NGAP wiped out.

So the tool runs two phases: find the packets that directly carry it,
then expand to the full TCP connections containing them (even when a
connection also carries others' traffic — over-collection is only slow;
flows still separate). Then:

```
ℹ This analysis was narrowed first:
  · 001011234567891: 33 frames carry it directly; expanded to the 11 TCP streams and 0 SCTP associations they belong to.
  · **425 frames of SBI（HTTP/2） were left out** - that transport never carried this identifier and no field can tie it in. To see that side, do not narrow by identifier.
  · **65 frames of NGAP（SCTP） were left out** - that transport never carried this identifier and no field can tie it in. To see that side, do not narrow by identifier.
  · **62 frames of PFCP（N4） were left out** - that transport never carried this identifier and no field can tie it in. To see that side, do not narrow by identifier.
```

(That is `tests/fixtures/multi-imsi/capture.pcap`, verbatim.)

**Frames dropped equals frames reported — an equality, not an
approximation** (pinned by a test). When you see that line: for the N2
half, use a time range instead of the identifier.

Two underlying limits, measured on the `multi-imsi` fixture: tshark does **not** populate
`e212.imsi` from 5G SUCIs (only the PFCP side has values), and
`sctp.assoc_index` is uniformly `65535` there (the untracked
sentinel) — both keep N2 unjoinable.

### On the web page

`telcoladder serve`'s home page carries the same fields below the path
box (since / until / subscriber / filter), semantics identical item by
item — both run the same code.

### Leaving them all empty

The whole file is analysed. **Narrowing is not the default** — the
default is always "see everything", because missing something costs far
more than waiting a few seconds.

---

## 10. The session analysis table (in the viewer)

After dropping a file into the **interactive viewer**, two tabs appear:
Packets / Sessions. The packet table is usable within half a second of
indexing; the Sessions table waits for correlation to finish (the tab
shows a hint dot) — one row per subscriber, and the first glance should
answer "who has a problem".

### Reading the two-level structure

- **Parent row = subscriber** (SUPI, NGAP UE IDs): rolls up start/end
  times, message count, anomaly count, worst light. Click ▸ to expand
  children; **click the row body for the subscriber's full merged
  ladder ordered by absolute time** (the NGAP half and the SBI half
  interleaved).
- **Child row = one session** (UE session, PDU session…): click for that
  flow's own ladder and event list.
- **"Unattributed sessions"**: flows carrying only session-level
  identifiers, attached to no subscriber. Unattached does not mean
  noise — only that the packets hold no bridge. An NE trace's NGAP half
  (NAS ciphered) forms one row per UE context; §8 explains why.

### Light rules (deterministic, not AI judgement)

| Light | Condition |
|---|---|
| 🔴 | any failure (cause / 4xx 5xx) |
| 🟡 | no failure, but retransmissions or unanswered requests |
| 🟢 | neither |

Hovering a light shows the reason ("1 failure: Registration reject").

### The event wording is deliberate

- **"Retransmission (definite)"** appears only for PFCP — resends reuse
  the sequence number; the verdict is certain.
- **"Suspected retransmission"** is NAS same-direction short-window
  repetition — timer resends look like this, but so do legitimate
  retries; when they cannot be told apart, the tool does not pretend.
- **"Unanswered" is never called "timeout"** — the tool cannot see
  timers, only the absence of a response within the capture; events near
  the capture's end are annotated "possibly truncated".
- Every event carries its **basis** in full — you can only rebut the
  tool if it states its grounds.
- `#frame` in events is clickable: it jumps to the packet tab and
  decodes that frame — the bridge back to Wireshark.

### Time-range filtering

Start and end fields (**local timezone**, UTC offset shown in the
header — check both clocks before aligning with core logs). Semantics:
"the session has **any message** in range"; filtered-out counts are
explicit ("10 / 42 in range"). When the capture has no absolute
timestamps, the fields disable with an explanation — never a silent
empty table.

### Large files

The Sessions table waits for correlation, which on a large capture takes far
longer than the packet index (the packet table stays usable meanwhile).
**The faster path is
narrowing first**: back on the home page, slice a time range (§9a) —
editcap slices first, and every later step works on the small file.

---

## 11. The Diameter flow view (DRA routing)

The ladder is organised around a subscriber. A DRA operator's capture is
mostly traffic that has no subscriber (`CER`/`DWR` keep-alives) or belongs
to someone else (requests the DRA forwards), and the question is not
"what happened to this person" but "where did this request come in, where
was it forwarded, and did the same answer come back". **Diameter Flows**
in the top bar regroups the same messages along that axis. Nothing is
re-judged: a session's outcome is the same one the subscriber ladder shows
for that `Session-Id`.

### Three levels, all from RFC 6733

| Level | Key | What it means |
|---|---|---|
| Session | `Session-Id` (§8) | one business flow — Gx's `CCR-I … CCR-U … CCR-T` is one row |
| Transaction | `End-to-End Id` (§6.2) | one request on its whole path — a relay allocates a **new** `Hop-by-Hop Id` but **keeps** the `End-to-End Id`, so the two copies of an AIR seen before and after the DRA are one transaction with two hops |
| Hop (leg) | `Hop-by-Hop Id` per peer pair | one request/answer pair on one connection |

Messages without a `Session-Id` (`CER`/`CEA`, `DWR`/`DWA`, `DPR`/`DPA`)
are connection maintenance by specification. They are listed as **peer
maintenance** rows keyed by the peer pair — not dropped, and not dressed
up as a procedure.

### Reading a row

- **Wire path** is the sequence of wire endpoints the first transaction
  travelled (`mme01 › 198.51.100.61 › hss01`); a `2 hops` badge marks a
  relayed flow.
- **Outcome** is the session's verdict with the cause citation (name,
  number, specification — never a clause number the table does not carry).
  The plain-language explanation is in the tooltip and on the opened row.
- **Msgs / Tx** are two different counts on purpose: four frames on the
  wire for a relayed exchange is four messages and **one** transaction, and
  a failure answer seen on both sides of the DRA is **one** failure.

Open a row to see every transaction and every hop — which side sent the
request, what the message itself claims (`Origin-Host → Destination-Host`),
the `Route-Record` a relay must append when forwarding (§6.7.1), and the
frames — then the same ladder as the subscriber view, restricted to that
flow, with the Decode Inspector driven by the arrow you click.

### Why lanes are not simply named after `Origin-Host`

A real DRA forwards requests **without rewriting** `Origin-Host`. The
relay's address therefore sends messages that say `mme01` one moment and
`hss01` the next; naming lanes by `Origin-Host` would merge the DRA into
its neighbours and the diagram would look perfectly reasonable with the
relay gone. So lanes stay keyed on the wire endpoint. An address is named
after the **one** `Origin-Host` it ever sent; an address that sent several
is a relay — it shows its role (`DRA`, `SLF`) or its address, and the
endpoint list below the table says how many hosts it forwarded. Each
message's own `Origin-Host → Destination-Host` is shown per event, because
"who talked to whom on the wire" and "where the message says it is going"
are both facts, and in a relayed network they differ by design.

### What it cannot do yet

- Raw exports with no IP layer (§8) identify endpoints by `Origin-Host`, so
  a relay that preserves the original `Origin-Host` shows two legs between
  what look like the same two hosts. That is what the export says; the
  Hop-by-Hop Ids still tell the legs apart.
- Application-Ids outside the role table decode and display, but their
  endpoints get no role (§7) — the row still groups correctly.
- The view is browser-only; `summarize` and MCP do not yet expose the
  hop-level grouping.

## 11. Handing a capture to someone else (`anonymize`)

A capture from your network cannot leave it as it is: the packets carry IMSIs,
addresses, node names and your PLMN. `anonymize` rewrites those into keyed
pseudonyms **of the same length** and hands you back a file that reads to the
same procedures, roles and failures.

```bash
telcoladder anonymize in.pcap out.pcap                      # key generated, printed once
telcoladder anonymize in.pcap out.pcap --key <hex>          # same key ⇒ same pseudonyms across files
telcoladder anonymize in.pcap out.pcap --blank-opaque-bodies --report report.json
```

What changes: subscriber identities (IMSI, SUCI MSIN, MSISDN, IMEI — in NAS,
GTP, Diameter, SIP, JSON and HTTP/2 headers alike), IPv4/IPv6/MAC addresses,
hostnames and APN/DNN labels, PLMN (real MCCs become test networks, MNC keyed),
TAC and cell identifiers, and security keys (zeroed). Frame times start at
2000-01-01; intervals are kept. What does **not** change: TEIDs, stream ids,
sequence numbers, ports — they identify sessions, not people, and the tool
needs them to correlate.

Two things to know before you send the file:

- **The tool re-reads its own output and refuses to keep it** if any original
  value is still visible to tshark. A refusal names the category; it is not a
  warning to ignore, it means the file would have leaked.
- **Compressed HTTP/2 bodies cannot be rewritten in place.** By default the
  run refuses and lists the frames; `--blank-opaque-bodies` zeroes those
  bodies instead (the messages stay, their content is gone). Bodies
  reassembled across several DATA frames, and TLS payloads, are likewise
  outside what it can promise — the JSON report lists every blind spot.

Keep the key if you expect to send a second capture from the same network;
without it the two files cannot be lined up. The key is never written to disk
by the tool.


## 12. Tracing a policy chain (`policy`)

A DPI node, a PGW-U or a UPF enforces policy that the core decided elsewhere. When it misbehaves the cause
is mostly not inside it: the decision was refused, was never sent, was never answered, or arrived under a
different name. `telcoladder policy` lines the hops up and says which one.

```bash
telcoladder policy capture.pcap                       # text
telcoladder policy capture.pcap --json                # same facts, stable fields (policy_version)
telcoladder policy capture.pcap --threshold ccr-cca=0.5 --threshold decision-to-n4=1
telcoladder policy capture.pcap --app-list my-dpi-apps.yaml
```

It reads **Gx and Sd** (CCR / CCA, RAR / RAA, TSR / TSA: Charging-Rule-Install / Remove / Report, ADC rules,
TDF-Application-Identifier, UE address, APN), **N7** (`npcf-smpolicycontrol`: `pccRules` with `appId` and
`flowInfos`, `ruleReports`) and **Sx / N4** (PDR flow descriptions and Application IDs, Activate /
Deactivate Predefined Rules, the cause with its Failed Rule ID and Offending IE).

### What it says

| Code | Meaning |
|---|---|
| C1 | **decided, not pushed**: the policy function installed or removed a rule and was acknowledged, the PFCP session is in the capture, and no Establishment / Modification follows |
| C2 | **rejected at a hop**: a Result-Code or Experimental-Result, an N7 4xx / 5xx, or a PFCP cause of 64 or more, with the cause table's name |
| C3 | **reported inactive**: a Charging-Rule-Report or N7 `ruleReports` says INACTIVE with a failure code (or INACTIVE for a rule the ledger holds active) |
| C4 | **unanswered**: a request with no answer in the capture (checked against tshark's own request / answer matching) |
| C5 | **ledger inconsistency**: a remove of a rule this session never installed; an install identical to one already active; a rule removed at the policy hop that the next PFCP Modification does not deactivate |
| C6 | **a name that differs between hops** only by case, surrounding whitespace or a trailing NUL, with both byte strings shown escaped |

Latencies (CCR to CCA, RAR to RAA, decision to the first PFCP request, PFCP request to response, N7 request to
response) are listed as numbers. **There is no default threshold**: `--threshold HOP=SECONDS` decides what
is slow, and only then is a hop marked.

### What it will not claim

* **A rule is linked to N4 only by a name both sides state byte for byte**: a predefined rule's name, an
  application identifier, a flow description. A dynamic rule's own name is not on N4, so a rule with none of those
  is reported as *rule-level enforcement not visible on the wire*; the PFCP Modification that followed it is
  session-level evidence only. No matching on precedence or QoS.
* **A UE address is evidence, not a key.** Gx and N4 are paired when the UE address, the APN and the time agree
  and exactly one PFCP session qualifies; with two, they are reported as ambiguous and nothing is paired. The
  address never joins flows.
* **Not in the capture is not a finding.** No PFCP session means C1 cannot be asked; a capture that starts
  mid-session holds rules whose install it never saw, and the ledger checks do not fire for them. A request whose
  answer may sit in HTTP/2 headers that could not be decoded is not reported as unanswered.
* It cannot tell a lost answer from an answer missing from the capture, and it says nothing about timing
  between two capture points whose clocks it cannot compare.

### An example, verbatim

The capture: Gx and Sx only. A RAR installs a new dynamic rule, the PCEF acknowledges it, and the PGW-U never
hears about it.

```text
Policy chain: capture.pcap
1 policy sessions, 1 PFCP sessions; findings: C1 x1

[gx] gx:pgw01.epc.mnc001.mcc001.3gppnetwork.org;1000;1;001010000000001  SUPI 001010000000001 UE 192.0.2.100 APN internet.test
  enforcement: n4:4097,8193 (paired by UE address and APN)
  hops:
    f1 CCR-I -> f2 CCA-I  0.012 s  accepted
    f5 RAR -> f6 RAA  0.010 s  accepted
    f7 CCR-T -> f8 CCA-T  0.012 s  accepted
    f2 CCA-I -> f3 Establishment request  0.018 s  accepted
  rules:
    video-streaming-std (pcc-rule) - on N4 via SDF Filter
      f2 decided [accepted] installed in CCA-I
      f3 pushed SDF Filter in Establishment request
      f4 enforced [accepted] Establishment response
    gold-pass-std (predefined) - on N4 via Activate Predefined Rules
      f2 decided [accepted] installed in CCA-I
      f3 pushed Activate Predefined Rules in Establishment request
      f4 enforced [accepted] Establishment response
    voip-detect (pcc-rule) - on N4 via Application ID
      f2 decided [accepted] installed in CCA-I
      f3 pushed Application ID in Establishment request
      f4 enforced [accepted] Establishment response
    gaming-detect (pcc-rule) - never pushed to N4 (C1)
      f5 decided [accepted] installed in RAR
      f6 answered [accepted] RAA
  C1 f5: Decided and acknowledged in RAR, but the PFCP session shows no Establishment or Modification after it: gaming-detect
```

### Checking the names against your DPI (`--app-list`)

Once the signalling is healthy, the next question is whether the names the core provisions exist in your DPI's own
application definitions. Write them down from your DPI's configuration (no vendor format is parsed or assumed):

```yaml
applications:
  - name: gold-pass-std          # the name as the core provisions it
    kind: predefined-rule        # predefined-rule | rule-base | pcc-rule | adc | tdf-app | pfcp-app-id | any
    dpi: GoldPass                # the DPI's own application name; shown, never compared
```

A CSV with the columns `name,kind,dpi` works the same. A list with a duplicate, an empty name or an unknown kind is
refused with every offending line number.

| Code | Meaning |
|---|---|
| A1 | provisioned in the capture, no entry with that name |
| A2 | not byte-equal to an entry but equal after a **named** normalisation (case, surrounding whitespace, trailing NUL, `-` `_` `.` as one separator); never an edit-distance guess |
| A3 | the name matches but it was provisioned as another kind than the list says |
| A4 | in the list, not provisioned **in this capture** (a capture covers the sessions it holds, not the network) |
| A5 | an A1 / A2 / A3 name that a rejection (C2 / C3) also names: the mismatch demonstrably matters |
| A6 | the name holds a control or non-ASCII byte, shown escaped |

A dynamic rule's own name is not compared: its definition travels with it. An application identifier seen on Gx and
again on N4 is one identifier on two hops.

```text
Application mapping against apps-case.yaml (2 entries)
  gold-pass-std (predefined-rule; gx, n4; f2): A2
    nearest entry Gold-Pass-Std (case folded)
  VOIP_APP_01 (tdf-app; gx, n4; f2): A2
    nearest entry VOIP-APP-01 (separators - _ . unified)
```

### In the browser: the Policy and Applications views

`telcoladder serve` shows the same facts in two more tabs, **Policy** and **Applications**. Everything below is
computed by the same code as the command line; the page only lays it out.

**Policy** lists one row per chain. A chain is three boxes - *Decision* (what the PCRF / PCF decided over Gx, Sd or
N7), *Pushed to N4* (whether a PFCP Establishment / Modification followed) and *Enforced* (what the PGW-U / UPF
answered) - and each box says what the capture shows: accepted (green), rejected or never pushed (red), no answer or a
name that differs (amber), or **not visible** (dashed). A dashed box is a limit of the capture - no PFCP session in it,
an ambiguous join, an interface that is not programmed over N4 - never a fault. Each box also names its slowest hop as
a measured number; the page never calls a number slow.

![The Policy view on policy-pfcp-rejected](images/policy-list.png)

The findings C1-C6 sit on the row as chips (`C2 #8`: finding and frame). Click a chip, or a box, and the chain opens
with the ladder at that frame; the **Packet** button beside a finding goes to the packet in the Packets tab. An opened
chain lists every hop with both frames and its latency, every rule from decision to enforcement (a hollow dot is a
stage the capture does not show for that rule), and what is not visible. The filter buttons narrow the list to one
finding code, to chains with findings, or to chains without any.

![An opened chain, with the ladder at the rejected frame](images/policy-detail.png)

On the ladder, a message that carries rules, applications or decisions shows `◆n` on its row; selecting it lists them as
chips (`install gold-pass-std`, `report gaming-detect · INACTIVE 14`). A decision can install any number of rules, so
the row carries the first few and the panel pages through the rest, 50 at a time. The chain list and the rule ledger
page the same way: a window and the capture-wide total, like the packet list.

**Applications** compares the names the core provisioned with your DPI's list (the format above). Choose a YAML or CSV
file with **Choose a list...**: the page reads it, hands it to the `telcoladder serve` process on your machine, which
keeps it in memory for that session only. It is not written to disk and not sent anywhere. The result is the A1-A6
table of the command line, with a **Ladder** and a **Packet** button on every identifier. A list that is refused is
refused with its line numbers, exactly as `--app-list` does, and the previous list stays in force. Without a list the
tab only lists what the core provisioned.

![The Applications view against apps-missing.yaml](images/applications.png)

The screenshots above were produced by running `telcoladder serve` on the fixtures `policy-pfcp-rejected` and the
list `apps-missing.yaml` in `tests/fixtures/`.

What the views do not do: they have no slow / not-slow verdict (use `--threshold` on the command line), they do not edit
or save your list, and they read only the three interfaces above.

### Offline guarantee

The policy chain and the application check run on your machine, from the capture file and your list, and need no
account, no AI and no network access. Their verdicts are deterministic rules over decoded packets: the same input
gives the same output anywhere. What the tests actually pin, and no more than that:

* no module of the tool imports a library that can open an outbound connection (`socket`, `ssl`, `urllib.request`,
  `http.client`, `requests`, `httpx`, …); the four policy modules (`policychain`, `policyreport`, `appmap`, `policyview`) import only the standard library, PyYAML and this package;
* the browser bundle names no absolute URL that it loads; the page talks only to the local server, which listens on
  `127.0.0.1` unless you say otherwise;
* the application list you choose in the browser is read in the page and sent in one request to that local server's own
  `/api/` path; `policyview` never opens or writes a file, so the list lives in memory until the session ends;
* the MCP server is a separate subcommand (`telcoladder mcp`) that does nothing unless an agent client you installed
  spawns it, and `policy` is not available through it. Nothing here needs it.

Nothing is claimed about `tshark` itself beyond the fact that the tool runs it locally on the path you give it.
