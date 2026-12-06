"""Hand-written wire encoders shared by the `policy-*` fixtures.

Every policy fixture is built, byte for byte, by its own `make.py` from the
helpers here: Diameter Gx / Sd (RFC 6733, TS 29.212), PFCP Sx / N4 (TS 29.244)
and HTTP/2 + JSON for N7 (TS 29.512). Nothing is recorded from a network, and
nothing here is random or reads the clock, so `python3 make.py` reproduces the
same bytes anywhere.

What it can prove: the tool reads these encodings, and judges the policy chain
the way the scenario says. What it cannot: that a particular vendor puts the
same bytes on the wire. Node addresses are RFC 5737 / `2001:db8::/32`,
subscribers sit in the E.212 test network 001/01, and every rule and
application name is invented and generic.

This directory has no `capture.pcap`, so it is not itself a fixture.
"""

from __future__ import annotations

import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).parent


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The Diameter fixture already owns the framing helpers (AVP, message, TCP, pcap).
_d = _load(HERE.parent / "diameter-epc-ims" / "make.py", "diameter_make")
avp, u32, utf8, message = _d.avp, _d.u32, _d.utf8, _d.message
checksum, ip_to_bytes, mac_for = _d.checksum, _d.ip_to_bytes, _d.mac_for
tcp_packet, write_pcap = _d.tcp_packet, _d.write_pcap

VENDOR_3GPP = 10415

# ── Diameter: Gx / Sd ────────────────────────────────────────────────
APP_GX = 16777238
APP_SD = 16777303
CMD_CC = 272
CMD_RA = 258
CMD_TS = 8388637  # TDF-Session (TSR / TSA)

A_AUTH_APP_ID = 258
A_SESSION_ID = 263
A_ORIGIN_HOST = 264
A_RESULT_CODE = 268
A_ORIGIN_REALM = 296
A_DEST_REALM = 283
A_DEST_HOST = 293
A_EXPERIMENTAL_RESULT = 297
A_EXPERIMENTAL_RESULT_CODE = 298
A_VENDOR_ID = 266
A_AUTH_SESSION_STATE = 277
A_RE_AUTH_REQUEST_TYPE = 285
A_FRAMED_IP = 8
A_CALLED_STATION = 30
A_CC_REQUEST_NUMBER = 415
A_CC_REQUEST_TYPE = 416
A_SUBSCRIPTION_ID = 443
A_SUBSCRIPTION_ID_DATA = 444
A_SUBSCRIPTION_ID_TYPE = 450
# 3GPP vendor AVPs (TS 29.212)
A_CR_INSTALL = 1001
A_CR_REMOVE = 1002
A_CR_DEFINITION = 1003
A_CR_BASE_NAME = 1004
A_CR_NAME = 1005
A_PRECEDENCE = 1010
A_CR_REPORT = 1018
A_PCC_RULE_STATUS = 1019
A_RULE_FAILURE_CODE = 1031
A_FLOW_INFORMATION = 1058
A_FLOW_DESCRIPTION = 507
A_FLOW_DIRECTION = 1080
A_TDF_APP_ID = 1088
A_ADC_INSTALL = 1092
A_ADC_REMOVE = 1093
A_ADC_DEFINITION = 1094
A_ADC_NAME = 1096
A_ADC_REPORT = 1097

REALM = "epc.mnc001.mcc001.3gppnetwork.org"
PCEF = ("198.51.100.41", f"pgw01.{REALM}")
PCRF = ("198.51.100.51", f"pcrf01.{REALM}")
TDF = ("198.51.100.43", f"tdf01.{REALM}")
PGW_U = "198.51.100.42"
UE_V4 = "192.0.2.100"
UE_V4_B = "192.0.2.101"
APN = "internet.test"
IMSI = "001010000000001"
IMSI_B = "001010000000002"

SUCCESS = 2001
UNABLE_TO_COMPLY = 5012  # base Result-Code space


def v3(code: int, payload: bytes) -> bytes:
    """A 3GPP vendor-specific AVP."""
    return avp(code, payload, vendor=VENDOR_3GPP)


def group(code: int, *members: bytes) -> bytes:
    return v3(code, b"".join(members))


def diam_session(origin: tuple[str, str], seq: int) -> str:
    return f"{origin[1]};1000;{seq};{IMSI}"


def _base(session: str, origin: tuple[str, str], app: int, *,
          dest: tuple[str, str] | None = None, auth: bool = True) -> list[bytes]:
    out = [avp(A_SESSION_ID, utf8(session)), avp(A_AUTH_APP_ID, u32(app))]
    out += [avp(A_ORIGIN_HOST, utf8(origin[1])), avp(A_ORIGIN_REALM, utf8(REALM))]
    out.append(avp(A_DEST_REALM, utf8(REALM)))
    if dest is not None:
        out.append(avp(A_DEST_HOST, utf8(dest[1])))
    return out


def sub_id(imsi: str = IMSI) -> bytes:
    return avp(A_SUBSCRIPTION_ID, avp(A_SUBSCRIPTION_ID_TYPE, u32(1)) + avp(A_SUBSCRIPTION_ID_DATA, utf8(imsi)))


def ccr(session: str, kind: int, number: int, *, hop: int, imsi: str = IMSI,
        ue_ip: str | None = UE_V4, apn: str | None = APN, extra: list[bytes] = (),
        origin=PCEF, dest=PCRF) -> bytes:
    """Gx Credit-Control-Request. kind: 1 initial, 2 update, 3 termination."""
    avps = _base(session, origin, APP_GX, dest=dest)
    avps += [avp(A_CC_REQUEST_TYPE, u32(kind)), avp(A_CC_REQUEST_NUMBER, u32(number)), sub_id(imsi)]
    if ue_ip:
        avps.append(avp(A_FRAMED_IP, ip_to_bytes(ue_ip)))
    if apn:
        avps.append(avp(A_CALLED_STATION, utf8(apn)))
    return message(CMD_CC, APP_GX, avps + list(extra), request=True, hop=hop, end=hop)


def cca(session: str, kind: int, number: int, *, hop: int, result: int | None = SUCCESS,
        experimental: int | None = None, extra: list[bytes] = (),
        origin=PCRF) -> bytes:
    avps = _base(session, origin, APP_GX)
    avps = [a for a in avps if True]
    avps += [avp(A_CC_REQUEST_TYPE, u32(kind)), avp(A_CC_REQUEST_NUMBER, u32(number))]
    avps += _result_avps(result, experimental)
    return message(CMD_CC, APP_GX, avps + list(extra), request=False, hop=hop, end=hop,
                   error=(result is not None and result >= 3000) or experimental is not None)


def _result_avps(result: int | None, experimental: int | None) -> list[bytes]:
    if experimental is not None:
        return [avp(A_EXPERIMENTAL_RESULT,
                    avp(A_VENDOR_ID, u32(VENDOR_3GPP)) + avp(A_EXPERIMENTAL_RESULT_CODE, u32(experimental)))]
    return [avp(A_RESULT_CODE, u32(result if result is not None else SUCCESS))]


def rar(session: str, *, hop: int, extra: list[bytes] = (), origin=PCRF, dest=PCEF,
        app: int = APP_GX) -> bytes:
    avps = _base(session, origin, app, dest=dest)
    avps.append(avp(A_RE_AUTH_REQUEST_TYPE, u32(0)))
    return message(CMD_RA, app, avps + list(extra), request=True, hop=hop, end=hop)


def raa(session: str, *, hop: int, result: int | None = SUCCESS, experimental: int | None = None,
        extra: list[bytes] = (), origin=PCEF, app: int = APP_GX) -> bytes:
    avps = _base(session, origin, app) + _result_avps(result, experimental)
    return message(CMD_RA, app, avps + list(extra), request=False, hop=hop, end=hop,
                   error=(result is not None and result >= 3000) or experimental is not None)


def tsr(session: str, *, hop: int, extra: list[bytes] = (), ue_ip: str = UE_V4) -> bytes:
    """Sd TDF-Session-Request (PCRF → TDF)."""
    avps = _base(session, PCRF, APP_SD, dest=TDF)
    avps += [avp(A_FRAMED_IP, ip_to_bytes(ue_ip))]
    return message(CMD_TS, APP_SD, avps + list(extra), request=True, hop=hop, end=hop)


def tsa(session: str, *, hop: int, result: int = SUCCESS) -> bytes:
    avps = _base(session, TDF, APP_SD) + _result_avps(result, None)
    return message(CMD_TS, APP_SD, avps, request=False, hop=hop, end=hop)


# rule building blocks ------------------------------------------------
def flow_info(description: str) -> bytes:
    return group(A_FLOW_INFORMATION, v3(A_FLOW_DESCRIPTION, utf8(description)),
                 v3(A_FLOW_DIRECTION, u32(3)))


def dynamic_rule(name: bytes | str, flow: str | None = None, *, app_id: bytes | str | None = None,
                 precedence: int | None = 100) -> bytes:
    """Charging-Rule-Install { Charging-Rule-Definition { ... } }."""
    members = [v3(A_CR_NAME, name if isinstance(name, bytes) else utf8(name))]
    if flow:
        members.append(flow_info(flow))
    if app_id is not None:
        members.append(v3(A_TDF_APP_ID, app_id if isinstance(app_id, bytes) else utf8(app_id)))
    if precedence is not None:
        members.append(v3(A_PRECEDENCE, u32(precedence)))
    return group(A_CR_INSTALL, group(A_CR_DEFINITION, *members))


def predefined_rule(name: bytes | str) -> bytes:
    return group(A_CR_INSTALL, v3(A_CR_NAME, name if isinstance(name, bytes) else utf8(name)))


def rule_base(name: str) -> bytes:
    return group(A_CR_INSTALL, v3(A_CR_BASE_NAME, utf8(name)))


def rule_remove(name: bytes | str) -> bytes:
    return group(A_CR_REMOVE, v3(A_CR_NAME, name if isinstance(name, bytes) else utf8(name)))


def rule_report(name: str, status: int, failure: int | None = None) -> bytes:
    members = [v3(A_CR_NAME, utf8(name)), v3(A_PCC_RULE_STATUS, u32(status))]
    if failure is not None:
        members.append(v3(A_RULE_FAILURE_CODE, u32(failure)))
    return group(A_CR_REPORT, *members)


def adc_install(name: str, app_id: str) -> bytes:
    return group(A_ADC_INSTALL, group(A_ADC_DEFINITION, v3(A_ADC_NAME, utf8(name)),
                                      v3(A_TDF_APP_ID, utf8(app_id)), v3(A_PRECEDENCE, u32(200))))


def adc_remove(name: str) -> bytes:
    return group(A_ADC_REMOVE, v3(A_ADC_NAME, utf8(name)))


# ── PFCP (TS 29.244) ─────────────────────────────────────────────────
PFCP_PORT = 8805

IE_CREATE_PDR, IE_CREATE_FAR, IE_FORWARDING_PARAMS = 1, 3, 4
IE_CREATE_QER = 7
IE_UPDATE_PDR, IE_UPDATE_FAR, IE_REMOVE_PDR = 9, 10, 15
IE_CAUSE, IE_SOURCE_INTERFACE, IE_FTEID, IE_NETWORK_INSTANCE = 19, 20, 21, 22
IE_SDF_FILTER, IE_APPLICATION_ID, IE_GATE_STATUS = 23, 24, 25
IE_PRECEDENCE, IE_PDI, IE_DEST_INTERFACE = 29, 2, 42
IE_OFFENDING_IE, IE_APPLY_ACTION = 40, 44
IE_PDR_ID, IE_FSEID, IE_NODE_ID, IE_FAR_ID = 56, 57, 60, 108
IE_OUTER_HEADER_CREATION, IE_UE_IP, IE_OUTER_HEADER_REMOVAL = 84, 93, 95
IE_QER_ID, IE_FAILED_RULE_ID = 109, 114
IE_ACTIVATE_PREDEFINED, IE_DEACTIVATE_PREDEFINED = 106, 107


def ie(kind: int, payload: bytes) -> bytes:
    return struct.pack("!HH", kind, len(payload)) + payload


def pfcp(msg_type: int, ies: list[bytes], *, seid: int | None, seq: int) -> bytes:
    body = (struct.pack("!Q", seid) if seid is not None else b"") + seq.to_bytes(3, "big") + b"\x00"
    body += b"".join(ies)
    flags = 0x20 | (0x01 if seid is not None else 0)
    return struct.pack("!BBH", flags, msg_type, len(body)) + body


def node_id(ip: str) -> bytes:
    return ie(IE_NODE_ID, b"\x00" + ip_to_bytes(ip))


def f_seid(seid: int, ip: str) -> bytes:
    return ie(IE_FSEID, b"\x02" + struct.pack("!Q", seid) + ip_to_bytes(ip))


def cause(value: int) -> bytes:
    return ie(IE_CAUSE, bytes([value]))


def network_instance(name: str) -> bytes:
    """APN-style label encoding, which is how the dissector reads it."""
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return ie(IE_NETWORK_INSTANCE, labels)


def ue_ip(ip: str) -> bytes:
    return ie(IE_UE_IP, b"\x02" + ip_to_bytes(ip))


def sdf_filter(description: str) -> bytes:
    text = description.encode()
    return ie(IE_SDF_FILTER, b"\x01\x00" + struct.pack("!H", len(text)) + text)


def application_id(name: bytes | str) -> bytes:
    return ie(IE_APPLICATION_ID, name if isinstance(name, bytes) else name.encode())


def predefined(kind: int, name: bytes | str) -> bytes:
    return ie(kind, name if isinstance(name, bytes) else name.encode())


def pdr(kind: int, pdr_id: int, far_id: int, *, ue: str | None = None, flow: str | None = None,
        app: bytes | str | None = None, net: str | None = None, precedence: int = 100,
        predefined_rule: bytes | str | None = None,
        deactivate: bytes | str | None = None) -> bytes:
    pdi = [ie(IE_SOURCE_INTERFACE, b"\x00")]
    if net:
        pdi.append(network_instance(net))
    if ue:
        pdi.append(ue_ip(ue))
    if flow:
        pdi.append(sdf_filter(flow))
    if app is not None:
        pdi.append(application_id(app))
    members = [ie(IE_PDR_ID, struct.pack("!H", pdr_id))]
    if kind == IE_CREATE_PDR:
        members.append(ie(IE_PRECEDENCE, struct.pack("!I", precedence)))
    members.append(ie(IE_PDI, b"".join(pdi)))
    members.append(ie(IE_FAR_ID, struct.pack("!I", far_id)))
    if predefined_rule is not None:
        members.append(predefined(IE_ACTIVATE_PREDEFINED, predefined_rule))
    if deactivate is not None:
        members.append(predefined(IE_DEACTIVATE_PREDEFINED, deactivate))
    return ie(kind, b"".join(members))


def far(kind: int, far_id: int) -> bytes:
    return ie(kind, ie(IE_FAR_ID, struct.pack("!I", far_id)) + ie(IE_APPLY_ACTION, b"\x02")
              + ie(IE_FORWARDING_PARAMS, ie(IE_DEST_INTERFACE, b"\x01")))


def remove_pdr(pdr_id: int) -> bytes:
    return ie(IE_REMOVE_PDR, ie(IE_PDR_ID, struct.pack("!H", pdr_id)))


def failed_rule(rule_id: int) -> bytes:
    return ie(IE_FAILED_RULE_ID, b"\x00" + struct.pack("!H", rule_id))


def offending(kind: int) -> bytes:
    return ie(IE_OFFENDING_IE, struct.pack("!H", kind))


MSG_EST_REQ, MSG_EST_RSP, MSG_MOD_REQ, MSG_MOD_RSP, MSG_DEL_REQ, MSG_DEL_RSP = 50, 51, 52, 53, 54, 55
SMF_PFCP = "198.51.100.44"
CAUSE_ACCEPTED = 1
CAUSE_RULE_CREATION_FAILURE = 73
CAUSE_SESSION_CONTEXT_NOT_FOUND = 65


# ── HTTP/2 + JSON (N7, TS 29.512) ────────────────────────────────────
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
H2_HEADERS, H2_DATA, H2_SETTINGS = 1, 0, 4
END_STREAM, END_HEADERS = 0x01, 0x04
SBI_PORT = 7777
SMF_N7 = "198.51.100.44"
PCF_N7 = "198.51.100.52"
UPF_N4 = "198.51.100.45"


def h2_frame(kind: int, flags: int, stream: int, payload: bytes) -> bytes:
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + struct.pack("!I", stream) + payload


def hpack_literal(name_index: int, value: str) -> bytes:
    assert len(value) < 127
    head = bytes([name_index]) if name_index < 15 else bytes([0x0F, name_index - 15])
    return head + bytes([len(value)]) + value.encode()


def h2_request(stream: int, method_idx: int, path: str, authority: str, body: dict | None,
               *, user_agent: str | None = None) -> bytes:
    """POST is static index 3, GET 2. Body goes in a DATA frame right behind HEADERS."""
    payload = json.dumps(body, separators=(",", ":")).encode() if body is not None else b""
    headers = bytes([0x80 | method_idx]) + hpack_literal(4, path) + bytes([0x86]) \
        + hpack_literal(1, authority)
    if user_agent:
        headers += hpack_literal(58, user_agent)
    if payload:
        headers += hpack_literal(31, "application/json") + hpack_literal(28, str(len(payload)))
    flags = END_HEADERS | (0 if payload else END_STREAM)
    out = h2_frame(H2_HEADERS, flags, stream, headers)
    if payload:
        out += h2_frame(H2_DATA, END_STREAM, stream, payload)
    return out


def h2_response(stream: int, status: int, body: dict | None = None, *, location: str | None = None) -> bytes:
    payload = json.dumps(body, separators=(",", ":")).encode() if body is not None else b""
    headers = hpack_literal(8, str(status))
    if location:
        headers += hpack_literal(46, location)
    if payload:
        headers += hpack_literal(31, "application/json") + hpack_literal(28, str(len(payload)))
    flags = END_HEADERS | (0 if payload else END_STREAM)
    out = h2_frame(H2_HEADERS, flags, stream, headers)
    if payload:
        out += h2_frame(H2_DATA, END_STREAM, stream, payload)
    return out


# ── transport: connections, sequence numbers, pcap ───────────────────
class Wire:
    """Collects packets in time order. One TCP connection per node pair and port."""

    def __init__(self) -> None:
        self._packets: list[tuple[float, bytes]] = []
        self._tcp: dict[tuple, dict] = {}
        self._next_port = 40000

    def diameter(self, ts: float, src: tuple[str, str], dst: tuple[str, str], payload: bytes) -> None:
        self._tcp_send(ts, src[0], dst[0], payload, 3868)

    def http2(self, ts: float, src: str, dst: str, payload: bytes, *, preface: bool = False) -> None:
        key = (SBI_PORT, *sorted((src, dst)))
        if key not in self._tcp and preface:
            payload = H2_PREFACE + h2_frame(H2_SETTINGS, 0, 0, b"") + payload
        self._tcp_send(ts, src, dst, payload, SBI_PORT)

    def _tcp_send(self, ts: float, src: str, dst: str, payload: bytes, server_port: int) -> None:
        key = (server_port, *sorted((src, dst)))
        if key not in self._tcp:
            self._tcp[key] = {"client": src, "port": self._next_port, "seq": {src: 1, dst: 1}}
            self._next_port += 1
        conn = self._tcp[key]
        is_client = src == conn["client"]
        sport = conn["port"] if is_client else server_port
        dport = server_port if is_client else conn["port"]
        packet = tcp_packet((src, ""), (dst, ""), payload, conn["seq"][src], conn["seq"][dst],
                            sport=sport, dport=dport)
        conn["seq"][src] += len(payload)
        self._packets.append((ts, packet))

    def pfcp(self, ts: float, src: str, dst: str, payload: bytes) -> None:
        udp = struct.pack("!HHHH", PFCP_PORT, PFCP_PORT, 8 + len(payload), 0) + payload
        total = 20 + len(udp)
        ip = struct.pack("!BBHHHBBH", 0x45, 0, total, 0, 0x4000, 64, 17, 0) \
            + ip_to_bytes(src) + ip_to_bytes(dst)
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        self._packets.append((ts, mac_for(dst) + mac_for(src) + b"\x08\x00" + ip + udp))

    def write(self, path: Path) -> int:
        packets = sorted(self._packets, key=lambda p: p[0])
        write_pcap(path, packets)
        return len(packets)
