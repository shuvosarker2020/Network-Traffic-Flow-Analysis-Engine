"""
Pure-Python RFC 4271 / RFC 4760 / RFC 8955 (IPv4 FlowSpec) / RFC 8956 (IPv6 FlowSpec)
& RTBH BGP-4 Wire Protocol Encoder / Decoder. Zero external dependencies.
"""

import ipaddress
import math
import socket
import struct
from typing import Any, Dict, List, Optional, Tuple

from mitigation.models import FRAGMENT_FLAG_BITS, TCP_FLAG_BITS

BGP_MARKER = b"\xff" * 16
BGP_HEADER_LEN = 19
BGP_VERSION = 4
AS_TRANS = 23456

MSG_OPEN = 1
MSG_UPDATE = 2
MSG_NOTIFICATION = 3
MSG_KEEPALIVE = 4

AFI_IPV4 = 1
AFI_IPV6 = 2
SAFI_UNICAST = 1
SAFI_FLOWSPEC = 133

CAP_MP_BGP = 1
CAP_ROUTE_REFRESH = 2
CAP_4BYTE_ASN = 65

# Default multiprotocol families negotiated by AegisFlow FlowSpec speaker
DEFAULT_AFI_SAFIS: List[Tuple[int, int]] = [
    (AFI_IPV4, SAFI_FLOWSPEC),
    (AFI_IPV6, SAFI_FLOWSPEC),
    (AFI_IPV4, SAFI_UNICAST),
    (AFI_IPV6, SAFI_UNICAST),
]


def encode_bgp_message(msg_type: int, payload: bytes = b"") -> bytes:
    """Wraps a BGP payload in the 19-byte RFC 4271 framing header."""
    length = BGP_HEADER_LEN + len(payload)
    if length > 65535:
        raise ValueError(f"BGP message length {length} exceeds maximum frame size.")
    return BGP_MARKER + struct.pack("!HB", length, msg_type) + payload


def encode_keepalive() -> bytes:
    return encode_bgp_message(MSG_KEEPALIVE, b"")


def encode_notification(error_code: int, error_subcode: int, data: bytes = b"") -> bytes:
    return encode_bgp_message(
        MSG_NOTIFICATION, struct.pack("!BB", error_code, error_subcode) + data
    )


def _encode_capability(cap_code: int, cap_val: bytes) -> bytes:
    return struct.pack("!BB", cap_code, len(cap_val)) + cap_val


def encode_open(
    local_asn: int,
    router_id: str,
    hold_time: int = 90,
    afi_safis: Optional[List[Tuple[int, int]]] = None,
) -> bytes:
    """Builds a BGP-4 OPEN message advertising MP-BGP FlowSpec, Unicast, Route Refresh & 4-byte ASN."""
    asn_2b = local_asn if local_asn <= 65535 else AS_TRANS
    try:
        rid_bytes = socket.inet_aton(router_id)
    except OSError:
        rid_bytes = socket.inet_aton("127.0.0.1")

    caps = b""
    for afi, safi in (afi_safis if afi_safis is not None else DEFAULT_AFI_SAFIS):
        caps += _encode_capability(CAP_MP_BGP, struct.pack("!HBB", afi, 0, safi))
    caps += _encode_capability(CAP_ROUTE_REFRESH, b"")
    caps += _encode_capability(CAP_4BYTE_ASN, struct.pack("!I", local_asn))

    opt_params = struct.pack("!BB", 2, len(caps)) + caps  # Optional Param Type 2 = Capabilities
    payload = struct.pack("!BHH4sB", BGP_VERSION, asn_2b, hold_time, rid_bytes, len(opt_params)) + opt_params
    return encode_bgp_message(MSG_OPEN, payload)


def decode_open(payload: bytes) -> Dict[str, Any]:
    """Decodes a BGP-4 OPEN message payload (excluding the 19-byte header)."""
    if len(payload) < 10:
        raise ValueError(f"Truncated BGP OPEN payload ({len(payload)} bytes).")
    version, asn_2b, hold_time, rid_bytes, opt_len = struct.unpack("!BHH4sB", payload[:10])
    router_id = socket.inet_ntoa(rid_bytes)
    peer_asn = asn_2b
    four_byte_asn = False
    afi_safis: List[Tuple[int, int]] = []
    route_refresh = False

    opt_end = min(len(payload), 10 + opt_len)
    pos = 10
    while pos + 2 <= opt_end:
        p_type, p_len = struct.unpack("!BB", payload[pos : pos + 2])
        pos += 2
        p_end = min(opt_end, pos + p_len)
        if p_type == 2:
            cpos = pos
            while cpos + 2 <= p_end:
                c_code, c_len = struct.unpack("!BB", payload[cpos : cpos + 2])
                cpos += 2
                c_val = payload[cpos : cpos + c_len]
                cpos += c_len
                if c_code == CAP_MP_BGP and len(c_val) == 4:
                    afi, _res, safi = struct.unpack("!HBB", c_val)
                    afi_safis.append((afi, safi))
                elif c_code == CAP_4BYTE_ASN and len(c_val) == 4:
                    peer_asn = struct.unpack("!I", c_val)[0]
                    four_byte_asn = True
                elif c_code == CAP_ROUTE_REFRESH:
                    route_refresh = True
        pos = p_end

    return {
        "version": version,
        "asn": peer_asn,
        "asn_2b": asn_2b,
        "hold_time": hold_time,
        "router_id": router_id,
        "four_byte_asn": four_byte_asn,
        "route_refresh": route_refresh,
        "afi_safis": afi_safis,
    }


def _encode_prefix_bytes(cidr: str, ip_version: int) -> bytes:
    """Encodes IPv4 (len + bytes) or IPv6 RFC 8956 (len + offset=0 + bytes) prefix."""
    net = ipaddress.ip_network(cidr, strict=False)
    plen = net.prefixlen
    nbytes = math.ceil(plen / 8)
    packed = net.network_address.packed[:nbytes]
    if ip_version == 6:
        return struct.pack("!BB", plen, 0) + packed
    return struct.pack("!B", plen) + packed


def _encode_int_min(value: int) -> Tuple[int, bytes]:
    """Encodes unsigned integer in minimum RFC 8955 length code (0=1B, 1=2B, 2=4B)."""
    if value <= 0xFF:
        return 0, struct.pack("!B", value)
    if value <= 0xFFFF:
        return 1, struct.pack("!H", value)
    return 2, struct.pack("!I", value)


def _encode_numeric_terms(items: List[Tuple[str, Any]]) -> bytes:
    """Encodes RFC 8955 numeric operator/value list."""
    raw_terms: List[Tuple[bool, str, int]] = []  # (is_and_prev, op_str, value)
    for op, val in items:
        if op == "range":
            lo, hi = val
            raw_terms.append((False, ">=", lo))
            raw_terms.append((True, "<=", hi))
        else:
            raw_terms.append((False, op, int(val)))

    out = b""
    op_map = {"=": 0x01, ">": 0x02, ">=": 0x03, "<": 0x04, "<=": 0x05, "!=": 0x06}
    for idx, (is_and, op_str, val) in enumerate(raw_terms):
        is_last = idx == len(raw_terms) - 1
        len_code, val_bytes = _encode_int_min(val)
        byte_op = op_map.get(op_str, 0x01)
        byte_op |= len_code << 4
        if is_and:
            byte_op |= 0x40
        if is_last:
            byte_op |= 0x80
        out += struct.pack("!B", byte_op) + val_bytes
    return out


def _encode_bitmask_terms(terms: List[Tuple[bool, bool, int]]) -> bytes:
    """
    Encodes RFC 8955 bitmask operator list.
    Each term is (match_all: bool, negate: bool, bitmask_int).
    AND bit is set on subsequent terms so all terms are logically ANDed together.
    """
    out = b""
    for idx, (match_all, negate, bitmask) in enumerate(terms):
        is_last = idx == len(terms) - 1
        is_and = idx > 0
        len_code, val_bytes = _encode_int_min(bitmask)
        op = (len_code << 4)
        if match_all:
            op |= 0x01
        if negate:
            op |= 0x02
        if is_and:
            op |= 0x40
        if is_last:
            op |= 0x80
        out += struct.pack("!B", op) + val_bytes
    return out


def encode_flowspec_nlri(match: Dict[str, Any]) -> bytes:
    """
    Encodes a normalized FlowSpec match dictionary into a length-prefixed
    RFC 8955 (IPv4) or RFC 8956 (IPv6) FlowSpec NLRI.
    Components are strictly ordered by ascending type number (1..12).
    """
    ip_ver = int(match.get("ip_version", 4))
    body = b""

    # Type 1: Destination Prefix (mandatory)
    dst_cidr = match.get("destination_prefix")
    if dst_cidr:
        body += b"\x01" + _encode_prefix_bytes(dst_cidr, ip_ver)

    # Type 2: Source Prefix
    src_cidr = match.get("source_prefix")
    if src_cidr:
        body += b"\x02" + _encode_prefix_bytes(src_cidr, ip_ver)

    # Type 3: IP Protocol
    protocols = match.get("protocols") or []
    if protocols:
        body += b"\x03" + _encode_numeric_terms([("=", int(p)) for p in protocols])

    # Type 4: Port (src or dst)
    ports_parsed = match.get("ports_parsed") or []
    if ports_parsed:
        body += b"\x04" + _encode_numeric_terms(ports_parsed)

    # Type 5: Destination Port
    dst_ports_parsed = match.get("destination_ports_parsed") or []
    if dst_ports_parsed:
        body += b"\x05" + _encode_numeric_terms(dst_ports_parsed)

    # Type 6: Source Port
    src_ports_parsed = match.get("source_ports_parsed") or []
    if src_ports_parsed:
        body += b"\x06" + _encode_numeric_terms(src_ports_parsed)

    # Type 7: ICMP Type
    icmp_type_parsed = match.get("icmp_type_parsed") or []
    if icmp_type_parsed:
        body += b"\x07" + _encode_numeric_terms(icmp_type_parsed)

    # Type 8: ICMP Code
    icmp_code_parsed = match.get("icmp_code_parsed") or []
    if icmp_code_parsed:
        body += b"\x08" + _encode_numeric_terms(icmp_code_parsed)

    # Type 9: TCP Flags
    tcp_terms_raw = match.get("tcp_flags_parsed") or []
    if tcp_terms_raw:
        bm_terms: List[Tuple[bool, bool, int]] = []
        for t in tcp_terms_raw:
            bit = int(t.get("bit") or TCP_FLAG_BITS.get(t.get("flag", ""), 0))
            if bit == 0:
                continue
            if t.get("negated"):
                # RFC 8955: NOT=1, MATCH=0 -> (pkt_flags & bit) == 0
                bm_terms.append((False, True, bit))
            else:
                # RFC 8955: NOT=0, MATCH=1 -> (pkt_flags & bit) == bit
                bm_terms.append((True, False, bit))
        if bm_terms:
            body += b"\x09" + _encode_bitmask_terms(bm_terms)

    # Type 10: Packet Length
    pkt_len_parsed = match.get("packet_lengths_parsed") or []
    if pkt_len_parsed:
        body += b"\x0a" + _encode_numeric_terms(pkt_len_parsed)

    # Type 11: DSCP
    dscp_parsed = match.get("dscp_parsed") or []
    if dscp_parsed:
        body += b"\x0b" + _encode_numeric_terms(dscp_parsed)

    # Type 12: Fragment
    frags = match.get("fragment") or []
    if frags:
        f_mask = 0
        for f in frags:
            f_mask |= FRAGMENT_FLAG_BITS.get(f, 0)
        if f_mask:
            body += b"\x0c" + _encode_bitmask_terms([(True, False, f_mask)])

    nlen = len(body)
    if nlen < 240:
        return struct.pack("!B", nlen) + body
    if nlen > 4095:
        raise ValueError(f"FlowSpec NLRI too large ({nlen} bytes).")
    return struct.pack("!H", 0xF000 | nlen) + body


def _encode_route_target_ext_comm(rt_str: str) -> bytes:
    """Encodes a Route Target string as an 8-byte RFC 8955 FlowSpec Redirect Extended Community."""
    left, right = str(rt_str).strip().split(":", 1)
    nn = int(right)
    if "." in left:
        # IPv4-address-specific: 0x8108 (FlowSpec Redirect IPv4)
        return struct.pack("!BB4sH", 0x81, 0x08, socket.inet_aton(left), nn & 0xFFFF)
    asn = int(left)
    if asn <= 0xFFFF:
        # 2-byte AS-specific: 0x8008
        return struct.pack("!BBHI", 0x80, 0x08, asn, nn & 0xFFFFFFFF)
    # 4-byte AS-specific: 0x8208
    return struct.pack("!BBIH", 0x82, 0x08, asn, nn & 0xFFFF)


def encode_flowspec_ext_communities(action: Dict[str, Any], local_asn: int = 65001) -> bytes:
    """Encodes RFC 8955 Traffic-Rate, Traffic-Action, Redirect, and Traffic-Marking extended communities."""
    atype = str(action.get("type") or "discard").lower()
    comms = b""

    if atype == "discard":
        # Traffic-Rate = 0.0 bytes/sec (drop)
        comms += struct.pack("!BBHf", 0x80, 0x06, local_asn & 0xFFFF, 0.0)
    elif atype == "rate-limit":
        bps = float(action.get("rate_limit_bytes_per_sec") or 0.0)
        comms += struct.pack("!BBHf", 0x80, 0x06, local_asn & 0xFFFF, bps)
    elif atype == "redirect-vrf":
        comms += _encode_route_target_ext_comm(action["redirect_rt"])
    elif atype == "redirect-ip":
        # RFC draft-ietf-idr-flowspec-redirect-ip (0x0800 + copy bit, fallback to generic RT-encoded NH tag)
        nh_ip = ipaddress.ip_address(action["redirect_next_hop"])
        if nh_ip.version == 4:
            comms += struct.pack("!BB4sH", 0x81, 0x08, nh_ip.packed, 0)
        else:
            # RFC 8955 cannot pack 128-bit IPv6 inside 8-byte ext-comm; emit redirect-to-IPv6 marker
            # Real deployments pair with RFC 9117 / vendor VRF RT when available.
            comms += struct.pack("!BBHI", 0x80, 0x08, local_asn & 0xFFFF, 0)
    elif atype == "mark-dscp":
        dscp = int(action.get("dscp", 0)) & 0x3F
        comms += struct.pack("!BB5sB", 0x80, 0x09, b"\x00" * 5, dscp)

    # Traffic-Action (0x8007): bit 0 (0x01) = terminal action, bit 1 (0x02) = sample
    sample = bool(action.get("sample", False))
    terminal = bool(action.get("terminal", True))
    if sample or not terminal:
        flags = (0x02 if sample else 0x00) | (0x01 if terminal else 0x00)
        comms += struct.pack("!BB5sB", 0x80, 0x07, b"\x00" * 5, flags)

    return comms


def _encode_path_attr(flags: int, type_code: int, value: bytes) -> bytes:
    if len(value) > 255:
        return struct.pack("!BBH", flags | 0x10, type_code, len(value)) + value
    return struct.pack("!BBB", flags, type_code, len(value)) + value


def _encode_common_path_attrs(
    local_asn: int,
    peer_asn: int,
    four_byte_asn: bool = True,
    local_pref: int = 100,
) -> bytes:
    attrs = b""
    # ORIGIN (1) = IGP (0)
    attrs += _encode_path_attr(0x40, 1, b"\x00")
    # AS_PATH (2)
    if local_asn == peer_asn:
        as_path_val = b""
    else:
        if four_byte_asn:
            as_path_val = struct.pack("!BBI", 2, 1, local_asn)  # AS_SEQUENCE, len=1, 4B ASN
        else:
            as_path_val = struct.pack("!BBH", 2, 1, local_asn if local_asn <= 65535 else AS_TRANS)
    attrs += _encode_path_attr(0x40, 2, as_path_val)
    # LOCAL_PREF (5) for iBGP
    if local_asn == peer_asn:
        attrs += _encode_path_attr(0x40, 5, struct.pack("!I", local_pref))
    return attrs


def encode_flowspec_update(
    match: Dict[str, Any],
    action: Dict[str, Any],
    local_asn: int,
    peer_asn: int,
    withdraw: bool = False,
    four_byte_asn: bool = True,
    local_pref: int = 100,
) -> bytes:
    """Builds a complete RFC 4271/4760/8955/8956 BGP UPDATE message for FlowSpec announce or withdraw."""
    ip_ver = int(match.get("ip_version", 4))
    afi = AFI_IPV6 if ip_ver == 6 else AFI_IPV4
    nlri = encode_flowspec_nlri(match)

    if withdraw:
        mp_unreach = struct.pack("!HB", afi, SAFI_FLOWSPEC) + nlri
        path_attrs = _encode_path_attr(0x80, 15, mp_unreach)
    else:
        path_attrs = _encode_common_path_attrs(local_asn, peer_asn, four_byte_asn, local_pref)
        ext_comms = encode_flowspec_ext_communities(action, local_asn=local_asn)
        if ext_comms:
            path_attrs += _encode_path_attr(0xC0, 16, ext_comms)
        # MP_REACH_NLRI (14): AFI, SAFI=133, NH_len=0, Reserved=0, NLRI
        mp_reach = struct.pack("!HBBB", afi, SAFI_FLOWSPEC, 0, 0) + nlri
        path_attrs += _encode_path_attr(0x80, 14, mp_reach)

    payload = struct.pack("!H", 0) + struct.pack("!H", len(path_attrs)) + path_attrs
    return encode_bgp_message(MSG_UPDATE, payload)


def encode_rtbh_update(
    match: Dict[str, Any],
    action: Dict[str, Any],
    local_asn: int,
    peer_asn: int,
    withdraw: bool = False,
    four_byte_asn: bool = True,
    local_pref: int = 100,
) -> bytes:
    """Builds a BGP-4 UPDATE for IPv4 or IPv6 RTBH (unicast /32 or /128 with blackhole community)."""
    dst_cidr = match["destination_prefix"]
    net = ipaddress.ip_network(dst_cidr, strict=False)
    ip_ver = net.version
    plen = net.prefixlen
    prefix_bytes = net.network_address.packed[: math.ceil(plen / 8)]
    nlri = struct.pack("!B", plen) + prefix_bytes

    if withdraw:
        if ip_ver == 4:
            payload = struct.pack("!H", len(nlri)) + nlri + struct.pack("!H", 0)
        else:
            mp_unreach = struct.pack("!HB", AFI_IPV6, SAFI_UNICAST) + nlri
            path_attrs = _encode_path_attr(0x80, 15, mp_unreach)
            payload = struct.pack("!H", 0) + struct.pack("!H", len(path_attrs)) + path_attrs
        return encode_bgp_message(MSG_UPDATE, payload)

    path_attrs = _encode_common_path_attrs(local_asn, peer_asn, four_byte_asn, local_pref)

    # Standard COMMUNITIES (attr 8), e.g., RFC 7999 BLACKHOLE 65535:666
    comms_list = action.get("rtbh_communities") or ["65535:666"]
    comms_bytes = b""
    for c in comms_list:
        a_s, v_s = str(c).split(":", 1)
        comms_bytes += struct.pack("!HH", int(a_s) & 0xFFFF, int(v_s) & 0xFFFF)
    if comms_bytes:
        path_attrs += _encode_path_attr(0xC0, 8, comms_bytes)

    nh_ip = ipaddress.ip_address(action.get("rtbh_next_hop") or ("100::1" if ip_ver == 6 else "192.0.2.1"))
    if ip_ver == 4:
        path_attrs += _encode_path_attr(0x40, 3, nh_ip.packed)
        payload = struct.pack("!H", 0) + struct.pack("!H", len(path_attrs)) + path_attrs + nlri
    else:
        mp_reach = struct.pack("!HBB", AFI_IPV6, SAFI_UNICAST, len(nh_ip.packed)) + nh_ip.packed + b"\x00" + nlri
        path_attrs += _encode_path_attr(0x80, 14, mp_reach)
        payload = struct.pack("!H", 0) + struct.pack("!H", len(path_attrs)) + path_attrs

    return encode_bgp_message(MSG_UPDATE, payload)


def decode_update_summary(payload: bytes) -> Dict[str, Any]:
    """Lightweight BGP UPDATE parser used for diagnostics and protocol verification tests."""
    if len(payload) < 4:
        return {"error": "truncated"}
    wd_len = struct.unpack("!H", payload[:2])[0]
    wd_routes = payload[2 : 2 + wd_len]
    pa_pos = 2 + wd_len
    pa_len = struct.unpack("!H", payload[pa_pos : pa_pos + 2])[0]
    pa_end = pa_pos + 2 + pa_len
    nlri = payload[pa_end:]

    summary: Dict[str, Any] = {
        "withdrawn_len": wd_len,
        "withdrawn_hex": wd_routes.hex(),
        "nlri_len": len(nlri),
        "nlri_hex": nlri.hex(),
        "mp_reach": None,
        "mp_unreach": None,
        "ext_communities": [],
        "communities": [],
    }
    pos = pa_pos + 2
    while pos + 3 <= pa_end:
        flags, tcode = struct.unpack("!BB", payload[pos : pos + 2])
        pos += 2
        if flags & 0x10:
            alen = struct.unpack("!H", payload[pos : pos + 2])[0]
            pos += 2
        else:
            alen = payload[pos]
            pos += 1
        val = payload[pos : pos + alen]
        pos += alen

        if tcode == 8:
            for i in range(0, len(val) - (len(val) % 4), 4):
                a, v = struct.unpack("!HH", val[i : i + 4])
                summary["communities"].append(f"{a}:{v}")
        elif tcode == 16:
            for i in range(0, len(val) - (len(val) % 8), 8):
                summary["ext_communities"].append(val[i : i + 8].hex())
        elif tcode == 14 and len(val) >= 5:
            afi, safi, nh_len = struct.unpack("!HBB", val[:4])
            nh = val[4 : 4 + nh_len]
            rem_nlri = val[4 + nh_len + 1 :]
            summary["mp_reach"] = {
                "afi": afi,
                "safi": safi,
                "nh_len": nh_len,
                "nh_hex": nh.hex(),
                "nlri_hex": rem_nlri.hex(),
            }
        elif tcode == 15 and len(val) >= 3:
            afi, safi = struct.unpack("!HB", val[:3])
            summary["mp_unreach"] = {
                "afi": afi,
                "safi": safi,
                "nlri_hex": val[3:].hex(),
            }
    return summary
