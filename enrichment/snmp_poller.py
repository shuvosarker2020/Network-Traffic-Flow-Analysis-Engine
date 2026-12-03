"""
Pure-Python Asynchronous/UDP SNMPv2c Poller for AegisFlow
Polls router sysName, ifName, ifDescr, ifAlias (Interface Description),
ifHighSpeed, ifOperStatus, ifHCInOctets, and ifHCOutOctets over UDP 161.
Zero external dependencies and 100% air-gap compliant.
"""

import socket
import struct
import time
import logging
from typing import Dict, Any, List, Tuple, Optional

logger = logging.getLogger("AegisFlow.SNMPPoller")

# Standard MIB-II / IF-MIB OIDs
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IF_SPEED = "1.3.6.1.2.1.2.2.1.5"
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
OID_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
OID_IF_HC_IN_OCTETS = "1.3.6.1.2.1.31.1.1.1.6"
OID_IF_HC_OUT_OCTETS = "1.3.6.1.2.1.31.1.1.1.10"
OID_IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"
OID_IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"


def _encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    out = []
    while length > 0:
        out.append(length & 0xFF)
        length >>= 8
    out.reverse()
    return bytes([0x80 | len(out)]) + bytes(out)


def _encode_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _encode_length(len(value)) + value


def _encode_int(val: int) -> bytes:
    if val == 0:
        return _encode_tlv(0x02, b"\x00")
    raw = []
    v = val
    while v > 0:
        raw.append(v & 0xFF)
        v >>= 8
    raw.reverse()
    if raw[0] & 0x80:
        raw.insert(0, 0x00)
    return _encode_tlv(0x02, bytes(raw))


def _encode_oid(oid_str: str) -> bytes:
    parts = [int(x) for x in oid_str.strip(".").split(".")]
    if len(parts) < 2:
        raise ValueError(f"Invalid OID: {oid_str}")
    encoded = [40 * parts[0] + parts[1]]
    for sub in parts[2:]:
        if sub == 0:
            encoded.append(0)
        else:
            chunks = []
            while sub > 0:
                chunks.append(sub & 0x7F)
                sub >>= 7
            chunks.reverse()
            for i in range(len(chunks) - 1):
                encoded.append(chunks[i] | 0x80)
            encoded.append(chunks[-1])
    return _encode_tlv(0x06, bytes(encoded))


def _decode_length(data: bytes, idx: int) -> Tuple[int, int]:
    first = data[idx]
    idx += 1
    if first < 0x80:
        return first, idx
    num_bytes = first & 0x7F
    length = int.from_bytes(data[idx:idx + num_bytes], "big")
    return length, idx + num_bytes


def _decode_oid(val_bytes: bytes) -> str:
    if not val_bytes:
        return ""
    first = val_bytes[0]
    parts = [first // 40, first % 40]
    sub = 0
    for b in val_bytes[1:]:
        sub = (sub << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(sub)
            sub = 0
    return ".".join(str(p) for p in parts)


def _decode_tlv(data: bytes, idx: int) -> Tuple[int, bytes, int]:
    tag = data[idx]
    idx += 1
    length, idx = _decode_length(data, idx)
    val = data[idx:idx + length]
    return tag, val, idx + length


def _decode_varbinds(packet: bytes) -> Tuple[int, int, List[Tuple[str, Any]]]:
    """Decodes an SNMPv2c Response PDU into (request_id, error_status, [(oid, value), ...])."""
    tag, seq_val, _ = _decode_tlv(packet, 0)
    if tag != 0x30:
        raise ValueError("Invalid SNMP sequence")
    pos = 0
    # version
    _, _, pos = _decode_tlv(seq_val, pos)
    # community
    _, _, pos = _decode_tlv(seq_val, pos)
    # PDU
    pdu_tag, pdu_val, _ = _decode_tlv(seq_val, pos)
    if pdu_tag != 0xA2:
        raise ValueError(f"Unexpected PDU tag: {hex(pdu_tag)}")

    ppos = 0
    _, req_bytes, ppos = _decode_tlv(pdu_val, ppos)
    req_id = int.from_bytes(req_bytes, "big", signed=True)
    _, err_bytes, ppos = _decode_tlv(pdu_val, ppos)
    err_status = int.from_bytes(err_bytes, "big", signed=True)
    _, _, ppos = _decode_tlv(pdu_val, ppos)  # error_index

    vb_tag, vb_list_bytes, _ = _decode_tlv(pdu_val, ppos)
    if vb_tag != 0x30:
        return req_id, err_status, []

    results: List[Tuple[str, Any]] = []
    vpos = 0
    while vpos < len(vb_list_bytes):
        _, pair_bytes, vpos = _decode_tlv(vb_list_bytes, vpos)
        ipos = 0
        _, oid_bytes, ipos = _decode_tlv(pair_bytes, ipos)
        oid_str = _decode_oid(oid_bytes)
        val_tag, val_bytes, _ = _decode_tlv(pair_bytes, ipos)

        if val_tag in (0x02, 0x41, 0x42, 0x43, 0x46):  # Integer / Counter32 / Gauge32 / TimeTicks / Counter64
            parsed_val: Any = int.from_bytes(val_bytes, "big", signed=(val_tag == 0x02))
        elif val_tag == 0x04:  # OctetString
            try:
                parsed_val = val_bytes.decode("utf-8", errors="replace").strip("\x00")
            except Exception:
                parsed_val = val_bytes.hex()
        elif val_tag in (0x80, 0x81, 0x82):  # noSuchObject / noSuchInstance / endOfMibView
            parsed_val = None
        else:
            parsed_val = None
        results.append((oid_str, parsed_val))

    return req_id, err_status, results


def _build_snmpv2c_packet(community: str, pdu_type: int, req_id: int, oids: List[str], max_repetitions: int = 25) -> bytes:
    varbinds = b"".join(
        _encode_tlv(0x30, _encode_oid(oid) + _encode_tlv(0x05, b""))
        for oid in oids
    )
    vb_seq = _encode_tlv(0x30, varbinds)
    non_repeaters = 0
    err_or_max = max_repetitions if pdu_type == 0xA5 else 0
    err_status_or_non_rep = non_repeaters if pdu_type == 0xA5 else 0

    pdu_body = (
        _encode_int(req_id)
        + _encode_int(err_status_or_non_rep)
        + _encode_int(err_or_max)
        + vb_seq
    )
    pdu = _encode_tlv(pdu_type, pdu_body)
    msg_body = _encode_int(1) + _encode_tlv(0x04, community.encode("utf-8")) + pdu
    return _encode_tlv(0x30, msg_body)


def snmp_get(ip: str, community: str, oid: str, port: int = 161, timeout: float = 2.0) -> Optional[Any]:
    req_id = int(time.time() * 1000) & 0x7FFFFFFF
    pkt = _build_snmpv2c_packet(community, 0xA0, req_id, [oid])
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (ip, port))
        resp, _ = sock.recvfrom(65535)
        _, err_status, vbs = _decode_varbinds(resp)
        if err_status == 0 and vbs:
            return vbs[0][1]
        return None
    finally:
        sock.close()


def snmp_walk(ip: str, community: str, base_oid: str, port: int = 161, timeout: float = 1.0, max_items: int = 256) -> Dict[int, Any]:
    """Walks an IF-MIB table column keyed by integer ifIndex using GetBulkRequest."""
    results: Dict[int, Any] = {}
    current_oid = base_oid
    prefix = base_oid + "."
    req_id = int(time.time() * 1000) & 0x7FFFFFFF

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        steps = 0
        while steps < 20 and len(results) < max_items:
            steps += 1
            req_id = (req_id + 1) & 0x7FFFFFFF
            pkt = _build_snmpv2c_packet(community, 0xA5, req_id, [current_oid], max_repetitions=25)
            sock.sendto(pkt, (ip, port))
            resp, _ = sock.recvfrom(65535)
            _, err_status, vbs = _decode_varbinds(resp)
            if err_status != 0 or not vbs:
                break

            reached_end = False
            for oid_str, val in vbs:
                if val is None or not oid_str.startswith(prefix):
                    reached_end = True
                    break
                try:
                    if_idx = int(oid_str[len(prefix):].split(".")[0])
                    results[if_idx] = val
                except ValueError:
                    pass
                current_oid = oid_str

            if reached_end:
                break
    finally:
        sock.close()

    return results


def _safe_walk(ip: str, community: str, oid: str, port: int, timeout: float) -> Dict[int, Any]:
    try:
        return snmp_walk(ip, community, oid, port=port, timeout=timeout)
    except Exception:
        return {}


def _format_speed_readable(speed_bps: int) -> str:
    if speed_bps >= 400_000_000_000:
        return f"{speed_bps // 1_000_000_000}GE"
    if speed_bps >= 1_000_000_000:
        return f"{speed_bps // 1_000_000_000}GE"
    if speed_bps >= 1_000_000:
        return f"{speed_bps // 1_000_000}M"
    return "1GE"


def poll_device_snmp(ip: str, community: str, port: int = 161, timeout: float = 1.0, prev_interfaces: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, Any]:
    """
    Polls a router via SNMPv2c for sysName, interface names, descriptions (ifAlias),
    speeds (ifHighSpeed / ifSpeed), operStatus, and 64-bit byte counters.
    Fails fast if sysName is unreachable.
    """
    now = time.time()
    prev_interfaces = prev_interfaces or {}

    # Fast reachability & community check first (1.0s max)
    sys_name = snmp_get(ip, community, OID_SYS_NAME, port=port, timeout=timeout)

    if_names = _safe_walk(ip, community, OID_IF_NAME, port, timeout)
    if_descrs = {} if if_names else _safe_walk(ip, community, OID_IF_DESCR, port, timeout)

    all_indices = sorted(set(if_names.keys()) | set(if_descrs.keys()))
    if not all_indices:
        return {
            "sys_name": str(sys_name).strip() if sys_name else None,
            "interface_count": 0,
            "interfaces": {},
            "polled_at": int(now),
        }

    if_aliases = _safe_walk(ip, community, OID_IF_ALIAS, port, timeout)
    if_high_speeds = _safe_walk(ip, community, OID_IF_HIGH_SPEED, port, timeout)
    if_speeds = {} if if_high_speeds else _safe_walk(ip, community, OID_IF_SPEED, port, timeout)
    if_statuses = _safe_walk(ip, community, OID_IF_OPER_STATUS, port, timeout)
    in_octets = _safe_walk(ip, community, OID_IF_HC_IN_OCTETS, port, timeout)
    out_octets = _safe_walk(ip, community, OID_IF_HC_OUT_OCTETS, port, timeout)
    interfaces: Dict[str, Dict[str, Any]] = {}

    for idx in all_indices:
        name = str(if_names.get(idx) or if_descrs.get(idx) or f"if-{idx}").strip()
        alias = str(if_aliases.get(idx) or "").strip()
        high_mbps = if_high_speeds.get(idx)
        raw_bps = if_speeds.get(idx)
        if high_mbps and int(high_mbps) > 0:
            speed_bps = int(high_mbps) * 1_000_000
        elif raw_bps and int(raw_bps) > 0:
            speed_bps = int(raw_bps)
        else:
            speed_bps = 10_000_000_000  # 10G fallback

        oper_code = if_statuses.get(idx, 1)
        oper_status = "UP" if oper_code == 1 else "DOWN"

        in_oct = in_octets.get(idx)
        out_oct = out_octets.get(idx)
        key = f"{ip}:{idx}"
        prev = prev_interfaces.get(key, {})

        snmp_in_mbps = prev.get("snmp_in_mbps", 0.0)
        snmp_out_mbps = prev.get("snmp_out_mbps", 0.0)
        snmp_in_util_pct = prev.get("snmp_in_util_pct", 0.0)
        snmp_out_util_pct = prev.get("snmp_out_util_pct", 0.0)

        prev_ts = prev.get("last_poll_ts")
        prev_in = prev.get("last_in_octets")
        prev_out = prev.get("last_out_octets")
        if prev_ts and now > prev_ts and in_oct is not None and prev_in is not None and in_oct >= prev_in:
            dt = now - prev_ts
            in_bps = ((in_oct - prev_in) * 8.0) / dt
            snmp_in_mbps = round(in_bps / 1_000_000.0, 2)
            snmp_in_util_pct = round(min(100.0, (in_bps / max(1, speed_bps)) * 100.0), 2)
        if prev_ts and now > prev_ts and out_oct is not None and prev_out is not None and out_oct >= prev_out:
            dt = now - prev_ts
            out_bps = ((out_oct - prev_out) * 8.0) / dt
            snmp_out_mbps = round(out_bps / 1_000_000.0, 2)
            snmp_out_util_pct = round(min(100.0, (out_bps / max(1, speed_bps)) * 100.0), 2)

        interfaces[key] = {
            "device_ip": ip,
            "if_index": idx,
            "name": name,
            "alias": alias or f"Interface {name}",
            "type": "SNMP-Polled",
            "speed_bps": speed_bps,
            "speed_readable": _format_speed_readable(speed_bps),
            "status": oper_status,
            "snmp_in_mbps": snmp_in_mbps,
            "snmp_out_mbps": snmp_out_mbps,
            "snmp_in_util_pct": snmp_in_util_pct,
            "snmp_out_util_pct": snmp_out_util_pct,
            "last_in_octets": in_oct,
            "last_out_octets": out_oct,
            "last_poll_ts": now,
        }

    return {
        "sys_name": str(sys_name).strip() if sys_name else None,
        "interface_count": len(interfaces),
        "interfaces": interfaces,
        "polled_at": int(now),
    }
