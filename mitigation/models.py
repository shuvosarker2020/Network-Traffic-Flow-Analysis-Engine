"""
Carrier-Grade BGP FlowSpec (RFC 8955 / RFC 8956) & RTBH Data Models & Validation.
Pure Python standard library implementation (zero external dependencies).
"""

import hashlib
import ipaddress
import json
import re
from typing import Any, Dict, List, Optional, Tuple

MITIGATION_MODES = ("DISABLED", "DRY_RUN", "MANUAL_APPROVAL", "AUTO_MITIGATE")
RULE_ACTIONS = ("discard", "rate-limit", "redirect-vrf", "redirect-ip", "mark-dscp", "rtbh")
RULE_STATUSES = ("PENDING_APPROVAL", "ACTIVE", "DRY_RUN", "WITHDRAWN", "EXPIRED", "FAILED")
PEER_TRANSPORTS = ("native_bgp", "exabgp_pipe", "gobgp_cli", "ssh_cli", "dry_run")
PEER_VENDORS = (
    "cisco_iosxr",
    "juniper_junos",
    "huawei_vrp",
    "nokia_sros",
    "arista_eos",
    "frr",
    "exabgp",
    "gobgp",
)

PROTOCOL_MAP: Dict[str, int] = {
    "icmp": 1,
    "igmp": 2,
    "tcp": 6,
    "udp": 17,
    "gre": 47,
    "esp": 50,
    "ah": 51,
    "icmpv6": 58,
    "sctp": 132,
}
PROTOCOL_NAME_MAP: Dict[int, str] = {v: k for k, v in PROTOCOL_MAP.items()}

TCP_FLAG_BITS: Dict[str, int] = {
    "fin": 0x01,
    "syn": 0x02,
    "rst": 0x04,
    "psh": 0x08,
    "ack": 0x10,
    "urg": 0x20,
    "ece": 0x40,
    "cwr": 0x80,
}

FRAGMENT_FLAG_BITS: Dict[str, int] = {
    "dont-fragment": 0x01,
    "is-fragment": 0x02,
    "first-fragment": 0x04,
    "last-fragment": 0x08,
}
FRAGMENT_ALIASES: Dict[str, str] = {
    "df": "dont-fragment",
    "dont-fragment": "dont-fragment",
    "is-fragment": "is-fragment",
    "fragment": "is-fragment",
    "first-fragment": "first-fragment",
    "first": "first-fragment",
    "last-fragment": "last-fragment",
    "last": "last-fragment",
}

NUMERIC_OP_RE = re.compile(r"^\s*(>=|<=|!=|=|>|<)?\s*(\d+)\s*$")
RANGE_RE = re.compile(r"^\s*(\d+)\s*-\s*(\d+)\s*$")


def normalize_prefix(prefix_str: str) -> Tuple[str, int, int]:
    """
    Normalizes an IPv4/IPv6 IP or CIDR string into canonical CIDR form.
    Bare IPv4 becomes /32; bare IPv6 becomes /128.
    Returns (canonical_cidr, ip_version, prefix_len).
    """
    raw = str(prefix_str or "").strip()
    if not raw:
        raise ValueError("Prefix cannot be empty.")
    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IP prefix '{raw}': {exc}") from exc
    return str(net), net.version, net.prefixlen


def parse_numeric_spec(
    spec: Any,
    min_val: int = 0,
    max_val: int = 65535,
    field_name: str = "value",
) -> List[Tuple[str, Any]]:
    """
    Parses numeric FlowSpec filter values (single ints, lists, ranges 'a-b',
    or comparators '>=1200', '<=64', '>512', '<100', '!=0') into canonical tuples:
      - ('=', int)
      - ('>=', int) / ('<=', int) / ('>', int) / ('<', int) / ('!=', int)
      - ('range', (low, high))
    """
    if spec is None or spec == "" or spec == []:
        return []
    if isinstance(spec, (int, float)) and not isinstance(spec, bool):
        tokens = [str(int(spec))]
    elif isinstance(spec, str):
        tokens = [t.strip() for t in re.split(r"[,;\s]+", spec.strip()) if t.strip()]
    elif isinstance(spec, (list, tuple, set)):
        tokens = [str(t).strip() for t in spec if str(t).strip()]
    else:
        raise ValueError(f"Invalid {field_name} specification: {spec!r}")

    parsed: List[Tuple[str, Any]] = []
    for tok in tokens:
        m_range = RANGE_RE.match(tok)
        if m_range:
            lo, hi = int(m_range.group(1)), int(m_range.group(2))
            if lo > hi:
                lo, hi = hi, lo
            if lo < min_val or hi > max_val:
                raise ValueError(f"{field_name} range '{tok}' out of bounds ({min_val}-{max_val}).")
            parsed.append(("range", (lo, hi)))
            continue
        m_op = NUMERIC_OP_RE.match(tok)
        if not m_op:
            raise ValueError(f"Invalid {field_name} token '{tok}'.")
        op = m_op.group(1) or "="
        val = int(m_op.group(2))
        if val < min_val or val > max_val:
            raise ValueError(f"{field_name} value {val} out of bounds ({min_val}-{max_val}).")
        parsed.append((op, val))
    return parsed


def parse_port_spec(spec: Any) -> List[Tuple[str, Any]]:
    return parse_numeric_spec(spec, min_val=0, max_val=65535, field_name="port")


def format_numeric_spec(items: List[Tuple[str, Any]]) -> str:
    parts: List[str] = []
    for op, val in items:
        if op == "range":
            parts.append(f"{val[0]}-{val[1]}")
        elif op == "=":
            parts.append(str(val))
        else:
            parts.append(f"{op}{val}")
    return ",".join(parts)


def parse_protocols(spec: Any) -> List[int]:
    """Parses protocol names or numbers (e.g. 'tcp,udp', [6, 17]) into sorted unique ints."""
    if spec is None or spec == "" or spec == []:
        return []
    if isinstance(spec, int) and not isinstance(spec, bool):
        items = [spec]
    elif isinstance(spec, str):
        items = [t.strip() for t in re.split(r"[,;\s]+", spec.strip()) if t.strip()]
    elif isinstance(spec, (list, tuple, set)):
        items = list(spec)
    else:
        raise ValueError(f"Invalid protocols value: {spec!r}")

    out: List[int] = []
    seen = set()
    for item in items:
        if isinstance(item, int) and not isinstance(item, bool):
            pnum = item
        else:
            s = str(item).strip().lower()
            if not s:
                continue
            if s.isdigit():
                pnum = int(s)
            elif s in PROTOCOL_MAP:
                pnum = PROTOCOL_MAP[s]
            else:
                raise ValueError(f"Unknown protocol '{item}'.")
        if pnum < 0 or pnum > 255:
            raise ValueError(f"Protocol number {pnum} out of bounds (0-255).")
        if pnum not in seen:
            seen.add(pnum)
            out.append(pnum)
    return sorted(out)


def parse_tcp_flags(spec: Any) -> List[Dict[str, Any]]:
    """
    Parses TCP flag expressions such as 'syn & !ack', 'syn,!ack', 'syn', ['syn', '!rst'].
    Returns list of terms: {'flag': str, 'bit': int, 'negated': bool}.
    """
    if spec is None or spec == "" or spec == []:
        return []
    if isinstance(spec, str):
        cleaned = spec.strip().lower().strip("()")
        if not cleaned:
            return []
        raw_tokens = [t.strip() for t in re.split(r"[&,;\s]+", cleaned) if t.strip()]
    elif isinstance(spec, (list, tuple, set)):
        raw_tokens = [str(t).strip().lower() for t in spec if str(t).strip()]
    else:
        raise ValueError(f"Invalid tcp_flags specification: {spec!r}")

    terms: List[Dict[str, Any]] = []
    seen = set()
    for tok in raw_tokens:
        negated = False
        if tok.startswith("!") or tok.startswith("~"):
            negated = True
            tok = tok[1:].strip()
        elif tok.startswith("not-"):
            negated = True
            tok = tok[4:].strip()
        if tok not in TCP_FLAG_BITS:
            raise ValueError(f"Unknown TCP flag '{tok}'. Valid: {', '.join(TCP_FLAG_BITS.keys())}")
        key = (tok, negated)
        if key not in seen:
            seen.add(key)
            terms.append({"flag": tok, "bit": TCP_FLAG_BITS[tok], "negated": negated})
    return terms


def format_tcp_flags(terms: List[Dict[str, Any]]) -> str:
    if not terms:
        return ""
    return " & ".join(f"!{t['flag']}" if t.get("negated") else t["flag"] for t in terms)


def parse_fragment_spec(spec: Any) -> List[str]:
    if spec is None or spec == "" or spec == []:
        return []
    if isinstance(spec, str):
        raw_tokens = [t.strip().lower() for t in re.split(r"[,;\s|]+", spec.strip()) if t.strip()]
    elif isinstance(spec, (list, tuple, set)):
        raw_tokens = [str(t).strip().lower() for t in spec if str(t).strip()]
    else:
        raise ValueError(f"Invalid fragment specification: {spec!r}")

    out: List[str] = []
    for tok in raw_tokens:
        canon = FRAGMENT_ALIASES.get(tok)
        if not canon:
            raise ValueError(
                f"Unknown fragment flag '{tok}'. Valid: {', '.join(FRAGMENT_FLAG_BITS.keys())}"
            )
        if canon not in out:
            out.append(canon)
    return out


def validate_and_normalize_match(
    match: Dict[str, Any],
    min_v4_len: int = 24,
    min_v6_len: int = 48,
) -> Dict[str, Any]:
    """
    Validates and normalizes an RFC 8955 (IPv4) / RFC 8956 (IPv6) FlowSpec match dict.
    Enforces minimum prefix lengths to prevent accidental broad outages.
    """
    if not isinstance(match, dict):
        raise ValueError("Match criteria must be an object.")

    dst_raw = match.get("destination_prefix") or match.get("dst_prefix") or match.get("target_ip")
    dst_cidr, ip_ver, dst_len = normalize_prefix(dst_raw)

    if ip_ver == 4 and dst_len < min_v4_len:
        raise ValueError(
            f"IPv4 destination prefix '{dst_cidr}' is too broad (min /{min_v4_len} enforced)."
        )
    if ip_ver == 6 and dst_len < min_v6_len:
        raise ValueError(
            f"IPv6 destination prefix '{dst_cidr}' is too broad (min /{min_v6_len} enforced)."
        )

    src_raw = match.get("source_prefix") or match.get("src_prefix")
    src_cidr: Optional[str] = None
    if src_raw and str(src_raw).strip():
        src_cidr, src_ver, _ = normalize_prefix(src_raw)
        if src_ver != ip_ver:
            raise ValueError(
                f"Source prefix IPv{src_ver} does not match destination prefix IPv{ip_ver}."
            )

    protocols = parse_protocols(match.get("protocols") or match.get("protocol"))
    dst_ports = parse_port_spec(match.get("destination_ports") or match.get("dst_port"))
    src_ports = parse_port_spec(match.get("source_ports") or match.get("src_port"))
    ports = parse_port_spec(match.get("ports"))
    tcp_flags_terms = parse_tcp_flags(match.get("tcp_flags"))
    pkt_lens = parse_numeric_spec(
        match.get("packet_lengths") or match.get("packet_length"),
        min_val=0,
        max_val=65535,
        field_name="packet_length",
    )
    dscp_spec = parse_numeric_spec(match.get("dscp"), min_val=0, max_val=63, field_name="dscp")
    icmp_type = parse_numeric_spec(
        match.get("icmp_type"), min_val=0, max_val=255, field_name="icmp_type"
    )
    icmp_code = parse_numeric_spec(
        match.get("icmp_code"), min_val=0, max_val=255, field_name="icmp_code"
    )
    fragments = parse_fragment_spec(match.get("fragment") or match.get("fragments"))

    return {
        "ip_version": ip_ver,
        "destination_prefix": dst_cidr,
        "source_prefix": src_cidr,
        "protocols": protocols,
        "ports": format_numeric_spec(ports),
        "ports_parsed": ports,
        "destination_ports": format_numeric_spec(dst_ports),
        "destination_ports_parsed": dst_ports,
        "source_ports": format_numeric_spec(src_ports),
        "source_ports_parsed": src_ports,
        "icmp_type": format_numeric_spec(icmp_type),
        "icmp_type_parsed": icmp_type,
        "icmp_code": format_numeric_spec(icmp_code),
        "icmp_code_parsed": icmp_code,
        "tcp_flags": format_tcp_flags(tcp_flags_terms),
        "tcp_flags_parsed": tcp_flags_terms,
        "packet_lengths": format_numeric_spec(pkt_lens),
        "packet_lengths_parsed": pkt_lens,
        "dscp": format_numeric_spec(dscp_spec),
        "dscp_parsed": dscp_spec,
        "fragment": fragments,
    }


def compact_match_dict(match: Dict[str, Any]) -> Dict[str, Any]:
    """Returns a clean JSON-serializable view of match without internal *_parsed lists."""
    return {
        "ip_version": match.get("ip_version", 4),
        "destination_prefix": match.get("destination_prefix", ""),
        "source_prefix": match.get("source_prefix") or "",
        "protocols": list(match.get("protocols") or []),
        "ports": match.get("ports") or "",
        "destination_ports": match.get("destination_ports") or "",
        "source_ports": match.get("source_ports") or "",
        "icmp_type": match.get("icmp_type") or "",
        "icmp_code": match.get("icmp_code") or "",
        "tcp_flags": match.get("tcp_flags") or "",
        "packet_lengths": match.get("packet_lengths") or "",
        "dscp": match.get("dscp") or "",
        "fragment": list(match.get("fragment") or []),
    }


def validate_and_normalize_action(
    action: Dict[str, Any],
    defaults: Optional[Dict[str, Any]] = None,
    ip_version: int = 4,
) -> Dict[str, Any]:
    """Validates and normalizes a FlowSpec or RTBH mitigation action."""
    defaults = defaults or {}
    if isinstance(action, str):
        action = {"type": action}
    if not isinstance(action, dict):
        raise ValueError("Action must be an object.")

    raw_type = str(action.get("type") or "discard").strip().lower()
    aliases = {
        "drop": "discard",
        "block": "discard",
        "bgp_flowspec": "discard",
        "ratelimit": "rate-limit",
        "police": "rate-limit",
        "redirect": "redirect-vrf",
        "scrub": "redirect-vrf",
        "dscp": "mark-dscp",
        "blackhole": "rtbh",
    }
    atype = aliases.get(raw_type, raw_type)
    if atype not in RULE_ACTIONS:
        raise ValueError(f"Unsupported action '{atype}'. Valid: {', '.join(RULE_ACTIONS)}")

    out: Dict[str, Any] = {
        "type": atype,
        "sample": bool(action.get("sample", False)),
        "terminal": bool(action.get("terminal", True)),
    }

    if atype == "rate-limit":
        if action.get("rate_limit_mbps") is not None and str(action.get("rate_limit_mbps")).strip() != "":
            mbps = float(action["rate_limit_mbps"])
            bps_bytes = mbps * 125_000.0
        elif action.get("rate_limit_bps") is not None and str(action.get("rate_limit_bps")).strip() != "":
            # Bytes per second (RFC 8955 traffic-rate encoding)
            bps_bytes = float(action["rate_limit_bps"])
            mbps = bps_bytes / 125_000.0
        else:
            mbps = float(defaults.get("default_rate_limit_mbps", 100.0))
            bps_bytes = mbps * 125_000.0
        if mbps <= 0:
            raise ValueError("rate-limit Mbps must be greater than 0 (use 'discard' for 0).")
        out["rate_limit_mbps"] = round(mbps, 4)
        out["rate_limit_bytes_per_sec"] = round(bps_bytes, 2)

    elif atype == "redirect-vrf":
        rt = str(action.get("redirect_rt") or defaults.get("default_redirect_rt") or "").strip()
        if not rt or ":" not in rt:
            raise ValueError("redirect-vrf requires a valid Route Target (e.g. '65001:666').")
        out["redirect_rt"] = rt
        out["vrf_name"] = str(action.get("vrf_name") or "").strip()

    elif atype == "redirect-ip":
        nh_raw = str(action.get("redirect_next_hop") or "").strip()
        if not nh_raw:
            raise ValueError("redirect-ip requires 'redirect_next_hop'.")
        try:
            nh_ip = ipaddress.ip_address(nh_raw)
        except ValueError as exc:
            raise ValueError(f"Invalid redirect_next_hop '{nh_raw}': {exc}") from exc
        out["redirect_next_hop"] = str(nh_ip)

    elif atype == "mark-dscp":
        raw_dscp = action.get("dscp")
        if raw_dscp is None or str(raw_dscp).strip() == "":
            raise ValueError("mark-dscp requires 'dscp' value (0-63).")
        dscp_val = int(raw_dscp)
        if dscp_val < 0 or dscp_val > 63:
            raise ValueError("DSCP value must be between 0 and 63.")
        out["dscp"] = dscp_val

    elif atype == "rtbh":
        default_nh = (
            defaults.get("rtbh_next_hop_v6", "100::1")
            if ip_version == 6
            else defaults.get("rtbh_next_hop_v4", "192.0.2.1")
        )
        nh_raw = str(action.get("rtbh_next_hop") or default_nh).strip()
        try:
            nh_ip = ipaddress.ip_address(nh_raw)
        except ValueError as exc:
            raise ValueError(f"Invalid RTBH next-hop '{nh_raw}': {exc}") from exc
        if nh_ip.version != ip_version:
            raise ValueError(f"RTBH next-hop IPv{nh_ip.version} must match prefix IPv{ip_version}.")
        raw_comms = action.get("rtbh_communities") or defaults.get("rtbh_communities") or ["65535:666"]
        if isinstance(raw_comms, str):
            comms = [c.strip() for c in re.split(r"[,;\s]+", raw_comms) if c.strip()]
        else:
            comms = [str(c).strip() for c in raw_comms if str(c).strip()]
        for c in comms:
            if not re.match(r"^\d+:\d+$", c):
                raise ValueError(f"Invalid BGP community '{c}'. Expected format 'ASN:VALUE'.")
        out["rtbh_next_hop"] = str(nh_ip)
        out["rtbh_communities"] = comms

    return out


def compute_rule_fingerprint(match: Dict[str, Any], action_type: str) -> str:
    """Deterministic short fingerprint to deduplicate identical active rules."""
    canon = compact_match_dict(match)
    canon["action_type"] = str(action_type or "discard").lower()
    raw = json.dumps(canon, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def is_valid_private_url(url_str: str) -> bool:
    """Validates loopback or RFC 1918/4193 private destination (air-gap enforcement)."""
    import urllib.parse

    try:
        parsed = urllib.parse.urlparse(str(url_str or "").strip())
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False
        host = parsed.hostname.strip().lower()
        if host in ("localhost", "127.0.0.1", "::1"):
            return True
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except Exception:
        return False
