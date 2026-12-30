"""
Multi-Vendor BGP FlowSpec (RFC 8955 / RFC 8956) & RTBH Configuration Renderer.
Generates copy-paste and wire-ready syntax for:
  - ExaBGP, GoBGP
  - Cisco IOS-XR, Juniper Junos, Huawei NE8000 VRP, Nokia SR OS, Arista EOS, FRRouting
"""

from typing import Any, Dict, List

from mitigation.bgp_encoder import encode_flowspec_nlri
from mitigation.models import (
    PROTOCOL_NAME_MAP,
    format_numeric_spec,
    validate_and_normalize_action,
    validate_and_normalize_match,
)


def _proto_names(protocols: List[int]) -> List[str]:
    return [PROTOCOL_NAME_MAP.get(p, str(p)) for p in protocols]


def _exabgp_numeric(parsed: List[Any]) -> str:
    parts: List[str] = []
    for op, val in parsed:
        if op == "range":
            parts.append(f">={val[0]}&<={val[1]}")
        elif op == "=":
            parts.append(f"={val}")
        else:
            parts.append(f"{op}{val}")
    return " ".join(parts)


def _junos_numeric(parsed: List[Any]) -> str:
    parts: List[str] = []
    for op, val in parsed:
        if op == "range":
            parts.append(f"{val[0]}-{val[1]}")
        else:
            parts.append(f"{op}{val}" if op != "=" else str(val))
    return "[ " + " ".join(parts) + " ]" if len(parts) > 1 else (parts[0] if parts else "")


def _xr_numeric(parsed: List[Any]) -> str:
    parts: List[str] = []
    for op, val in parsed:
        if op == "range":
            parts.append(f"range {val[0]} {val[1]}")
        elif op == "=":
            parts.append(f"eq {val}")
        elif op == ">=":
            parts.append(f"ge {val}")
        elif op == "<=":
            parts.append(f"le {val}")
        elif op == ">":
            parts.append(f"gt {val}")
        elif op == "<":
            parts.append(f"lt {val}")
        else:
            parts.append(f"eq {val}")
    return " ".join(parts)


def _huawei_numeric(parsed: List[Any]) -> str:
    parts: List[str] = []
    for op, val in parsed:
        if op == "range":
            parts.append(f"range {val[0]} {val[1]}")
        elif op == "=":
            parts.append(f"eq {val}")
        elif op == ">=":
            parts.append(f"ge {val}")
        elif op == "<=":
            parts.append(f"le {val}")
        elif op == ">":
            parts.append(f"gt {val}")
        elif op == "<":
            parts.append(f"lt {val}")
        else:
            parts.append(f"eq {val}")
    return " ".join(parts)


def render_exabgp_commands(rule_id: str, match: Dict[str, Any], action: Dict[str, Any]) -> Dict[str, str]:
    dst = match["destination_prefix"]
    atype = action["type"]
    if atype == "rtbh":
        nh = action["rtbh_next_hop"]
        comms = " ".join(action.get("rtbh_communities") or ["65535:666"])
        return {
            "announce": f"announce route {dst} next-hop {nh} community [{comms}]",
            "withdraw": f"withdraw route {dst} next-hop {nh}",
        }

    m_parts = [f"destination {dst};"]
    if match.get("source_prefix"):
        m_parts.append(f"source {match['source_prefix']};")
    if match.get("protocols"):
        m_parts.append(f"protocol [ {' '.join(_proto_names(match['protocols']))} ];")
    if match.get("ports_parsed"):
        m_parts.append(f"port [ {_exabgp_numeric(match['ports_parsed'])} ];")
    if match.get("destination_ports_parsed"):
        m_parts.append(f"destination-port [ {_exabgp_numeric(match['destination_ports_parsed'])} ];")
    if match.get("source_ports_parsed"):
        m_parts.append(f"source-port [ {_exabgp_numeric(match['source_ports_parsed'])} ];")
    if match.get("icmp_type_parsed"):
        m_parts.append(f"icmp-type [ {_exabgp_numeric(match['icmp_type_parsed'])} ];")
    if match.get("icmp_code_parsed"):
        m_parts.append(f"icmp-code [ {_exabgp_numeric(match['icmp_code_parsed'])} ];")
    if match.get("tcp_flags_parsed"):
        flags = " ".join(f"!{t['flag']}" if t["negated"] else t["flag"] for t in match["tcp_flags_parsed"])
        m_parts.append(f"tcp-flags [ {flags} ];")
    if match.get("packet_lengths_parsed"):
        m_parts.append(f"packet-length [ {_exabgp_numeric(match['packet_lengths_parsed'])} ];")
    if match.get("dscp_parsed"):
        m_parts.append(f"dscp [ {_exabgp_numeric(match['dscp_parsed'])} ];")
    if match.get("fragment"):
        m_parts.append(f"fragment [ {' '.join(match['fragment'])} ];")

    t_parts: List[str] = []
    if atype == "discard":
        t_parts.append("discard;")
    elif atype == "rate-limit":
        bps = int(round(action.get("rate_limit_bytes_per_sec") or 0))
        t_parts.append(f"rate-limit {bps};")
    elif atype == "redirect-vrf":
        t_parts.append(f"redirect {action['redirect_rt']};")
    elif atype == "redirect-ip":
        t_parts.append(f"redirect {action['redirect_next_hop']};")
    elif atype == "mark-dscp":
        t_parts.append(f"mark {action['dscp']};")

    if action.get("sample"):
        t_parts.append("sample;")

    match_str = " ".join(m_parts)
    then_str = " ".join(t_parts)
    return {
        "announce": f"announce flow route {{ match {{ {match_str} }} then {{ {then_str} }} }}",
        "withdraw": f"withdraw flow route {{ match {{ {match_str} }} }}",
    }


def render_gobgp_commands(rule_id: str, match: Dict[str, Any], action: Dict[str, Any]) -> Dict[str, Any]:
    dst = match["destination_prefix"]
    ip_ver = int(match.get("ip_version", 4))
    atype = action["type"]

    if atype == "rtbh":
        fam = "ipv6" if ip_ver == 6 else "ipv4"
        nh = action["rtbh_next_hop"]
        comms = ",".join(action.get("rtbh_communities") or ["65535:666"])
        add_argv = ["gobgp", "global", "rib", "add", "-a", fam, dst, "nexthop", nh, "community", comms]
        del_argv = ["gobgp", "global", "rib", "del", "-a", fam, dst]
        return {"add_argv": add_argv, "del_argv": del_argv, "announce": " ".join(add_argv), "withdraw": " ".join(del_argv)}

    fam = "ipv6-flow" if ip_ver == 6 else "ipv4-flow"
    match_tokens = ["match", "destination", dst]
    if match.get("source_prefix"):
        match_tokens.extend(["source", match["source_prefix"]])
    if match.get("protocols"):
        match_tokens.extend(["protocol", ",".join(_proto_names(match["protocols"]))])
    if match.get("ports_parsed"):
        match_tokens.extend(["port", _exabgp_numeric(match["ports_parsed"]).replace(" ", ",")])
    if match.get("destination_ports_parsed"):
        match_tokens.extend(["destination-port", _exabgp_numeric(match["destination_ports_parsed"]).replace(" ", ",")])
    if match.get("source_ports_parsed"):
        match_tokens.extend(["source-port", _exabgp_numeric(match["source_ports_parsed"]).replace(" ", ",")])
    if match.get("tcp_flags_parsed"):
        fl = ",".join(f"!{t['flag']}" if t["negated"] else t["flag"] for t in match["tcp_flags_parsed"])
        match_tokens.extend(["tcp-flags", fl])
    if match.get("packet_lengths_parsed"):
        match_tokens.extend(["packet-length", _exabgp_numeric(match["packet_lengths_parsed"]).replace(" ", ",")])
    if match.get("dscp_parsed"):
        match_tokens.extend(["dscp", _exabgp_numeric(match["dscp_parsed"]).replace(" ", ",")])

    then_tokens = ["then"]
    if atype == "discard":
        then_tokens.append("discard")
    elif atype == "rate-limit":
        then_tokens.extend(["rate-limit", str(int(round(action.get("rate_limit_bytes_per_sec") or 0)))])
    elif atype == "redirect-vrf":
        then_tokens.extend(["redirect", action["redirect_rt"]])
    elif atype == "redirect-ip":
        then_tokens.extend(["redirect", action["redirect_next_hop"]])
    elif atype == "mark-dscp":
        then_tokens.extend(["mark", str(action["dscp"])])

    add_argv = ["gobgp", "global", "rib", "add", "-a", fam] + match_tokens + then_tokens
    del_argv = ["gobgp", "global", "rib", "del", "-a", fam] + match_tokens
    return {"add_argv": add_argv, "del_argv": del_argv, "announce": " ".join(add_argv), "withdraw": " ".join(del_argv)}


def render_cisco_iosxr(rule_id: str, match: Dict[str, Any], action: Dict[str, Any]) -> Dict[str, str]:
    dst = match["destination_prefix"]
    ip_ver = int(match.get("ip_version", 4))
    af = "ipv6" if ip_ver == 6 else "ipv4"
    atype = action["type"]
    safe_id = rule_id.replace("-", "_")

    if atype == "rtbh":
        ann = "\n".join([
            "configure",
            "router static",
            f" address-family {af} unicast",
            f"  {dst} Null0 tag 666 description AEGISFLOW_RTBH_{safe_id}",
            "commit",
        ])
        wd = "\n".join([
            "configure",
            "router static",
            f" address-family {af} unicast",
            f"  no {dst} Null0",
            "commit",
        ])
        return {"announce": ann, "withdraw": wd}

    cls_name = f"AF_CM_{safe_id}"
    pol_name = "AEGISFLOW_FLOWSPEC_POLICY"
    lines = ["configure", f"class-map type traffic match-all {cls_name}"]
    lines.append(f" match destination-address {af} {dst}")
    if match.get("source_prefix"):
        lines.append(f" match source-address {af} {match['source_prefix']}")
    if match.get("protocols"):
        lines.append(f" match protocol {' '.join(_proto_names(match['protocols']))}")
    if match.get("destination_ports_parsed"):
        lines.append(f" match destination-port {_xr_numeric(match['destination_ports_parsed'])}")
    if match.get("source_ports_parsed"):
        lines.append(f" match source-port {_xr_numeric(match['source_ports_parsed'])}")
    if match.get("tcp_flags_parsed"):
        flags = " ".join(f"{t['flag']}" for t in match["tcp_flags_parsed"] if not t["negated"])
        if flags:
            lines.append(f" match tcp-flag {flags}")
    if match.get("packet_lengths_parsed"):
        lines.append(f" match packet length {_xr_numeric(match['packet_lengths_parsed'])}")
    if match.get("dscp_parsed"):
        lines.append(f" match dscp {format_numeric_spec(match['dscp_parsed'])}")
    lines.append(" end-class-map")
    lines.append(f"policy-map type pbr {pol_name}")
    lines.append(f" class type traffic {cls_name}")
    if atype == "discard":
        lines.append("  drop")
    elif atype == "rate-limit":
        kbps = max(8, int(round(float(action.get("rate_limit_mbps", 1)) * 1000)))
        lines.append(f"  police rate {kbps} kbps conform-action transmit exceed-action drop")
    elif atype == "redirect-vrf":
        vrf = action.get("vrf_name") or action["redirect_rt"]
        lines.append(f"  redirect {af} route-target {action['redirect_rt']} ! VRF {vrf}")
    elif atype == "redirect-ip":
        lines.append(f"  redirect {af} nexthop {action['redirect_next_hop']}")
    elif atype == "mark-dscp":
        lines.append(f"  set dscp {action['dscp']}")
    lines.append(" end-policy-map")
    lines.append("flowspec")
    lines.append(f" address-family {af}")
    lines.append(f"  service-policy type pbr {pol_name}")
    lines.append("commit")

    wd = "\n".join([
        "configure",
        f"policy-map type pbr {pol_name}",
        f" no class type traffic {cls_name}",
        f"no class-map type traffic {cls_name}",
        "commit",
    ])
    return {"announce": "\n".join(lines), "withdraw": wd}


def render_juniper_junos(rule_id: str, match: Dict[str, Any], action: Dict[str, Any]) -> Dict[str, str]:
    dst = match["destination_prefix"]
    ip_ver = int(match.get("ip_version", 4))
    rib_part = "rib inet6.0 " if ip_ver == 6 else ""
    atype = action["type"]

    if atype == "rtbh":
        comms = " ".join(action.get("rtbh_communities") or ["65535:666"])
        base = f"routing-options {rib_part}static route {dst}"
        return {
            "announce": f"set {base} discard\nset {base} community [ {comms} ]\ncommit",
            "withdraw": f"delete {base}\ncommit",
        }

    base = f"routing-options {rib_part}flow route AF_{rule_id}"
    lines = [f"set {base} match destination {dst}"]
    if match.get("source_prefix"):
        lines.append(f"set {base} match source {match['source_prefix']}")
    if match.get("protocols"):
        protos = _proto_names(match["protocols"])
        lines.append(f"set {base} match protocol [ {' '.join(protos)} ]")
    if match.get("ports_parsed"):
        lines.append(f"set {base} match port {_junos_numeric(match['ports_parsed'])}")
    if match.get("destination_ports_parsed"):
        lines.append(f"set {base} match destination-port {_junos_numeric(match['destination_ports_parsed'])}")
    if match.get("source_ports_parsed"):
        lines.append(f"set {base} match source-port {_junos_numeric(match['source_ports_parsed'])}")
    if match.get("tcp_flags_parsed"):
        fl = " ".join(f"!{t['flag']}" if t["negated"] else t["flag"] for t in match["tcp_flags_parsed"])
        lines.append(f'set {base} match tcp-flags "{fl}"')
    if match.get("packet_lengths_parsed"):
        lines.append(f"set {base} match packet-length {_junos_numeric(match['packet_lengths_parsed'])}")
    if match.get("dscp_parsed"):
        lines.append(f"set {base} match dscp {_junos_numeric(match['dscp_parsed'])}")
    if match.get("fragment"):
        lines.append(f"set {base} match fragment [ {' '.join(match['fragment'])} ]")

    if atype == "discard":
        lines.append(f"set {base} then discard")
    elif atype == "rate-limit":
        bps = int(round(float(action.get("rate_limit_mbps", 1)) * 1_000_000))
        lines.append(f"set {base} then rate-limit {bps}")
    elif atype == "redirect-vrf":
        lines.append(f"set {base} then routing-instance {action.get('vrf_name') or 'SCRUB_VRF'}")
        lines.append(f"set {base} then community target:{action['redirect_rt']}")
    elif atype == "redirect-ip":
        lines.append(f"set {base} then next-hop {action['redirect_next_hop']}")
    elif atype == "mark-dscp":
        lines.append(f"set {base} then mark {action['dscp']}")
    if action.get("sample"):
        lines.append(f"set {base} then sample")
    lines.append("commit")

    return {"announce": "\n".join(lines), "withdraw": f"delete {base}\ncommit"}


def render_huawei_vrp(rule_id: str, match: Dict[str, Any], action: Dict[str, Any], local_asn: int = 65001) -> Dict[str, str]:
    dst = match["destination_prefix"]
    ip_ver = int(match.get("ip_version", 4))
    fam = "ipv6-flowspec-family" if ip_ver == 6 else "ipv4-flowspec-family"
    atype = action["type"]

    if atype == "rtbh":
        addr, plen = dst.split("/", 1)
        cmd = "ipv6 route-static" if ip_ver == 6 else "ip route-static"
        return {
            "announce": f"system-view\n{cmd} {addr} {plen} NULL0 tag 666 description AEGISFLOW_RTBH_{rule_id}\ncommit",
            "withdraw": f"system-view\nundo {cmd} {addr} {plen} NULL0\ncommit",
        }

    addr, plen = dst.split("/", 1)
    lines = ["system-view", f"bgp {local_asn}", f" {fam}", f"  route AF_{rule_id}"]
    lines.append(f"   if-match destination {addr} {plen}")
    if match.get("source_prefix"):
        s_addr, s_plen = match["source_prefix"].split("/", 1)
        lines.append(f"   if-match source {s_addr} {s_plen}")
    if match.get("protocols"):
        lines.append(f"   if-match protocol {' '.join(_proto_names(match['protocols']))}")
    if match.get("destination_ports_parsed"):
        lines.append(f"   if-match destination-port {_huawei_numeric(match['destination_ports_parsed'])}")
    if match.get("source_ports_parsed"):
        lines.append(f"   if-match source-port {_huawei_numeric(match['source_ports_parsed'])}")
    if match.get("tcp_flags_parsed"):
        fl = " ".join(f"not-{t['flag']}" if t["negated"] else t["flag"] for t in match["tcp_flags_parsed"])
        lines.append(f"   if-match tcp-flags {fl}")
    if match.get("packet_lengths_parsed"):
        lines.append(f"   if-match packet-length {_huawei_numeric(match['packet_lengths_parsed'])}")
    if match.get("dscp_parsed"):
        lines.append(f"   if-match dscp {format_numeric_spec(match['dscp_parsed'])}")

    if atype == "discard":
        lines.append("   apply deny")
    elif atype == "rate-limit":
        kbps = max(8, int(round(float(action.get("rate_limit_mbps", 1)) * 1000)))
        lines.append(f"   apply car cir {kbps}")
    elif atype == "redirect-vrf":
        lines.append(f"   apply redirect vpn-instance {action.get('vrf_name') or 'SCRUB_VRF'} ! RT {action['redirect_rt']}")
    elif atype == "redirect-ip":
        lines.append(f"   apply redirect ip-nexthop {action['redirect_next_hop']}")
    elif atype == "mark-dscp":
        lines.append(f"   apply remark-dscp {action['dscp']}")
    lines.append("commit")

    wd = f"system-view\nbgp {local_asn}\n {fam}\n  undo route AF_{rule_id}\ncommit"
    return {"announce": "\n".join(lines), "withdraw": wd}


def render_nokia_sros(rule_id: str, match: Dict[str, Any], action: Dict[str, Any]) -> Dict[str, str]:
    dst = match["destination_prefix"]
    ip_ver = int(match.get("ip_version", 4))
    ftype = "ipv6-filter" if ip_ver == 6 else "ip-filter"
    atype = action["type"]

    if atype == "rtbh":
        return {
            "announce": f"/configure router static-route-entry {dst} black-hole community 65535:666 no shutdown",
            "withdraw": f"/configure router static-route-entry {dst} shutdown",
        }

    act = "drop"
    if atype == "rate-limit":
        kbps = max(8, int(round(float(action.get("rate_limit_mbps", 1)) * 1000)))
        act = f"rate-limit {kbps}"
    elif atype == "redirect-vrf":
        act = f"forward-rt {action['redirect_rt']}"
    elif atype == "redirect-ip":
        act = f"forward next-hop {action['redirect_next_hop']}"
    elif atype == "mark-dscp":
        act = f"dscp {action['dscp']}"

    lines = [
        f"/configure filter {ftype} \"flowspec\" entry 100 description \"AF_{rule_id}\"",
        f"  match dst-ip {dst}",
    ]
    if match.get("source_prefix"):
        lines.append(f"  match src-ip {match['source_prefix']}")
    if match.get("protocols"):
        lines.append(f"  match protocol {','.join(_proto_names(match['protocols']))}")
    if match.get("destination_ports"):
        lines.append(f"  match dst-port {match['destination_ports']}")
    if match.get("source_ports"):
        lines.append(f"  match src-port {match['source_ports']}")
    lines.append(f"  action {act}")
    return {
        "announce": "\n".join(lines),
        "withdraw": f"/configure filter {ftype} \"flowspec\" no entry 100 ! AF_{rule_id}",
    }


def render_arista_eos(rule_id: str, match: Dict[str, Any], action: Dict[str, Any]) -> Dict[str, str]:
    dst = match["destination_prefix"]
    ip_ver = int(match.get("ip_version", 4))
    fam = "ipv6" if ip_ver == 6 else "ipv4"
    atype = action["type"]

    if atype == "rtbh":
        return {
            "announce": f"configure\n{fam} route {dst} Null0 tag 666 name AF_RTBH_{rule_id}\nend",
            "withdraw": f"configure\nno {fam} route {dst} Null0\nend",
        }

    lines = ["configure", "flow-spec", f" {fam} flow AF_{rule_id}", f"  destination prefix {dst}"]
    if match.get("source_prefix"):
        lines.append(f"  source prefix {match['source_prefix']}")
    if match.get("protocols"):
        lines.append(f"  protocol {' '.join(_proto_names(match['protocols']))}")
    if match.get("destination_ports"):
        lines.append(f"  destination port {match['destination_ports']}")
    if match.get("source_ports"):
        lines.append(f"  source port {match['source_ports']}")
    if match.get("tcp_flags"):
        lines.append(f"  tcp flags {match['tcp_flags']}")
    if atype == "discard":
        lines.append("  actions drop")
    elif atype == "rate-limit":
        kbps = max(8, int(round(float(action.get("rate_limit_mbps", 1)) * 1000)))
        lines.append(f"  actions police rate {kbps} kbps")
    elif atype == "redirect-vrf":
        lines.append(f"  actions redirect vrf {action.get('vrf_name') or action['redirect_rt']}")
    elif atype == "redirect-ip":
        lines.append(f"  actions redirect next-hop {action['redirect_next_hop']}")
    elif atype == "mark-dscp":
        lines.append(f"  actions mark dscp {action['dscp']}")
    lines.append("end")

    return {
        "announce": "\n".join(lines),
        "withdraw": f"configure\nflow-spec\n no {fam} flow AF_{rule_id}\nend",
    }


def render_frr(rule_id: str, match: Dict[str, Any], action: Dict[str, Any], local_asn: int = 65001) -> Dict[str, str]:
    dst = match["destination_prefix"]
    ip_ver = int(match.get("ip_version", 4))
    fam = "ipv6" if ip_ver == 6 else "ipv4"
    atype = action["type"]

    if atype == "rtbh":
        return {
            "announce": f"conf t\n{fam} route {dst} Null0 tag 666\nend",
            "withdraw": f"conf t\nno {fam} route {dst} Null0\nend",
        }

    pbr = f"AF_{rule_id}"
    lines = ["conf t", f"pbr-map {pbr} seq 10", f" match dst-ip {dst}"]
    if match.get("source_prefix"):
        lines.append(f" match src-ip {match['source_prefix']}")
    if match.get("protocols"):
        lines.append(f" match ip-protocol {_proto_names(match['protocols'])[0]}")
    if match.get("destination_ports"):
        lines.append(f" match dst-port {match['destination_ports']}")
    if atype == "discard":
        lines.append(" action drop")
    elif atype == "rate-limit":
        lines.append(f" ! FlowSpec traffic-rate {action.get('rate_limit_mbps')} Mbps")
    elif atype == "mark-dscp":
        lines.append(f" set dscp {action['dscp']}")
    lines.append("exit")
    lines.append(f"router bgp {local_asn}")
    lines.append(f" address-family {fam} flowspec")
    lines.append(f"  local-install interface any")
    lines.append("end")
    return {"announce": "\n".join(lines), "withdraw": f"conf t\nno pbr-map {pbr}\nend"}


def render_rule_all_vendors(rule: Dict[str, Any], local_asn: int = 65001) -> Dict[str, Any]:
    """Renders a FlowSpec or RTBH rule into every supported vendor syntax + RFC 8955/8956 NLRI hex."""
    rule_id = str(rule.get("rule_id") or "preview")
    raw_match = rule.get("match") or {}
    # Re-normalize so parsed arrays are always present
    match = validate_and_normalize_match(raw_match, min_v4_len=0, min_v6_len=0)
    action = validate_and_normalize_action(
        rule.get("action") or {"type": "discard"},
        ip_version=match["ip_version"],
    )

    nlri_hex = ""
    if action["type"] != "rtbh":
        try:
            nlri_hex = encode_flowspec_nlri(match).hex()
        except Exception:
            nlri_hex = ""

    return {
        "exabgp": render_exabgp_commands(rule_id, match, action),
        "gobgp": render_gobgp_commands(rule_id, match, action),
        "cisco_iosxr": render_cisco_iosxr(rule_id, match, action),
        "juniper_junos": render_juniper_junos(rule_id, match, action),
        "huawei_vrp": render_huawei_vrp(rule_id, match, action, local_asn=local_asn),
        "nokia_sros": render_nokia_sros(rule_id, match, action),
        "arista_eos": render_arista_eos(rule_id, match, action),
        "frr": render_frr(rule_id, match, action, local_asn=local_asn),
        "nlri_hex": nlri_hex,
    }


def render_router_peering_guide(peer: Dict[str, Any], local_cfg: Dict[str, Any]) -> Dict[str, str]:
    """Generates exact router-side BGP FlowSpec peering configuration tailored to a peer."""
    local_asn = int(local_cfg.get("local_asn") or 65001)
    router_id = str(local_cfg.get("router_id") or "127.0.0.1")
    listen_port = int(local_cfg.get("listen_port") or 179)
    peer_ip = str(peer.get("peer_ip") or "<ROUTER_IP>")
    peer_asn = int(peer.get("remote_asn") or local_asn)
    peer_name = str(peer.get("name") or peer_ip)

    return {
        "cisco_iosxr": "\n".join([
            f"! Cisco IOS-XR FlowSpec + RTBH Peering with AegisFlow ({peer_name})",
            f"router bgp {peer_asn}",
            f" neighbor {router_id}",
            f"  remote-as {local_asn}",
            f"  description AEGISFLOW_FLOWSPEC_CONTROLLER",
            "  address-family ipv4 flowspec",
            "   validation disable",
            "   route-policy PASS-ALL in",
            "   route-policy DENY-ALL out",
            "  address-family ipv6 flowspec",
            "   validation disable",
            "   route-policy PASS-ALL in",
            "   route-policy DENY-ALL out",
            "  address-family ipv4 unicast",
            "   route-policy AEGISFLOW_RTBH_IN in",
            "   route-policy DENY-ALL out",
            "commit",
        ]),
        "juniper_junos": "\n".join([
            f"# Juniper Junos FlowSpec + RTBH Peering with AegisFlow ({peer_name})",
            "set protocols bgp group AEGISFLOW type internal" if peer_asn == local_asn else f"set protocols bgp group AEGISFLOW type external",
            f"set protocols bgp group AEGISFLOW peer-as {local_asn}",
            f"set protocols bgp group AEGISFLOW neighbor {router_id}",
            "set protocols bgp group AEGISFLOW family inet flow no-validate PASS-FLOWSPEC",
            "set protocols bgp group AEGISFLOW family inet6 flow no-validate PASS-FLOWSPEC",
            "set protocols bgp group AEGISFLOW family inet unicast",
            "set protocols bgp group AEGISFLOW import AEGISFLOW_RTBH_IN",
            "commit",
        ]),
        "huawei_vrp": "\n".join([
            f"# Huawei NE8000 VRP FlowSpec + RTBH Peering with AegisFlow ({peer_name})",
            f"bgp {peer_asn}",
            f" peer {router_id} as-number {local_asn}",
            f" peer {router_id} description AEGISFLOW_FLOWSPEC_CONTROLLER",
            " ipv4-family flowspec",
            f"  peer {router_id} enable",
            f"  peer {router_id} validation-disable",
            " ipv6-family flowspec",
            f"  peer {router_id} enable",
            f"  peer {router_id} validation-disable",
            " ipv4-family unicast",
            f"  peer {router_id} enable",
            f"  peer {router_id} route-policy AEGISFLOW_RTBH_IN import",
            "commit",
        ]),
        "nokia_sros": "\n".join([
            f"# Nokia SR OS FlowSpec Peering with AegisFlow ({peer_name})",
            f"/configure router bgp group \"AEGISFLOW\" peer-as {local_asn}",
            f"/configure router bgp group \"AEGISFLOW\" family ipv4 flow-ipv4 flow-ipv6",
            f"/configure router bgp neighbor {router_id} group \"AEGISFLOW\"",
            f"/configure router bgp neighbor {router_id} description \"AEGISFLOW_FLOWSPEC_CONTROLLER\"",
        ]),
        "arista_eos": "\n".join([
            f"! Arista EOS FlowSpec Peering with AegisFlow ({peer_name})",
            f"router bgp {peer_asn}",
            f" neighbor {router_id} remote-as {local_asn}",
            f" neighbor {router_id} description AEGISFLOW_FLOWSPEC_CONTROLLER",
            " address-family flow-spec ipv4",
            f"  neighbor {router_id} activate",
            " address-family flow-spec ipv6",
            f"  neighbor {router_id} activate",
            "exit",
        ]),
        "frr": "\n".join([
            f"! FRRouting FlowSpec Peering with AegisFlow ({peer_name})",
            f"router bgp {peer_asn}",
            f" neighbor {router_id} remote-as {local_asn}",
            f" neighbor {router_id} port {listen_port}",
            " address-family ipv4 flowspec",
            f"  neighbor {router_id} activate",
            " exit-address-family",
            " address-family ipv6 flowspec",
            f"  neighbor {router_id} activate",
            " exit-address-family",
        ]),
        "exabgp_conf": "\n".join([
            f"# ExaBGP neighbor config pointing to AegisFlow pipe",
            f"neighbor {peer_ip} {{",
            f"    router-id {router_id};",
            f"    local-address {router_id};",
            f"    local-as {local_asn};",
            f"    peer-as {peer_asn};",
            "    family {",
            "        ipv4 flow;",
            "        ipv6 flow;",
            "        ipv4 unicast;",
            "        ipv6 unicast;",
            "    }",
            "    api {",
            "        processes [ aegisflow ];",
            "    }",
            "}",
        ]),
        "gobgp_toml": "\n".join([
            "[global.config]",
            f"  as = {local_asn}",
            f'  router-id = "{router_id}"',
            "",
            "[[neighbors]]",
            "  [neighbors.config]",
            f'    neighbor-address = "{peer_ip}"',
            f"    peer-as = {peer_asn}",
            "  [[neighbors.afi-safis]]",
            '    [neighbors.afi-safis.config] afi-safi-name = "ipv4-flowspec"',
            "  [[neighbors.afi-safis]]",
            '    [neighbors.afi-safis.config] afi-safi-name = "ipv6-flowspec"',
        ]),
    }
