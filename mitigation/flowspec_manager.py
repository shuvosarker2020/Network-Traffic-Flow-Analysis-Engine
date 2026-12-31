"""
Carrier-Grade FlowSpec & RTBH Mitigation Orchestrator for AegisFlow.
Manages configuration, router peers, protection policies, guardrails/whitelists,
rule lifecycle (DRY_RUN, PENDING_APPROVAL, ACTIVE, WITHDRAWN, EXPIRED, FAILED),
TTL auto-withdrawal, emergency kill-switch, and audit trail.
"""

import ipaddress
import json
import logging
import os
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from mitigation.bgp_speaker import NativeBGPSpeaker, TransportDispatcher
from mitigation.models import (
    MITIGATION_MODES,
    PEER_TRANSPORTS,
    PEER_VENDORS,
    compact_match_dict,
    compute_rule_fingerprint,
    normalize_prefix,
    validate_and_normalize_action,
    validate_and_normalize_match,
)
from mitigation.vendor_renderers import render_router_peering_guide, render_rule_all_vendors

logger = logging.getLogger("AegisFlow.FlowSpec")

SECRET_PEER_FIELDS = ("bgp_md5_password", "ssh_password", "api_token")
MAX_AUDIT_ENTRIES = 2000
MAX_HISTORY_RULES = 200


def _atomic_write_json(path: str, data: Any):
    parent = os.path.dirname(path) or "data"
    os.makedirs(parent, exist_ok=True)
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp_path, path)
    if os.name != "nt":
        try:
            os.chmod(tmp_path, 0o600)
        except Exception:
            pass
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass


def _default_policy() -> Dict[str, Any]:
    return {
        "policy_id": "pol-default-ddos",
        "name": "Default Carrier DDoS Protection Policy",
        "enabled": True,
        "priority": 100,
        "protected_prefixes": ["0.0.0.0/0", "::/0"],
        "attack_vectors": ["TCP_SYN", "UDP_AMP", "UDP_FLOOD", "ICMP_FLOOD", "ICMPV6_FLOOD", "VOLUMETRIC"],
        "min_trigger_mbps": 0,
        "min_trigger_pps": 0,
        "action_type": "discard",
        "vector_actions": {
            "TCP_SYN": {"type": "discard"},
            "UDP_AMP": {"type": "discard"},
            "UDP_FLOOD": {"type": "rate-limit", "rate_limit_mbps": 100.0},
            "ICMP_FLOOD": {"type": "discard"},
            "ICMPV6_FLOOD": {"type": "discard"},
            "VOLUMETRIC": {"type": "rate-limit", "rate_limit_mbps": 100.0},
        },
        "rate_limit_mbps": 100.0,
        "redirect_rt": "",
        "vrf_name": "",
        "dscp": 0,
        "rtbh_escalation_mbps": 10000.0,
        "ttl_minutes": 15,
        "mode_override": "",
        "target_peer_ids": [],
    }


def _default_config(app_config: Optional[dict] = None) -> Dict[str, Any]:
    fs = (app_config or {}).get("flowspec") or {}
    raw_mode = str(fs.get("mode", "DRY_RUN")).upper()
    mode = raw_mode if raw_mode in MITIGATION_MODES else "DRY_RUN"
    default_enabled = True if mode in ("AUTO_MITIGATE", "MANUAL_APPROVAL") else False
    return {
        "enabled": bool(fs.get("enabled", default_enabled)),
        "auto_dry_run": bool(fs.get("auto_dry_run", False)),
        "mode": mode,
        "scan_interval_seconds": max(5, min(120, int(fs.get("scan_interval_seconds", 15)))),
        "local_asn": int(fs.get("local_asn", 65001)),
        "router_id": str(fs.get("router_id", "127.0.0.1")),
        "listen_enabled": bool(fs.get("listen_enabled", False)),
        "listen_host": str(fs.get("listen_host", "127.0.0.1")),
        "listen_port": int(fs.get("listen_port", 1179)),
        "default_ttl_minutes": int(fs.get("default_ttl_minutes", 15)),
        "auto_extend_while_attack_active": True,
        "hold_down_checks": 1,
        "max_active_rules": int(fs.get("max_active_rules", 200)),
        "min_ipv4_prefix_len": 24,
        "min_ipv6_prefix_len": 48,
        "default_rate_limit_mbps": 100.0,
        "default_redirect_rt": "",
        "rtbh_next_hop_v4": "192.0.2.1",
        "rtbh_next_hop_v6": "100::1",
        "rtbh_communities": ["65535:666"],
        "auto_protect_infrastructure": True,
        "whitelist_prefixes": [],
        "peers": [],
        "policies": [_default_policy()],
    }


class FlowSpecManager:
    def __init__(
        self,
        config: Optional[dict] = None,
        snmp_cache: Any = None,
        config_path: str = "data/flowspec_config.json",
        rules_path: str = "data/flowspec_rules.json",
        audit_path: str = "data/flowspec_audit.json",
    ):
        self.app_config = config or {}
        self.snmp_cache = snmp_cache
        self.config_path = config_path
        self.rules_path = rules_path
        self.audit_path = audit_path
        self._lock = threading.RLock()

        self.data: Dict[str, Any] = _default_config(self.app_config)
        self.rules: Dict[str, Dict[str, Any]] = {}
        self.audit: List[Dict[str, Any]] = []
        self._hold_down_hits: Dict[str, int] = {}

        self._load_all()

        self.bgp_speaker = NativeBGPSpeaker(active_rules_provider=self._active_rules_for_peer)
        self.dispatcher = TransportDispatcher(self.bgp_speaker)

    # ---------------- Persistence ----------------

    def _load_all(self):
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, "r", encoding="utf-8") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, dict):
                    base = _default_config(self.app_config)
                    base.update(loaded)
                    if not base.get("policies"):
                        base["policies"] = [_default_policy()]
                    self.data = base
            except Exception as exc:
                logger.warning(f"Failed to load {self.config_path}, using defaults: {exc}")
        if os.path.exists(self.rules_path):
            try:
                with open(self.rules_path, "r", encoding="utf-8") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, dict):
                    self.rules = loaded
                    had_vendor_blobs = any(bool(r.get("vendor_configs")) for r in self.rules.values() if isinstance(r, dict))
                    pruned = self._prune_rules_locked()
                    if had_vendor_blobs or pruned > 0:
                        self._save_rules()
                        logger.info(f"Compacted FlowSpec rules file (pruned={pruned}, remaining={len(self.rules)}).")
            except Exception as exc:
                logger.warning(f"Failed to load {self.rules_path}: {exc}")
        if os.path.exists(self.audit_path):
            try:
                with open(self.audit_path, "r", encoding="utf-8") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, list):
                    self.audit = loaded[-MAX_AUDIT_ENTRIES:]
            except Exception as exc:
                logger.warning(f"Failed to load {self.audit_path}: {exc}")

    def _save_config(self):
        with self._lock:
            _atomic_write_json(self.config_path, self.data)

    def _prune_rules_locked(self) -> int:
        """Keeps live ACTIVE/PENDING rules untouched and caps closed/excess DRY_RUN history."""
        max_dry = max(10, int(self.data.get("max_active_rules", 200)))
        live_ids = set()
        dry_items = []
        hist_items = []
        for rid, r in self.rules.items():
            st = (r or {}).get("status", "")
            if st in ("ACTIVE", "PENDING_APPROVAL"):
                live_ids.add(rid)
            elif st == "DRY_RUN":
                dry_items.append((rid, int(r.get("created_at") or 0)))
            else:
                hist_items.append((rid, int(r.get("updated_at") or r.get("created_at") or 0)))

        removed = 0
        if len(dry_items) > max_dry:
            dry_items.sort(key=lambda x: x[1], reverse=True)
            for rid, _ in dry_items[max_dry:]:
                self.rules.pop(rid, None)
                removed += 1
        if len(hist_items) > MAX_HISTORY_RULES:
            hist_items.sort(key=lambda x: x[1], reverse=True)
            for rid, _ in hist_items[MAX_HISTORY_RULES:]:
                self.rules.pop(rid, None)
                removed += 1
        return removed

    def _save_rules(self):
        with self._lock:
            self._prune_rules_locked()
            slim_rules = {}
            for rid, r in self.rules.items():
                if not isinstance(r, dict):
                    continue
                rc = dict(r)
                rc.pop("vendor_configs", None)
                slim_rules[rid] = rc
            _atomic_write_json(self.rules_path, slim_rules)

    def _save_audit(self):
        with self._lock:
            self.audit = self.audit[-MAX_AUDIT_ENTRIES:]
            _atomic_write_json(self.audit_path, self.audit)

    def _log_audit(self, actor: str, event: str, summary: str, rule_id: str = "", details: Optional[dict] = None):
        entry = {
            "id": f"aud-{uuid.uuid4().hex[:8]}",
            "timestamp": int(time.time()),
            "actor": str(actor or "system"),
            "event": event,
            "rule_id": rule_id,
            "summary": summary,
            "details": details or {},
        }
        with self._lock:
            self.audit.append(entry)
            if len(self.audit) > MAX_AUDIT_ENTRIES:
                self.audit = self.audit[-MAX_AUDIT_ENTRIES:]
            self._save_audit()
        return entry

    # ---------------- Speaker Lifecycle ----------------

    async def start_bgp_speaker(self):
        with self._lock:
            peers = [dict(p) for p in self.data.get("peers", [])]
            local_cfg = self._local_bgp_cfg()
        await self.bgp_speaker.start(peers, local_cfg)

    async def stop_bgp_speaker(self):
        await self.bgp_speaker.stop()

    def _local_bgp_cfg(self) -> Dict[str, Any]:
        return {
            "local_asn": self.data.get("local_asn", 65001),
            "router_id": self.data.get("router_id", "127.0.0.1"),
            "listen_enabled": bool(self.data.get("listen_enabled", False)),
            "listen_host": self.data.get("listen_host", "127.0.0.1"),
            "listen_port": int(self.data.get("listen_port", 1179)),
        }

    def _active_rules_for_peer(self, peer_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            out = []
            for r in self.rules.values():
                if r.get("status") != "ACTIVE":
                    continue
                tpeers = r.get("target_peer_ids") or []
                if not tpeers or peer_id in tpeers:
                    out.append(dict(r))
            return out

    def is_detection_enabled(self) -> bool:
        with self._lock:
            if not bool(self.data.get("enabled", False)):
                return False
            mode = str(self.data.get("mode", "DRY_RUN")).upper()
            if mode == "DISABLED":
                return False
            if mode == "DRY_RUN":
                return bool(self.data.get("auto_dry_run", False))
            return True

    async def start_engine_async(
        self,
        mode: Optional[str] = None,
        auto_dry_run: Optional[bool] = None,
        actor: str = "admin",
    ) -> Dict[str, Any]:
        with self._lock:
            self.data["enabled"] = True
            if mode is not None:
                m_up = str(mode).upper()
                if m_up not in MITIGATION_MODES:
                    raise ValueError(f"Invalid mode '{m_up}'. Valid: {', '.join(MITIGATION_MODES)}")
                self.data["mode"] = m_up
            elif self.data.get("mode") == "DISABLED":
                self.data["mode"] = "DRY_RUN"
            if auto_dry_run is not None:
                self.data["auto_dry_run"] = bool(auto_dry_run)
            self._save_config()
            peers_snap = [dict(p) for p in self.data.get("peers", [])]
            local_cfg = self._local_bgp_cfg()
        await self.bgp_speaker.start(peers_snap, local_cfg)
        self._log_audit(actor, "ENGINE_STARTED", f"FlowSpec engine started (mode={self.data['mode']}, auto_dry_run={self.data.get('auto_dry_run', False)})")
        return self.get_status()

    async def stop_engine_async(self, withdraw_active: bool = False, actor: str = "admin") -> Dict[str, Any]:
        withdrawn_count = 0
        if withdraw_active:
            wd = self.withdraw_all_rules(actor=actor, reason="ENGINE_STOPPED")
            withdrawn_count = int(wd.get("withdrawn_count") or 0)
        with self._lock:
            self.data["enabled"] = False
            self.data["auto_dry_run"] = False
            self._save_config()
        await self.bgp_speaker.stop()
        self._log_audit(actor, "ENGINE_STOPPED", f"FlowSpec engine stopped (withdrawn={withdrawn_count})")
        st = self.get_status()
        st["withdrawn_count"] = withdrawn_count
        return st

    def clear_rule_history(self, include_dry_run: bool = True, actor: str = "admin") -> Dict[str, Any]:
        """Removes EXPIRED/WITHDRAWN/FAILED (and optionally DRY_RUN) rules without touching ACTIVE rules."""
        drop_states = {"EXPIRED", "WITHDRAWN", "FAILED"}
        if include_dry_run:
            drop_states.add("DRY_RUN")
        with self._lock:
            to_del = [rid for rid, r in self.rules.items() if (r or {}).get("status") in drop_states]
            for rid in to_del:
                self.rules.pop(rid, None)
            self._save_rules()
        self._log_audit(actor, "HISTORY_CLEARED", f"Cleared {len(to_del)} historical/dry-run FlowSpec rule(s)")
        return {"removed_count": len(to_del)}

    # ---------------- Masking Helpers ----------------

    def _mask_peer(self, peer: Dict[str, Any]) -> Dict[str, Any]:
        safe = dict(peer)
        for sec in SECRET_PEER_FIELDS:
            val = safe.pop(sec, "")
            safe[f"{sec}_configured"] = bool(val)
        safe["bgp_session"] = self.bgp_speaker.get_peer_state(peer["peer_id"]) if peer.get("transport") == "native_bgp" else None
        return safe

    def _get_defaults_dict(self) -> Dict[str, Any]:
        return {
            "default_rate_limit_mbps": self.data.get("default_rate_limit_mbps", 100.0),
            "default_redirect_rt": self.data.get("default_redirect_rt", ""),
            "rtbh_next_hop_v4": self.data.get("rtbh_next_hop_v4", "192.0.2.1"),
            "rtbh_next_hop_v6": self.data.get("rtbh_next_hop_v6", "100::1"),
            "rtbh_communities": self.data.get("rtbh_communities", ["65535:666"]),
        }

    # ---------------- Guardrails ----------------

    def is_whitelisted(self, prefix_cidr: str) -> Tuple[bool, str]:
        """Prevents blocking explicitly whitelisted prefixes or critical infrastructure IPs."""
        try:
            target_net = ipaddress.ip_network(prefix_cidr, strict=False)
        except ValueError:
            return False, ""

        with self._lock:
            wl = list(self.data.get("whitelist_prefixes") or [])
            auto_infra = bool(self.data.get("auto_protect_infrastructure", True))
            peer_ips = [str(p.get("peer_ip") or "").strip() for p in self.data.get("peers", [])]
            router_id = str(self.data.get("router_id") or "").strip()

        for entry in wl:
            try:
                w_net = ipaddress.ip_network(str(entry).strip(), strict=False)
                if target_net.version == w_net.version and target_net.overlaps(w_net):
                    return True, f"Matches whitelisted prefix {w_net}"
            except ValueError:
                continue

        if auto_infra:
            infra_ips = set(peer_ips)
            if router_id and router_id != "127.0.0.1":
                infra_ips.add(router_id)
            if self.snmp_cache and hasattr(self.snmp_cache, "devices"):
                for dev in list(self.snmp_cache.devices.values()):
                    dip = str(dev.get("ip") or "").strip()
                    if dip:
                        infra_ips.add(dip)
            for ip_s in infra_ips:
                try:
                    ip_obj = ipaddress.ip_address(ip_s)
                    if ip_obj.version == target_net.version and ip_obj in target_net:
                        return True, f"Protects infrastructure/router IP {ip_s}"
                except ValueError:
                    continue

        return False, ""

    def _active_rule_count(self) -> int:
        return sum(1 for r in self.rules.values() if r.get("status") in ("ACTIVE", "DRY_RUN"))

    def _select_peers(self, target_peer_ids: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        with self._lock:
            peers = [p for p in self.data.get("peers", []) if p.get("enabled", True)]
            if target_peer_ids:
                wanted = set(target_peer_ids)
                peers = [p for p in peers if p.get("peer_id") in wanted]
            return [dict(p) for p in peers]

    # ---------------- Config & Status ----------------

    def get_config(self) -> Dict[str, Any]:
        with self._lock:
            cfg = dict(self.data)
            cfg["peers"] = [self._mask_peer(p) for p in self.data.get("peers", [])]
            cfg["policies"] = [dict(pol) for pol in self.data.get("policies", [])]
            return cfg

    def update_config(self, updates: Dict[str, Any], actor: str = "admin") -> Dict[str, Any]:
        if not isinstance(updates, dict):
            raise ValueError("Invalid FlowSpec config payload.")
        with self._lock:
            if "mode" in updates:
                mode = str(updates["mode"]).upper()
                if mode not in MITIGATION_MODES:
                    raise ValueError(f"Invalid mode '{mode}'. Valid: {', '.join(MITIGATION_MODES)}")
                self.data["mode"] = mode
            if "enabled" in updates:
                self.data["enabled"] = bool(updates["enabled"])
            if "auto_dry_run" in updates:
                self.data["auto_dry_run"] = bool(updates["auto_dry_run"])
            if "scan_interval_seconds" in updates:
                self.data["scan_interval_seconds"] = max(5, min(120, int(updates["scan_interval_seconds"])))
            if "local_asn" in updates:
                asn = int(updates["local_asn"])
                if asn <= 0 or asn > 4294967295:
                    raise ValueError("local_asn must be between 1 and 4294967295.")
                self.data["local_asn"] = asn
            if "router_id" in updates:
                rid = str(updates["router_id"]).strip()
                ipaddress.IPv4Address(rid)
                self.data["router_id"] = rid
            if "listen_enabled" in updates:
                self.data["listen_enabled"] = bool(updates["listen_enabled"])
            if "listen_host" in updates:
                self.data["listen_host"] = str(updates["listen_host"]).strip() or "127.0.0.1"
            if "listen_port" in updates:
                port = int(updates["listen_port"])
                if port < 1 or port > 65535:
                    raise ValueError("listen_port must be 1-65535.")
                self.data["listen_port"] = port
            if "default_ttl_minutes" in updates:
                self.data["default_ttl_minutes"] = max(1, min(10080, int(updates["default_ttl_minutes"])))
            if "auto_extend_while_attack_active" in updates:
                self.data["auto_extend_while_attack_active"] = bool(updates["auto_extend_while_attack_active"])
            if "hold_down_checks" in updates:
                self.data["hold_down_checks"] = max(1, min(10, int(updates["hold_down_checks"])))
            if "max_active_rules" in updates:
                self.data["max_active_rules"] = max(1, min(10000, int(updates["max_active_rules"])))
            if "min_ipv4_prefix_len" in updates:
                self.data["min_ipv4_prefix_len"] = max(8, min(32, int(updates["min_ipv4_prefix_len"])))
            if "min_ipv6_prefix_len" in updates:
                self.data["min_ipv6_prefix_len"] = max(16, min(128, int(updates["min_ipv6_prefix_len"])))
            if "default_rate_limit_mbps" in updates:
                self.data["default_rate_limit_mbps"] = max(0.1, float(updates["default_rate_limit_mbps"]))
            if "default_redirect_rt" in updates:
                self.data["default_redirect_rt"] = str(updates["default_redirect_rt"] or "").strip()
            if "rtbh_next_hop_v4" in updates:
                nh = str(updates["rtbh_next_hop_v4"]).strip()
                ipaddress.IPv4Address(nh)
                self.data["rtbh_next_hop_v4"] = nh
            if "rtbh_next_hop_v6" in updates:
                nh = str(updates["rtbh_next_hop_v6"]).strip()
                ipaddress.IPv6Address(nh)
                self.data["rtbh_next_hop_v6"] = nh
            if "rtbh_communities" in updates:
                raw_c = updates["rtbh_communities"]
                if isinstance(raw_c, str):
                    comms = [x.strip() for x in raw_c.replace(";", ",").split(",") if x.strip()]
                else:
                    comms = [str(x).strip() for x in (raw_c or []) if str(x).strip()]
                self.data["rtbh_communities"] = comms
            if "auto_protect_infrastructure" in updates:
                self.data["auto_protect_infrastructure"] = bool(updates["auto_protect_infrastructure"])
            if "whitelist_prefixes" in updates:
                raw_wl = updates["whitelist_prefixes"]
                if isinstance(raw_wl, str):
                    wl_items = [x.strip() for x in raw_wl.replace("\n", ",").split(",") if x.strip()]
                else:
                    wl_items = [str(x).strip() for x in (raw_wl or []) if str(x).strip()]
                normalized_wl = []
                for item in wl_items:
                    cidr, _, _ = normalize_prefix(item)
                    if cidr not in normalized_wl:
                        normalized_wl.append(cidr)
                self.data["whitelist_prefixes"] = normalized_wl

            self._save_config()
            peers_snap = [dict(p) for p in self.data.get("peers", [])]
            local_cfg = self._local_bgp_cfg()

        self.bgp_speaker.sync_peers(peers_snap, local_cfg)
        self._log_audit(actor, "CONFIG_UPDATED", f"FlowSpec config updated (mode={self.data['mode']})")
        return self.get_config()

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            rules_vals = list(self.rules.values())
            active = sum(1 for r in rules_vals if r.get("status") == "ACTIVE")
            dry_run = sum(1 for r in rules_vals if r.get("status") == "DRY_RUN")
            pending = sum(1 for r in rules_vals if r.get("status") == "PENDING_APPROVAL")
            failed = sum(1 for r in rules_vals if r.get("status") == "FAILED")
            peers = list(self.data.get("peers", []))
            enabled_peers = [p for p in peers if p.get("enabled", True)]
            states = self.bgp_speaker.get_all_states()
            established = sum(1 for p in enabled_peers if states.get(p["peer_id"], {}).get("state") == "ESTABLISHED")
            ready_non_bgp = sum(1 for p in enabled_peers if p.get("transport") in ("exabgp_pipe", "gobgp_cli", "dry_run"))
            return {
                "enabled": bool(self.data.get("enabled", False)),
                "auto_dry_run": bool(self.data.get("auto_dry_run", False)),
                "detection_active": self.is_detection_enabled(),
                "mode": self.data.get("mode", "DRY_RUN"),
                "speaker_running": self.bgp_speaker.is_running(),
                "local_asn": self.data.get("local_asn", 65001),
                "router_id": self.data.get("router_id", "127.0.0.1"),
                "active_rules": active,
                "dry_run_rules": dry_run,
                "pending_approvals": pending,
                "failed_rules": failed,
                "max_active_rules": self.data.get("max_active_rules", 200),
                "total_peers": len(peers),
                "enabled_peers": len(enabled_peers),
                "established_peers": established,
                "ready_peers": established + ready_non_bgp,
                "policies_count": len(self.data.get("policies", [])),
                "whitelist_count": len(self.data.get("whitelist_prefixes", [])),
            }

    # ---------------- Peer CRUD ----------------

    def list_peers(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [self._mask_peer(p) for p in self.data.get("peers", [])]

    def _validate_peer_payload(self, payload: Dict[str, Any], existing: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        name = str(payload.get("name") or (existing or {}).get("name") or "").strip()
        peer_ip = str(payload.get("peer_ip") or (existing or {}).get("peer_ip") or "").strip()
        if not peer_ip:
            raise ValueError("peer_ip is required.")
        ipaddress.ip_address(peer_ip)
        if not name:
            name = f"router-{peer_ip}"

        transport = str(payload.get("transport") or (existing or {}).get("transport") or "native_bgp").strip().lower()
        if transport not in PEER_TRANSPORTS:
            raise ValueError(f"Invalid transport '{transport}'. Valid: {', '.join(PEER_TRANSPORTS)}")

        vendor = str(payload.get("vendor") or (existing or {}).get("vendor") or "cisco_iosxr").strip().lower()
        if vendor not in PEER_VENDORS:
            raise ValueError(f"Invalid vendor '{vendor}'. Valid: {', '.join(PEER_VENDORS)}")

        remote_asn = int(payload.get("remote_asn") if payload.get("remote_asn") is not None else (existing or {}).get("remote_asn", self.data.get("local_asn", 65001)))
        if remote_asn <= 0 or remote_asn > 4294967295:
            raise ValueError("remote_asn must be between 1 and 4294967295.")

        peer_port = int(payload.get("peer_port") if payload.get("peer_port") is not None else (existing or {}).get("peer_port", 179))
        hold_time = int(payload.get("hold_time") if payload.get("hold_time") is not None else (existing or {}).get("hold_time", 90))
        ssh_port = int(payload.get("ssh_port") if payload.get("ssh_port") is not None else (existing or {}).get("ssh_port", 22))

        caps_in = payload.get("capabilities")
        if isinstance(caps_in, dict):
            caps = {
                "ipv4_flowspec": bool(caps_in.get("ipv4_flowspec", True)),
                "ipv6_flowspec": bool(caps_in.get("ipv6_flowspec", True)),
                "rtbh": bool(caps_in.get("rtbh", True)),
            }
        else:
            caps = dict((existing or {}).get("capabilities") or {"ipv4_flowspec": True, "ipv6_flowspec": True, "rtbh": True})

        peer = {
            "peer_id": (existing or {}).get("peer_id") or f"peer-{uuid.uuid4().hex[:8]}",
            "name": name,
            "peer_ip": peer_ip,
            "remote_asn": remote_asn,
            "peer_port": peer_port,
            "hold_time": hold_time,
            "vendor": vendor,
            "transport": transport,
            "enabled": bool(payload.get("enabled", (existing or {}).get("enabled", True))),
            "capabilities": caps,
            "pipe_path": str(payload.get("pipe_path") if payload.get("pipe_path") is not None else (existing or {}).get("pipe_path", "")).strip(),
            "ssh_port": ssh_port,
            "ssh_username": str(payload.get("ssh_username") if payload.get("ssh_username") is not None else (existing or {}).get("ssh_username", "")).strip(),
            "notes": str(payload.get("notes") if payload.get("notes") is not None else (existing or {}).get("notes", "")).strip(),
        }
        # Preserve secrets when omitted or blank on update
        for sec in SECRET_PEER_FIELDS:
            if sec in payload and str(payload[sec] or "").strip() != "":
                peer[sec] = str(payload[sec]).strip()
            elif existing and existing.get(sec):
                peer[sec] = existing[sec]
            else:
                peer[sec] = ""
        return peer

    def add_peer(self, payload: Dict[str, Any], actor: str = "admin") -> Dict[str, Any]:
        with self._lock:
            peer = self._validate_peer_payload(payload)
            self.data.setdefault("peers", []).append(peer)
            self._save_config()
            peers_snap = [dict(p) for p in self.data["peers"]]
            local_cfg = self._local_bgp_cfg()
        self.bgp_speaker.sync_peers(peers_snap, local_cfg)
        self._log_audit(actor, "PEER_ADDED", f"Added FlowSpec peer {peer['name']} ({peer['peer_ip']}, {peer['transport']})")
        return self._mask_peer(peer)

    def update_peer(self, peer_id: str, payload: Dict[str, Any], actor: str = "admin") -> Dict[str, Any]:
        with self._lock:
            peers = self.data.setdefault("peers", [])
            idx = next((i for i, p in enumerate(peers) if p["peer_id"] == peer_id), None)
            if idx is None:
                raise KeyError(f"Peer '{peer_id}' not found.")
            updated = self._validate_peer_payload(payload, existing=peers[idx])
            peers[idx] = updated
            self._save_config()
            peers_snap = [dict(p) for p in peers]
            local_cfg = self._local_bgp_cfg()
        self.bgp_speaker.sync_peers(peers_snap, local_cfg)
        self._log_audit(actor, "PEER_UPDATED", f"Updated FlowSpec peer {updated['name']} ({updated['peer_ip']})")
        return self._mask_peer(updated)

    def delete_peer(self, peer_id: str, actor: str = "admin") -> Dict[str, Any]:
        with self._lock:
            peers = self.data.setdefault("peers", [])
            idx = next((i for i, p in enumerate(peers) if p["peer_id"] == peer_id), None)
            if idx is None:
                raise KeyError(f"Peer '{peer_id}' not found.")
            removed = peers.pop(idx)
            self._save_config()
            peers_snap = [dict(p) for p in peers]
            local_cfg = self._local_bgp_cfg()
        self.bgp_speaker.sync_peers(peers_snap, local_cfg)
        self._log_audit(actor, "PEER_DELETED", f"Deleted FlowSpec peer {removed['name']} ({removed['peer_ip']})")
        return {"deleted": True, "peer_id": peer_id}

    def test_peer(self, peer_id: str) -> Dict[str, Any]:
        with self._lock:
            peer = next((dict(p) for p in self.data.get("peers", []) if p["peer_id"] == peer_id), None)
        if not peer:
            raise KeyError(f"Peer '{peer_id}' not found.")
        return self.dispatcher.test_peer(peer)

    def get_peer_router_config(self, peer_id: str) -> Dict[str, Any]:
        with self._lock:
            peer = next((dict(p) for p in self.data.get("peers", []) if p["peer_id"] == peer_id), None)
            local_cfg = self._local_bgp_cfg()
        if not peer:
            raise KeyError(f"Peer '{peer_id}' not found.")
        return {
            "peer_id": peer_id,
            "peer_name": peer["name"],
            "vendor": peer["vendor"],
            "configs": render_router_peering_guide(peer, local_cfg),
        }

    # ---------------- Policy CRUD ----------------

    def list_policies(self) -> List[Dict[str, Any]]:
        with self._lock:
            return sorted([dict(p) for p in self.data.get("policies", [])], key=lambda x: int(x.get("priority", 100)))

    def _validate_policy_payload(self, payload: Dict[str, Any], existing: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        name = str(payload.get("name") or (existing or {}).get("name") or "").strip()
        if not name:
            raise ValueError("Policy name is required.")
        raw_prefixes = payload.get("protected_prefixes") if payload.get("protected_prefixes") is not None else (existing or {}).get("protected_prefixes", ["0.0.0.0/0", "::/0"])
        if isinstance(raw_prefixes, str):
            plist = [x.strip() for x in raw_prefixes.replace("\n", ",").split(",") if x.strip()]
        else:
            plist = [str(x).strip() for x in (raw_prefixes or []) if str(x).strip()]
        norm_prefixes = []
        for p in plist:
            cidr, _, _ = normalize_prefix(p)
            norm_prefixes.append(cidr)
        if not norm_prefixes:
            norm_prefixes = ["0.0.0.0/0", "::/0"]

        vectors = payload.get("attack_vectors") if payload.get("attack_vectors") is not None else (existing or {}).get("attack_vectors", ["TCP_SYN", "UDP_AMP", "UDP_FLOOD", "ICMP_FLOOD", "ICMPV6_FLOOD", "VOLUMETRIC"])
        if isinstance(vectors, str):
            vectors = [x.strip().upper() for x in vectors.split(",") if x.strip()]
        else:
            vectors = [str(x).strip().upper() for x in vectors if str(x).strip()]

        mode_ov = str(payload.get("mode_override") if payload.get("mode_override") is not None else (existing or {}).get("mode_override", "")).upper().strip()
        if mode_ov and mode_ov not in MITIGATION_MODES:
            raise ValueError(f"Invalid mode_override '{mode_ov}'.")

        return {
            "policy_id": (existing or {}).get("policy_id") or f"pol-{uuid.uuid4().hex[:8]}",
            "name": name,
            "enabled": bool(payload.get("enabled", (existing or {}).get("enabled", True))),
            "priority": int(payload.get("priority") if payload.get("priority") is not None else (existing or {}).get("priority", 100)),
            "protected_prefixes": norm_prefixes,
            "attack_vectors": vectors,
            "min_trigger_mbps": max(0.0, float(payload.get("min_trigger_mbps") if payload.get("min_trigger_mbps") is not None else (existing or {}).get("min_trigger_mbps", 0))),
            "min_trigger_pps": max(0.0, float(payload.get("min_trigger_pps") if payload.get("min_trigger_pps") is not None else (existing or {}).get("min_trigger_pps", 0))),
            "action_type": str(payload.get("action_type") or (existing or {}).get("action_type") or "discard").strip().lower(),
            "vector_actions": payload.get("vector_actions") if isinstance(payload.get("vector_actions"), dict) else dict((existing or {}).get("vector_actions") or {}),
            "rate_limit_mbps": max(0.1, float(payload.get("rate_limit_mbps") if payload.get("rate_limit_mbps") is not None else (existing or {}).get("rate_limit_mbps", 100.0))),
            "redirect_rt": str(payload.get("redirect_rt") if payload.get("redirect_rt") is not None else (existing or {}).get("redirect_rt", "")).strip(),
            "vrf_name": str(payload.get("vrf_name") if payload.get("vrf_name") is not None else (existing or {}).get("vrf_name", "")).strip(),
            "dscp": int(payload.get("dscp") if payload.get("dscp") is not None else (existing or {}).get("dscp", 0)),
            "rtbh_escalation_mbps": max(0.0, float(payload.get("rtbh_escalation_mbps") if payload.get("rtbh_escalation_mbps") is not None else (existing or {}).get("rtbh_escalation_mbps", 10000.0))),
            "ttl_minutes": max(1, min(10080, int(payload.get("ttl_minutes") if payload.get("ttl_minutes") is not None else (existing or {}).get("ttl_minutes", 15)))),
            "mode_override": mode_ov,
            "target_peer_ids": list(payload.get("target_peer_ids") if payload.get("target_peer_ids") is not None else (existing or {}).get("target_peer_ids", [])),
        }

    def add_policy(self, payload: Dict[str, Any], actor: str = "admin") -> Dict[str, Any]:
        with self._lock:
            pol = self._validate_policy_payload(payload)
            self.data.setdefault("policies", []).append(pol)
            self._save_config()
        self._log_audit(actor, "POLICY_ADDED", f"Added protection policy '{pol['name']}'")
        return pol

    def update_policy(self, policy_id: str, payload: Dict[str, Any], actor: str = "admin") -> Dict[str, Any]:
        with self._lock:
            pols = self.data.setdefault("policies", [])
            idx = next((i for i, p in enumerate(pols) if p["policy_id"] == policy_id), None)
            if idx is None:
                raise KeyError(f"Policy '{policy_id}' not found.")
            updated = self._validate_policy_payload(payload, existing=pols[idx])
            pols[idx] = updated
            self._save_config()
        self._log_audit(actor, "POLICY_UPDATED", f"Updated protection policy '{updated['name']}'")
        return updated

    def delete_policy(self, policy_id: str, actor: str = "admin") -> Dict[str, Any]:
        with self._lock:
            pols = self.data.setdefault("policies", [])
            idx = next((i for i, p in enumerate(pols) if p["policy_id"] == policy_id), None)
            if idx is None:
                raise KeyError(f"Policy '{policy_id}' not found.")
            removed = pols.pop(idx)
            self._save_config()
        self._log_audit(actor, "POLICY_DELETED", f"Deleted protection policy '{removed['name']}'")
        return {"deleted": True, "policy_id": policy_id}

    # ---------------- Rule Matching & Lifecycle ----------------

    def list_rules(self, status: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            local_asn = int(self.data.get("local_asn", 65001))
            items = list(self.rules.values())
            if status and status.upper() != "ALL":
                wanted = status.upper()
                items = [r for r in items if r.get("status") == wanted]
            items.sort(key=lambda x: x.get("created_at", 0), reverse=True)
            out = []
            for r in items[:limit]:
                rc = dict(r)
                if not rc.get("vendor_configs"):
                    try:
                        rc["vendor_configs"] = render_rule_all_vendors(rc, local_asn=local_asn)
                    except Exception:
                        rc["vendor_configs"] = {}
                out.append(rc)
            return out

    def get_mitigation_state_for_target(self, target_ip: str) -> Dict[str, Any]:
        """Returns current mitigation status for an attack card in the DDoS Radar."""
        try:
            cidr, _, _ = normalize_prefix(target_ip)
        except ValueError:
            return {"mitigation_state": "UNMITIGATED", "mitigation_rule_id": None}
        wl, wl_reason = self.is_whitelisted(cidr)
        if wl:
            return {"mitigation_state": "WHITELISTED", "mitigation_rule_id": None, "whitelist_reason": wl_reason}

        with self._lock:
            priority_order = ("ACTIVE", "PENDING_APPROVAL", "DRY_RUN", "FAILED")
            best = None
            for r in self.rules.values():
                if r.get("status") not in priority_order:
                    continue
                if r.get("match", {}).get("destination_prefix") == cidr:
                    if best is None or priority_order.index(r["status"]) < priority_order.index(best["status"]):
                        best = r
            if best:
                return {"mitigation_state": best["status"], "mitigation_rule_id": best["rule_id"]}
        return {"mitigation_state": "UNMITIGATED", "mitigation_rule_id": None}

    def create_and_deploy_rule(
        self,
        payload: Dict[str, Any],
        actor: str = "admin",
        force_mode: Optional[str] = None,
        skip_whitelist: bool = False,
    ) -> Dict[str, Any]:
        with self._lock:
            min_v4 = int(self.data.get("min_ipv4_prefix_len", 24))
            min_v6 = int(self.data.get("min_ipv6_prefix_len", 48))
            max_rules = int(self.data.get("max_active_rules", 200))
            local_asn = int(self.data.get("local_asn", 65001))
            default_ttl = int(self.data.get("default_ttl_minutes", 15))
            defaults = self._get_defaults_dict()

        raw_match = payload.get("match") if isinstance(payload.get("match"), dict) else {}
        if not raw_match.get("destination_prefix") and payload.get("target_ip"):
            raw_match = dict(raw_match)
            raw_match["destination_prefix"] = payload["target_ip"]

        norm_match = validate_and_normalize_match(raw_match, min_v4_len=min_v4, min_v6_len=min_v6)
        dst_cidr = norm_match["destination_prefix"]

        if not skip_whitelist:
            wl, reason = self.is_whitelisted(dst_cidr)
            if wl:
                raise ValueError(f"Target {dst_cidr} is protected by guardrail: {reason}")

        raw_action = payload.get("action") if isinstance(payload.get("action"), dict) else {"type": payload.get("action") or "discard"}
        if payload.get("rate_limit_mbps") is not None and "rate_limit_mbps" not in raw_action:
            raw_action = dict(raw_action, rate_limit_mbps=payload["rate_limit_mbps"])
        if payload.get("redirect_rt") and "redirect_rt" not in raw_action:
            raw_action = dict(raw_action, redirect_rt=payload["redirect_rt"])
        if payload.get("dscp") is not None and "dscp" not in raw_action:
            raw_action = dict(raw_action, dscp=payload["dscp"])

        norm_action = validate_and_normalize_action(raw_action, defaults=defaults, ip_version=norm_match["ip_version"])
        ttl_min = max(1, min(10080, int(payload.get("ttl_minutes") or default_ttl)))
        now = int(time.time())
        fp = compute_rule_fingerprint(norm_match, norm_action["type"])

        effective_mode = (force_mode or self.data.get("mode") or "DRY_RUN").upper()
        if effective_mode == "DISABLED":
            raise ValueError("FlowSpec engine mode is DISABLED.")

        with self._lock:
            # Check active capacity
            if self._active_rule_count() >= max_rules and effective_mode in ("AUTO_MITIGATE", "DRY_RUN"):
                raise ValueError(f"TCAM guardrail reached: max_active_rules ({max_rules}) active.")

            rule_id = f"fs-{uuid.uuid4().hex[:8]}"
            target_peer_ids = list(payload.get("target_peer_ids") or payload.get("peer_ids") or [])
            rule: Dict[str, Any] = {
                "rule_id": rule_id,
                "fingerprint": fp,
                "alert_id": str(payload.get("alert_id") or ""),
                "policy_id": str(payload.get("policy_id") or ""),
                "attack_type": str(payload.get("attack_type") or "Manual Mitigation"),
                "attack_vector": str(payload.get("attack_vector") or "MANUAL"),
                "source": "MANUAL" if actor != "auto-detector" else "AUTO",
                "created_by": actor,
                "created_at": now,
                "updated_at": now,
                "expires_at": now + ttl_min * 60,
                "ttl_minutes": ttl_min,
                "match": compact_match_dict(norm_match),
                "action": norm_action,
                "target_peer_ids": target_peer_ids,
                "status": "PENDING_APPROVAL",
                "delivery": [],
                "reason": str(payload.get("reason") or ""),
                "vendor_configs": {},
            }
            rule["vendor_configs"] = render_rule_all_vendors(rule, local_asn=local_asn)

        if effective_mode == "MANUAL_APPROVAL":
            rule["status"] = "PENDING_APPROVAL"
            with self._lock:
                self.rules[rule_id] = rule
                self._save_rules()
            self._log_audit(actor, "RULE_STAGED", f"Staged {norm_action['type']} rule {rule_id} for {dst_cidr} (awaiting approval)", rule_id)
            return rule

        if effective_mode == "DRY_RUN":
            rule["status"] = "DRY_RUN"
            rule["delivery"] = [{"peer_id": "dry-run", "peer_name": "Simulation / Dry-Run", "transport": "dry_run", "ok": True, "status": "DRY_RUN_OK"}]
            with self._lock:
                self.rules[rule_id] = rule
                self._save_rules()
            self._log_audit(actor, "RULE_DRY_RUN", f"Dry-run {norm_action['type']} rule {rule_id} for {dst_cidr}", rule_id)
            return rule

        # AUTO_MITIGATE (or explicit manual deploy)
        return self._announce_and_persist_rule(rule, actor=actor)

    def _announce_and_persist_rule(self, rule: Dict[str, Any], actor: str) -> Dict[str, Any]:
        peers = self._select_peers(rule.get("target_peer_ids") or None)
        local_asn = int(self.data.get("local_asn", 65001))
        delivery_results = []
        any_ok = False
        if not peers:
            # No enabled peers configured yet -> mark FAILED with clear operator hint
            delivery_results.append({
                "peer_id": "none",
                "peer_name": "No enabled peers",
                "transport": "none",
                "ok": False,
                "status": "NO_PEERS_CONFIGURED",
                "error": "Add and enable at least one FlowSpec router peer in Router Peers tab.",
            })
        else:
            for peer in peers:
                res = self.dispatcher.dispatch_rule(peer, rule, local_asn=local_asn, withdraw=False)
                delivery_results.append(res)
                if res.get("ok"):
                    any_ok = True

        rule["delivery"] = delivery_results
        rule["updated_at"] = int(time.time())
        rule["status"] = "ACTIVE" if any_ok else "FAILED"
        with self._lock:
            self.rules[rule["rule_id"]] = rule
            self._save_rules()
        self._log_audit(
            actor,
            "RULE_ANNOUNCED" if any_ok else "RULE_ANNOUNCE_FAILED",
            f"{'Announced' if any_ok else 'Failed announcing'} {rule['action']['type']} {rule['rule_id']} -> {rule['match']['destination_prefix']} ({len(delivery_results)} peer(s))",
            rule["rule_id"],
            {"delivery": delivery_results},
        )
        return rule

    def approve_rule(self, rule_id: str, actor: str = "admin") -> Dict[str, Any]:
        with self._lock:
            rule = self.rules.get(rule_id)
            if not rule:
                raise KeyError(f"Rule '{rule_id}' not found.")
            if rule.get("status") not in ("PENDING_APPROVAL", "DRY_RUN", "FAILED"):
                raise ValueError(f"Rule '{rule_id}' in state '{rule.get('status')}' cannot be approved.")
            now = int(time.time())
            rule["expires_at"] = now + int(rule.get("ttl_minutes", 15)) * 60
            rule_copy = dict(rule)
        return self._announce_and_persist_rule(rule_copy, actor=actor)

    def withdraw_rule(self, rule_id: str, actor: str = "admin", reason: str = "MANUAL_WITHDRAW", final_status: str = "WITHDRAWN") -> Dict[str, Any]:
        with self._lock:
            rule = self.rules.get(rule_id)
            if not rule:
                raise KeyError(f"Rule '{rule_id}' not found.")
            if rule.get("status") in ("WITHDRAWN", "EXPIRED"):
                return dict(rule)
            was_active = rule.get("status") == "ACTIVE"
            rule_copy = dict(rule)

        withdrawal_results = []
        if was_active:
            local_asn = int(self.data.get("local_asn", 65001))
            peers = self._select_peers(rule_copy.get("target_peer_ids") or None)
            for peer in peers:
                res = self.dispatcher.dispatch_rule(peer, rule_copy, local_asn=local_asn, withdraw=True)
                withdrawal_results.append(res)

        with self._lock:
            rule = self.rules[rule_id]
            rule["status"] = final_status
            rule["withdrawn_at"] = int(time.time())
            rule["updated_at"] = int(time.time())
            rule["reason"] = reason
            if withdrawal_results:
                rule["withdrawal_delivery"] = withdrawal_results
            self._save_rules()
            out = dict(rule)

        self._log_audit(actor, f"RULE_{final_status}", f"{final_status} rule {rule_id} ({rule_copy['match']['destination_prefix']}) — {reason}", rule_id)
        return out

    def extend_rule(self, rule_id: str, extra_minutes: int = 15, actor: str = "admin") -> Dict[str, Any]:
        extra_minutes = max(1, min(1440, int(extra_minutes)))
        with self._lock:
            rule = self.rules.get(rule_id)
            if not rule:
                raise KeyError(f"Rule '{rule_id}' not found.")
            base = max(int(time.time()), int(rule.get("expires_at") or time.time()))
            rule["expires_at"] = base + extra_minutes * 60
            rule["ttl_minutes"] = int(rule.get("ttl_minutes", 15)) + extra_minutes
            rule["updated_at"] = int(time.time())
            self._save_rules()
            out = dict(rule)
        self._log_audit(actor, "RULE_EXTENDED", f"Extended rule {rule_id} by +{extra_minutes}m", rule_id)
        return out

    def withdraw_all_rules(self, actor: str = "admin", reason: str = "EMERGENCY_KILL_SWITCH") -> Dict[str, Any]:
        with self._lock:
            targets = [rid for rid, r in self.rules.items() if r.get("status") in ("ACTIVE", "PENDING_APPROVAL", "DRY_RUN")]
        withdrawn = []
        for rid in targets:
            withdrawn.append(self.withdraw_rule(rid, actor=actor, reason=reason, final_status="WITHDRAWN"))
        self._log_audit(actor, "EMERGENCY_WITHDRAW_ALL", f"Withdrew {len(withdrawn)} active/pending rules ({reason})")
        return {"withdrawn_count": len(withdrawn), "rule_ids": targets}

    def expire_due_rules(self) -> List[Dict[str, Any]]:
        now = int(time.time())
        with self._lock:
            due_ids = [
                rid for rid, r in self.rules.items()
                if r.get("status") in ("ACTIVE", "DRY_RUN", "PENDING_APPROVAL")
                and int(r.get("expires_at") or 0) > 0
                and int(r.get("expires_at")) <= now
            ]
        expired = []
        for rid in due_ids:
            expired.append(self.withdraw_rule(rid, actor="ttl-timer", reason="TTL_EXPIRED", final_status="EXPIRED"))
        return expired

    # ---------------- Automated Attack Evaluation ----------------

    def _match_policy(self, target_cidr: str, vector: str, mbps: float, pps: float) -> Optional[Dict[str, Any]]:
        target_net = ipaddress.ip_network(target_cidr, strict=False)
        for pol in self.list_policies():
            if not pol.get("enabled", True):
                continue
            vecs = set(pol.get("attack_vectors") or [])
            if vecs and vector.upper() not in vecs:
                continue
            if mbps < float(pol.get("min_trigger_mbps") or 0):
                continue
            if pps < float(pol.get("min_trigger_pps") or 0):
                continue
            matched_prefix = False
            for p_str in pol.get("protected_prefixes") or []:
                try:
                    pnet = ipaddress.ip_network(p_str, strict=False)
                    if pnet.version == target_net.version and target_net.subnet_of(pnet):
                        matched_prefix = True
                        break
                except ValueError:
                    continue
            if matched_prefix:
                return pol
        return None

    def evaluate_detected_attacks(
        self,
        attacks: List[Dict[str, Any]],
        emit_event_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> List[Dict[str, Any]]:
        if not self.is_detection_enabled():
            return []
        global_mode = self.data.get("mode", "DRY_RUN")
        hold_down = int(self.data.get("hold_down_checks", 1))
        auto_extend = bool(self.data.get("auto_extend_while_attack_active", True))
        seen_keys = set()
        events: List[Dict[str, Any]] = []

        for att in attacks:
            target_ip = str(att.get("target_ip") or "").strip()
            if not target_ip:
                continue
            try:
                dst_cidr, ip_ver, _ = normalize_prefix(target_ip)
            except ValueError:
                continue

            vector = str(att.get("attack_vector") or "VOLUMETRIC").upper()
            mbps = float(att.get("mbps") or (att.get("metric_value") if att.get("unit") == "Mbps" else 0) or 0)
            pps = float(att.get("pps") or (att.get("metric_value") if att.get("unit") == "PPS" else 0) or 0)
            hold_key = f"{dst_cidr}:{vector}"
            seen_keys.add(hold_key)

            wl, wl_reason = self.is_whitelisted(dst_cidr)
            if wl:
                self._log_audit("auto-detector", "GUARDRAIL_WHITELIST", f"Skipped {dst_cidr} ({vector}): {wl_reason}")
                continue

            pol = self._match_policy(dst_cidr, vector, mbps, pps)
            if not pol:
                continue

            # Hold-down counter check
            self._hold_down_hits[hold_key] = self._hold_down_hits.get(hold_key, 0) + 1
            if self._hold_down_hits[hold_key] < hold_down:
                continue

            # Build surgical match criteria from detector metadata
            rec_match = dict(att.get("recommended_match") or {})
            rec_match["destination_prefix"] = dst_cidr

            # Determine action (with RTBH escalation support)
            escalate_mbps = float(pol.get("rtbh_escalation_mbps") or 0)
            if escalate_mbps > 0 and mbps >= escalate_mbps:
                action_cfg = {"type": "rtbh"}
            else:
                vec_acts = pol.get("vector_actions") or {}
                if vector in vec_acts and isinstance(vec_acts[vector], dict):
                    action_cfg = dict(vec_acts[vector])
                else:
                    action_cfg = {"type": pol.get("action_type", "discard")}
                if action_cfg.get("type") == "rate-limit" and "rate_limit_mbps" not in action_cfg:
                    action_cfg["rate_limit_mbps"] = pol.get("rate_limit_mbps", self.data.get("default_rate_limit_mbps", 100.0))
                if action_cfg.get("type") == "redirect-vrf":
                    action_cfg.setdefault("redirect_rt", pol.get("redirect_rt") or self.data.get("default_redirect_rt", ""))
                    action_cfg.setdefault("vrf_name", pol.get("vrf_name", ""))
                if action_cfg.get("type") == "mark-dscp":
                    action_cfg.setdefault("dscp", pol.get("dscp", 0))

            try:
                norm_m = validate_and_normalize_match(rec_match, min_v4_len=int(self.data.get("min_ipv4_prefix_len", 24)), min_v6_len=int(self.data.get("min_ipv6_prefix_len", 48)))
                norm_a = validate_and_normalize_action(action_cfg, defaults=self._get_defaults_dict(), ip_version=ip_ver)
                fp = compute_rule_fingerprint(norm_m, norm_a["type"])
            except ValueError as exc:
                self._log_audit("auto-detector", "RULE_REJECTED", f"Rejected auto rule for {dst_cidr}: {exc}")
                continue

            # Deduplicate against already active / pending / dry-run rule
            existing_rule = None
            with self._lock:
                for r in self.rules.values():
                    if r.get("fingerprint") == fp and r.get("status") in ("ACTIVE", "PENDING_APPROVAL", "DRY_RUN"):
                        existing_rule = r
                        break
                if existing_rule:
                    if auto_extend and existing_rule.get("status") in ("ACTIVE", "DRY_RUN"):
                        ttl = int(pol.get("ttl_minutes") or self.data.get("default_ttl_minutes", 15))
                        now_ts = int(time.time())
                        new_exp = now_ts + ttl * 60
                        old_exp = int(existing_rule.get("expires_at") or 0)
                        if (new_exp - old_exp) >= 60:
                            existing_rule["expires_at"] = new_exp
                            existing_rule["updated_at"] = now_ts
                            self._save_rules()
                    continue

            eff_mode = pol.get("mode_override") or global_mode
            if eff_mode == "DISABLED":
                continue

            try:
                rule = self.create_and_deploy_rule(
                    payload={
                        "alert_id": att.get("alert_id", ""),
                        "policy_id": pol["policy_id"],
                        "attack_type": att.get("attack_type", vector),
                        "attack_vector": vector,
                        "match": compact_match_dict(norm_m),
                        "action": norm_a,
                        "ttl_minutes": pol.get("ttl_minutes", self.data.get("default_ttl_minutes", 15)),
                        "target_peer_ids": pol.get("target_peer_ids") or [],
                        "reason": f"Auto-matched policy '{pol['name']}'",
                    },
                    actor="auto-detector",
                    force_mode=eff_mode,
                )
                events.append(rule)
                if emit_event_cb:
                    emit_event_cb({"action": rule["status"], "rule": rule})
            except Exception as exc:
                self._log_audit("auto-detector", "AUTO_MITIGATE_ERROR", f"Auto-mitigation error for {dst_cidr}: {exc}")

        # Decay hold-down counters for targets no longer seen
        for k in list(self._hold_down_hits.keys()):
            if k not in seen_keys:
                self._hold_down_hits.pop(k, None)

        return events

    # ---------------- Preview & Audit ----------------

    def preview_rule(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        raw_match = payload.get("match") if isinstance(payload.get("match"), dict) else {}
        if not raw_match.get("destination_prefix") and payload.get("target_ip"):
            raw_match = dict(raw_match, destination_prefix=payload["target_ip"])
        norm_match = validate_and_normalize_match(
            raw_match,
            min_v4_len=int(self.data.get("min_ipv4_prefix_len", 24)),
            min_v6_len=int(self.data.get("min_ipv6_prefix_len", 48)),
        )
        raw_action = payload.get("action") if isinstance(payload.get("action"), dict) else {"type": payload.get("action") or "discard"}
        norm_action = validate_and_normalize_action(
            raw_action, defaults=self._get_defaults_dict(), ip_version=norm_match["ip_version"]
        )
        wl, wl_reason = self.is_whitelisted(norm_match["destination_prefix"])
        tmp_rule = {
            "rule_id": payload.get("rule_id") or "preview",
            "match": compact_match_dict(norm_match),
            "action": norm_action,
        }
        return {
            "match": tmp_rule["match"],
            "action": norm_action,
            "whitelisted": wl,
            "whitelist_reason": wl_reason,
            "configs": render_rule_all_vendors(tmp_rule, local_asn=int(self.data.get("local_asn", 65001))),
        }

    def get_audit_log(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            return list(reversed(self.audit[-limit:]))
