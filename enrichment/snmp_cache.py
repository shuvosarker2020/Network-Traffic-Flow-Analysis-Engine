"""
Device & Interface SNMP Telemetry Cache for AegisFlow
Resolves router IP and ifIndex to device hostname, vendor, site, interface name, speed, and alias.
"""

import json
import os
import time
import threading
import logging
import yaml
from typing import Dict, Any, Optional, Set

from enrichment.snmp_poller import poll_device_snmp, poll_specific_ifindices

logger = logging.getLogger("AegisFlow.SNMPCache")


def clean_stored_if_name(stored_name: str, if_idx: int) -> str:
    """Replaces legacy fabricated fallback interface names with an honest ifIndex label."""
    s = str(stored_name or "").strip()
    legacy_fakes = {
        f"ge-0/0/{if_idx}",
        f"100GE1/0/{if_idx}",
        f"Gi0/0/0/{if_idx}",
        f"if-{if_idx}",
        f"ifIndex-{if_idx}",
    }
    if not s or s in legacy_fakes:
        return f"ifIndex-{if_idx}"
    return s


class SNMPTelemetryCache:
    def __init__(self, devices_file: str = "config/devices.json", interfaces_file: str = "config/interfaces.json"):
        self.devices_file = devices_file
        self.interfaces_file = interfaces_file
        self._lock = threading.Lock()
        self.devices: Dict[str, Dict[str, Any]] = {}
        self.device_by_ip: Dict[str, Dict[str, Any]] = {}
        self.interfaces: Dict[str, Dict[str, Any]] = {}
        self.observed_ifindices: Dict[str, Set[int]] = {}
        self._unresolvable_ifindices: Dict[str, float] = {}
        self.history_sink = None
        self.default_snmp_community: str = ""
        self._load_default_snmp()
        self.load_metadata(devices_file, interfaces_file)

    def _load_default_snmp(self):
        if os.path.exists("config/config.yaml"):
            try:
                with open("config/config.yaml", "r", encoding="utf-8") as f:
                    cfg = yaml.safe_load(f) or {}
                    self.default_snmp_community = str(
                        cfg.get("enrichment", {}).get("default_snmp_community", "") or ""
                    ).strip()
            except Exception:
                pass

    def _atomic_write_json(self, path: str, data: Any):
        os.makedirs(os.path.dirname(path) or "config", exist_ok=True)
        tmp_path = f"{path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp_path, path)

    def save_devices(self):
        try:
            with self._lock:
                snapshot = dict(self.devices)
            self._atomic_write_json(self.devices_file, snapshot)
        except Exception as e:
            logger.error(f"Failed to save devices metadata: {e}")

    def save_interfaces(self):
        try:
            with self._lock:
                snapshot = dict(self.interfaces)
            self._atomic_write_json(self.interfaces_file, snapshot)
        except Exception as e:
            logger.error(f"Failed to save interfaces metadata: {e}")

    def save_metadata(self):
        self.save_devices()
        self.save_interfaces()

    def load_metadata(self, devices_file: str, interfaces_file: str):
        if os.path.exists(devices_file):
            try:
                with open(devices_file, "r") as f:
                    self.devices = json.load(f)
                    now_ts = int(time.time())
                    for dev_id, dev in self.devices.items():
                        if not dev.get("last_flow_ts"):
                            dev["last_flow_ts"] = now_ts
                        self.device_by_ip[dev.get("ip")] = dev
                logger.info(f"Loaded {len(self.devices)} devices into SNMP cache.")
            except Exception as e:
                logger.error(f"Failed to load devices: {e}")

        if os.path.exists(interfaces_file):
            try:
                with open(interfaces_file, "r") as f:
                    raw_ifs = json.load(f)
                    cleaned_ifs: Dict[str, Dict[str, Any]] = {}
                    for k, v in raw_ifs.items():
                        if isinstance(v, dict) and v.get("type") == "SNMP-Polled":
                            if str(v.get("alias", "")).startswith("Interface "):
                                v["alias"] = ""
                            cleaned_ifs[k] = v
                    self.interfaces = cleaned_ifs
                logger.info(f"Loaded {len(self.interfaces)} interfaces into SNMP cache.")
            except Exception as e:
                logger.error(f"Failed to load interfaces: {e}")

    def get_device(self, exporter_ip: str, now_ts: Optional[int] = None) -> Optional[Dict[str, Any]]:
        now_ts = now_ts if now_ts is not None else int(time.time())
        dev = self.device_by_ip.get(exporter_ip)
        if dev:
            dev["last_flow_ts"] = now_ts
            dev["status"] = "ONLINE"
            return dev
        if not dev and exporter_ip and exporter_ip != "0.0.0.0":
            # Auto-discover and register any router streaming flows immediately
            dev_id = f"dev-{exporter_ip.replace('.', '-')}"
            has_default_comm = bool(self.default_snmp_community)
            new_dev = {
                "device_id": dev_id,
                "hostname": f"router-{exporter_ip}",
                "ip": exporter_ip,
                "vendor": "Auto-Discovered",
                "model": "Generic Flow Exporter",
                "role": "Edge / Core Router",
                "site": "Auto-Discovered Site",
                "city": "Unknown",
                "country": "LOCAL",
                "flow_protocol": "NetFlow / IPFIX",
                "sampling_rate": 1000,
                "status": "ONLINE",
                "auto_discovered": True,
                "snmp_community": self.default_snmp_community,
                "snmp_version": "v2c",
                "snmp_port": 161,
                "snmp_enabled": has_default_comm,
                "snmp_status": "PENDING_POLL" if has_default_comm else "NOT_CONFIGURED",
                "last_snmp_poll": None,
                "last_flow_ts": now_ts,
            }
            self.devices[dev_id] = new_dev
            self.device_by_ip[exporter_ip] = new_dev
            self.save_devices()
            logger.info(f"Auto-discovered and registered new flow exporter router: {exporter_ip} ({dev_id})")
            return new_dev
        return dev

    def update_device_snmp(
        self,
        device_id: str,
        snmp_community: str,
        snmp_version: str = "v2c",
        snmp_port: int = 161,
        snmp_enabled: Optional[bool] = None,
        hostname: Optional[str] = None,
        vendor: Optional[str] = None,
        site: Optional[str] = None,
        sampling_rate: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        dev = self.devices.get(device_id)
        if not dev:
            return None
        comm = (snmp_community or "").strip()
        dev["snmp_community"] = comm
        dev["snmp_version"] = snmp_version or "v2c"
        dev["snmp_port"] = int(snmp_port or 161)
        if snmp_enabled is not None:
            dev["snmp_enabled"] = bool(snmp_enabled and comm)
        else:
            dev["snmp_enabled"] = bool(comm)
        dev["snmp_status"] = "PENDING_POLL" if dev["snmp_enabled"] else "NOT_CONFIGURED"
        dev["consecutive_failures"] = 0
        dev["next_poll_after"] = 0
        if hostname:
            dev["hostname"] = hostname.strip()
        if vendor:
            dev["vendor"] = vendor.strip()
        if site:
            dev["site"] = site.strip()
        if sampling_rate is not None and int(sampling_rate) >= 1:
            dev["sampling_rate"] = int(sampling_rate)
            dev["sampling_rate_override"] = int(sampling_rate) > 1
        self.device_by_ip[dev["ip"]] = dev
        self.save_devices()
        return dev

    def poll_device_and_update(self, device_id: str, timeout: float = 2.0) -> Dict[str, Any]:
        dev = self.devices.get(device_id)
        if not dev:
            return {"status": "ERROR", "message": f"Device {device_id} not found"}
        comm = (dev.get("snmp_community") or "").strip()
        if not comm:
            return {"status": "ERROR", "message": "SNMP community is not configured for this device"}

        ip = dev["ip"]
        port = int(dev.get("snmp_port") or 161)
        extra_indices = sorted(self.observed_ifindices.get(ip, set()))
        try:
            res = poll_device_snmp(
                ip,
                comm,
                port=port,
                timeout=timeout,
                prev_interfaces=self.interfaces,
                extra_ifindices=extra_indices,
            )
            if res.get("sys_name"):
                dev["hostname"] = res["sys_name"]
            dev["last_snmp_poll"] = res["polled_at"]
            dev["consecutive_failures"] = 0
            dev["next_poll_after"] = 0
            dev["snmp_status"] = "OK" if res["interface_count"] > 0 else "NO_INTERFACES"
            if res["interfaces"]:
                with self._lock:
                    for key, if_info in res["interfaces"].items():
                        if_info["device_id"] = device_id
                        if_info["site"] = dev.get("site", "Default Site")
                        self.interfaces[key] = if_info
                self.save_interfaces()
                if self.history_sink is not None and hasattr(self.history_sink, "insert_interface_history"):
                    try:
                        self.history_sink.insert_interface_history(list(res["interfaces"].values()))
                    except Exception:
                        pass
            self.save_devices()
            return {
                "status": "SUCCESS",
                "device_id": device_id,
                "hostname": dev["hostname"],
                "interface_count": res["interface_count"],
                "polled_at": res["polled_at"],
            }
        except Exception as e:
            fails = int(dev.get("consecutive_failures") or 0) + 1
            dev["consecutive_failures"] = fails
            # Exponential backoff up to 5 minutes for unreachable devices
            backoff_sec = min(300, 60 * fails)
            dev["next_poll_after"] = int(time.time()) + backoff_sec
            dev["snmp_status"] = f"ERROR: {str(e)[:60]}"
            self.save_devices()
            logger.warning(f"SNMP poll failed for {ip} ({device_id}): {e}")
            return {"status": "ERROR", "device_id": device_id, "message": str(e)}

    def prune_inactive_devices(self, max_idle_seconds: int = 300) -> int:
        """Automatically removes devices (and their cached interfaces) that have stopped sending flows."""
        now_ts = int(time.time())
        removed_ids = []
        removed_ips = set()
        with self._lock:
            for dev_id, dev in list(self.devices.items()):
                last_ts = int(dev.get("last_flow_ts") or now_ts)
                if (now_ts - last_ts) > max_idle_seconds:
                    removed_ids.append(dev_id)
                    ip = dev.get("ip")
                    if ip:
                        removed_ips.add(ip)
                        self.device_by_ip.pop(ip, None)
                    self.devices.pop(dev_id, None)
            if removed_ips:
                for k in list(self.interfaces.keys()):
                    if any(k.startswith(f"{ip}:") for ip in removed_ips):
                        self.interfaces.pop(k, None)
        if removed_ids:
            self.save_devices()
            if removed_ips:
                self.save_interfaces()
            logger.info(
                f"Auto-removed {len(removed_ids)} inactive device(s) from inventory "
                f"(no flows for >{max_idle_seconds}s): {', '.join(removed_ids)}"
            )
        return len(removed_ids)

    def sync_missing_observed_interfaces(self, device_id: str, timeout: float = 1.5) -> int:
        """Directly resolves flow-observed high ifIndex interfaces missing from SNMP cache."""
        dev = self.devices.get(device_id)
        if not dev or not dev.get("snmp_enabled"):
            return 0
        comm = (dev.get("snmp_community") or "").strip()
        if not comm:
            return 0
        ip = dev.get("ip", "")
        if not ip:
            return 0
        port = int(dev.get("snmp_port") or 161)
        now = time.time()
        obs = list(self.observed_ifindices.get(ip, set()))
        missing = [
            idx for idx in obs
            if idx > 0
            and f"{ip}:{idx}" not in self.interfaces
            and (now - self._unresolvable_ifindices.get(f"{ip}:{idx}", 0.0)) > 300.0
        ]
        if not missing:
            return 0

        batch = sorted(missing)[:40]
        try:
            resolved = poll_specific_ifindices(
                ip, comm, batch, port=port, timeout=timeout, prev_interfaces=self.interfaces
            )
        except Exception:
            resolved = {}

        with self._lock:
            for key, if_info in resolved.items():
                if_info["device_id"] = device_id
                if_info["site"] = dev.get("site", "Default Site")
                self.interfaces[key] = if_info
            for idx in batch:
                key = f"{ip}:{idx}"
                if key not in resolved:
                    self._unresolvable_ifindices[key] = now

        if resolved:
            self.save_interfaces()
            logger.info(f"Targeted SNMP sync resolved {len(resolved)} observed interface(s) for {ip} ({device_id}).")
        return len(resolved)

    def get_interface(self, exporter_ip: str, if_index: int) -> Dict[str, Any]:
        if_idx = int(if_index or 0)
        if exporter_ip and exporter_ip != "0.0.0.0" and if_idx > 0:
            obs_set = self.observed_ifindices.setdefault(exporter_ip, set())
            if len(obs_set) < 4096:
                obs_set.add(if_idx)

        key = f"{exporter_ip}:{if_idx}"
        if key in self.interfaces:
            return self.interfaces[key]

        # Honest fallback for interfaces not yet resolved via SNMP
        dev = self.get_device(exporter_ip)
        return {
            "device_id": dev.get("device_id", "unknown") if dev else "dev-unknown",
            "device_ip": exporter_ip,
            "if_index": if_idx,
            "name": f"ifIndex-{if_idx}",
            "alias": "",
            "type": "Flow-Observed",
            "speed_bps": 100_000_000_000,
            "speed_readable": "100GE",
            "status": "UP",
            "site": dev.get("site", "Central DC") if dev else "Default Site"
        }

snmp_cache = SNMPTelemetryCache()
