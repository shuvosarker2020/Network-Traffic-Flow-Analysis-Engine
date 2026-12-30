"""
Asyncio Native BGP-4 FlowSpec Speaker (RFC 4271 / 4760 / 8955 / 8956) & Multi-Transport Dispatcher.
Supports:
  - native_bgp   : Direct TCP BGP-4 FlowSpec/RTBH session (zero external dependencies)
  - exabgp_pipe  : ExaBGP FIFO/pipe file or air-gapped internal HTTP API
  - gobgp_cli    : Local GoBGP CLI (`gobgp global rib add/del`, shell=False)
  - ssh_cli      : Optional Paramiko SSH CLI push (IOS-XR, Junos, Huawei VRP, Arista EOS)
  - dry_run      : Logs & records rendered commands without transmitting
"""

import asyncio
import logging
import os
import socket
import struct
import subprocess
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

from mitigation.bgp_encoder import (
    AFI_IPV4,
    AFI_IPV6,
    BGP_HEADER_LEN,
    BGP_MARKER,
    MSG_KEEPALIVE,
    MSG_NOTIFICATION,
    MSG_OPEN,
    MSG_UPDATE,
    SAFI_FLOWSPEC,
    SAFI_UNICAST,
    decode_open,
    encode_flowspec_update,
    encode_keepalive,
    encode_notification,
    encode_open,
    encode_rtbh_update,
)
from mitigation.models import is_valid_private_url, validate_and_normalize_action, validate_and_normalize_match
from mitigation.vendor_renderers import render_rule_all_vendors

logger = logging.getLogger("AegisFlow.FlowSpec.BGP")


def _peer_afi_safis(peer: Dict[str, Any]) -> List[Tuple[int, int]]:
    caps = peer.get("capabilities") or {}
    out: List[Tuple[int, int]] = []
    if caps.get("ipv4_flowspec", True):
        out.append((AFI_IPV4, SAFI_FLOWSPEC))
    if caps.get("ipv6_flowspec", True):
        out.append((AFI_IPV6, SAFI_FLOWSPEC))
    if caps.get("rtbh", True):
        out.append((AFI_IPV4, SAFI_UNICAST))
        out.append((AFI_IPV6, SAFI_UNICAST))
    return out or [(AFI_IPV4, SAFI_FLOWSPEC)]


def _rule_to_update_bytes(
    rule: Dict[str, Any],
    local_asn: int,
    peer_asn: int,
    withdraw: bool = False,
    four_byte_asn: bool = True,
    local_pref: int = 100,
) -> bytes:
    match = validate_and_normalize_match(rule.get("match") or {}, min_v4_len=0, min_v6_len=0)
    action = validate_and_normalize_action(
        rule.get("action") or {"type": "discard"},
        ip_version=match["ip_version"],
    )
    if action["type"] == "rtbh":
        return encode_rtbh_update(
            match=match,
            action=action,
            local_asn=local_asn,
            peer_asn=peer_asn,
            withdraw=withdraw,
            four_byte_asn=four_byte_asn,
            local_pref=local_pref,
        )
    return encode_flowspec_update(
        match=match,
        action=action,
        local_asn=local_asn,
        peer_asn=peer_asn,
        withdraw=withdraw,
        four_byte_asn=four_byte_asn,
        local_pref=local_pref,
    )


class BGPPeerSession:
    """Manages one live TCP BGP-4 FlowSpec/RTBH peering session."""

    def __init__(
        self,
        peer: Dict[str, Any],
        local_asn: int,
        router_id: str,
        active_rules_provider: Optional[Callable[[str], List[Dict[str, Any]]]] = None,
        on_state_change: Optional[Callable[[str, str], None]] = None,
    ):
        self.peer = dict(peer)
        self.peer_id: str = peer["peer_id"]
        self.local_asn = int(local_asn)
        self.router_id = str(router_id)
        self.active_rules_provider = active_rules_provider
        self.on_state_change = on_state_change

        self.state = "IDLE"
        self.negotiated_afi_safis: List[Tuple[int, int]] = []
        self.peer_asn_actual: int = int(peer.get("remote_asn") or local_asn)
        self.peer_router_id: str = ""
        self.four_byte_asn: bool = True
        self.hold_time: int = 90
        self.established_at: Optional[float] = None
        self.keepalives_tx = 0
        self.keepalives_rx = 0
        self.updates_tx = 0
        self.updates_rx = 0
        self.last_error = ""
        self.announced_rule_ids: set = set()

        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._task: Optional[asyncio.Task] = None
        self._keepalive_task: Optional[asyncio.Task] = None
        self._stop_event = asyncio.Event()
        self._write_lock = asyncio.Lock()

    def _set_state(self, new_state: str, error: str = ""):
        old = self.state
        self.state = new_state
        if error:
            self.last_error = error
        if new_state == "ESTABLISHED":
            self.established_at = time.time()
            self.last_error = ""
        elif new_state in ("IDLE", "CONNECT"):
            self.established_at = None
        if old != new_state and self.on_state_change:
            try:
                self.on_state_change(self.peer_id, new_state)
            except Exception:
                pass

    def start(self, loop: asyncio.AbstractEventLoop):
        self._stop_event.clear()
        if self._task is None or self._task.done():
            self._task = loop.create_task(self._run_loop())

    async def stop(self):
        self._stop_event.set()
        if self._writer:
            try:
                self._writer.write(encode_notification(6, 2))  # Cease / Admin Shutdown
                await self._writer.drain()
            except Exception:
                pass
            await self._close_transport()
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._set_state("IDLE")

    async def attach_accepted(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Attaches an inbound TCP connection from our passive BGP listener."""
        await self._close_transport()
        self._reader = reader
        self._writer = writer
        loop = asyncio.get_running_loop()
        if self._task and not self._task.done():
            self._task.cancel()
        self._stop_event.clear()
        self._task = loop.create_task(self._handle_connected_session(inbound=True))

    async def _close_transport(self):
        if self._keepalive_task and not self._keepalive_task.done():
            self._keepalive_task.cancel()
            self._keepalive_task = None
        if self._writer:
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass
        self._reader = None
        self._writer = None
        self.announced_rule_ids.clear()

    async def _read_bgp_frame(self, timeout: float) -> Tuple[int, bytes]:
        assert self._reader is not None
        header = await asyncio.wait_for(self._reader.readexactly(BGP_HEADER_LEN), timeout=timeout)
        if header[:16] != BGP_MARKER:
            raise ValueError("Invalid BGP marker received.")
        length, msg_type = struct.unpack("!HB", header[16:19])
        if length < BGP_HEADER_LEN:
            raise ValueError(f"Invalid BGP frame length {length}.")
        payload_len = length - BGP_HEADER_LEN
        payload = b""
        if payload_len > 0:
            payload = await asyncio.wait_for(self._reader.readexactly(payload_len), timeout=timeout)
        return msg_type, payload

    async def _send_raw(self, data: bytes):
        if not self._writer:
            raise ConnectionError("BGP session is not connected.")
        async with self._write_lock:
            self._writer.write(data)
            await self._writer.drain()

    async def _run_loop(self):
        backoff = 5.0
        while not self._stop_event.is_set():
            if not self.peer.get("enabled", True):
                self._set_state("IDLE")
                await asyncio.sleep(3.0)
                continue
            try:
                peer_ip = str(self.peer["peer_ip"])
                peer_port = int(self.peer.get("peer_port") or 179)
                self._set_state("CONNECT")
                self._reader, self._writer = await asyncio.wait_for(
                    asyncio.open_connection(peer_ip, peer_port),
                    timeout=8.0,
                )
                backoff = 5.0
                await self._handle_connected_session(inbound=False)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self._set_state("IDLE", error=str(exc))
                logger.debug(f"BGP peer {self.peer_id} ({self.peer.get('peer_ip')}) reconnect in {backoff:.0f}s: {exc}")
                await self._close_transport()
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=backoff)
                except asyncio.TimeoutError:
                    pass
                backoff = min(60.0, backoff * 1.6)

    async def _handle_connected_session(self, inbound: bool = False):
        try:
            # 1. Send our OPEN
            adv_caps = _peer_afi_safis(self.peer)
            local_hold = int(self.peer.get("hold_time") or 90)
            await self._send_raw(
                encode_open(self.local_asn, self.router_id, hold_time=local_hold, afi_safis=adv_caps)
            )
            self._set_state("OPENSENT")

            # 2. Wait for peer OPEN
            msg_type, payload = await self._read_bgp_frame(timeout=15.0)
            if msg_type == MSG_NOTIFICATION:
                code, sub = struct.unpack("!BB", payload[:2]) if len(payload) >= 2 else (0, 0)
                raise ConnectionError(f"Peer sent NOTIFICATION ({code}/{sub})")
            if msg_type != MSG_OPEN:
                raise ConnectionError(f"Expected BGP OPEN (1), got type {msg_type}")

            peer_open = decode_open(payload)
            self.peer_router_id = peer_open["router_id"]
            self.peer_asn_actual = peer_open["asn"]
            self.four_byte_asn = bool(peer_open.get("four_byte_asn", False))
            self.hold_time = min(local_hold, int(peer_open.get("hold_time") or local_hold))
            if self.hold_time == 0:
                self.hold_time = 0

            # Intersect negotiated AFI/SAFIs
            peer_fams = set(peer_open.get("afi_safis") or [])
            if peer_fams:
                self.negotiated_afi_safis = [f for f in adv_caps if f in peer_fams]
            else:
                self.negotiated_afi_safis = list(adv_caps)

            # 3. Send KEEPALIVE -> OPENCONFIRM
            await self._send_raw(encode_keepalive())
            self.keepalives_tx += 1
            self._set_state("OPENCONFIRM")

            # 4. Wait for peer KEEPALIVE -> ESTABLISHED
            msg_type, payload = await self._read_bgp_frame(timeout=15.0)
            if msg_type == MSG_NOTIFICATION:
                code, sub = struct.unpack("!BB", payload[:2]) if len(payload) >= 2 else (0, 0)
                raise ConnectionError(f"Peer sent NOTIFICATION ({code}/{sub})")
            if msg_type != MSG_KEEPALIVE:
                raise ConnectionError(f"Expected BGP KEEPALIVE (4), got type {msg_type}")
            self.keepalives_rx += 1
            self._set_state("ESTABLISHED")
            logger.info(
                f"BGP FlowSpec session ESTABLISHED with {self.peer.get('name')} "
                f"({self.peer.get('peer_ip')}, AS{self.peer_asn_actual}, families={self.negotiated_afi_safis})"
            )

            # 5. Start keepalive sender loop
            if self.hold_time > 0:
                self._keepalive_task = asyncio.get_running_loop().create_task(self._keepalive_loop())

            # 6. Replay all active FlowSpec/RTBH rules on reconnect
            if self.active_rules_provider:
                try:
                    rules_to_replay = self.active_rules_provider(self.peer_id)
                    for r in rules_to_replay:
                        await self.announce_rule(r)
                except Exception as exc:
                    logger.warning(f"Failed replaying active rules to {self.peer_id}: {exc}")

            # 7. Main receive loop
            rx_timeout = max(30.0, float(self.hold_time)) if self.hold_time > 0 else 300.0
            while not self._stop_event.is_set():
                msg_type, payload = await self._read_bgp_frame(timeout=rx_timeout)
                if msg_type == MSG_KEEPALIVE:
                    self.keepalives_rx += 1
                elif msg_type == MSG_UPDATE:
                    self.updates_rx += 1
                elif msg_type == MSG_NOTIFICATION:
                    code, sub = struct.unpack("!BB", payload[:2]) if len(payload) >= 2 else (0, 0)
                    raise ConnectionError(f"Peer closed session with NOTIFICATION ({code}/{sub})")
        finally:
            await self._close_transport()
            if self.state != "IDLE":
                self._set_state("IDLE")

    async def _keepalive_loop(self):
        interval = max(5.0, self.hold_time / 3.0)
        while not self._stop_event.is_set() and self.state == "ESTABLISHED":
            try:
                await asyncio.sleep(interval)
                if self.state == "ESTABLISHED":
                    await self._send_raw(encode_keepalive())
                    self.keepalives_tx += 1
            except asyncio.CancelledError:
                break
            except Exception:
                break

    async def announce_rule(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        if self.state != "ESTABLISHED":
            return {"ok": False, "status": f"SESSION_{self.state}", "error": self.last_error or "BGP session not established"}
        match = rule.get("match") or {}
        action = rule.get("action") or {}
        ip_ver = int(match.get("ip_version", 4))
        req_fam = (
            (AFI_IPV6 if ip_ver == 6 else AFI_IPV4),
            (SAFI_UNICAST if action.get("type") == "rtbh" else SAFI_FLOWSPEC),
        )
        if self.negotiated_afi_safis and req_fam not in self.negotiated_afi_safis:
            return {
                "ok": False,
                "status": "FAMILY_NOT_NEGOTIATED",
                "error": f"Peer did not negotiate AFI/SAFI {req_fam}.",
            }
        try:
            frame = _rule_to_update_bytes(
                rule=rule,
                local_asn=self.local_asn,
                peer_asn=self.peer_asn_actual or int(self.peer.get("remote_asn") or self.local_asn),
                withdraw=False,
                four_byte_asn=self.four_byte_asn,
            )
            await self._send_raw(frame)
            self.updates_tx += 1
            if rule.get("rule_id"):
                self.announced_rule_ids.add(rule["rule_id"])
            return {"ok": True, "status": "ANNOUNCED", "bytes": len(frame)}
        except Exception as exc:
            return {"ok": False, "status": "SEND_ERROR", "error": str(exc)}

    async def withdraw_rule(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        if self.state != "ESTABLISHED":
            self.announced_rule_ids.discard(rule.get("rule_id"))
            return {"ok": False, "status": f"SESSION_{self.state}", "error": self.last_error or "BGP session not established"}
        try:
            frame = _rule_to_update_bytes(
                rule=rule,
                local_asn=self.local_asn,
                peer_asn=self.peer_asn_actual or int(self.peer.get("remote_asn") or self.local_asn),
                withdraw=True,
                four_byte_asn=self.four_byte_asn,
            )
            await self._send_raw(frame)
            self.updates_tx += 1
            self.announced_rule_ids.discard(rule.get("rule_id"))
            return {"ok": True, "status": "WITHDRAWN", "bytes": len(frame)}
        except Exception as exc:
            return {"ok": False, "status": "SEND_ERROR", "error": str(exc)}

    def get_state(self) -> Dict[str, Any]:
        uptime = int(time.time() - self.established_at) if self.established_at else 0
        fam_labels = []
        for afi, safi in self.negotiated_afi_safis:
            af_s = "IPv6" if afi == AFI_IPV6 else "IPv4"
            sf_s = "FlowSpec" if safi == SAFI_FLOWSPEC else "Unicast/RTBH"
            fam_labels.append(f"{af_s}-{sf_s}")
        return {
            "state": self.state,
            "negotiated_families": fam_labels,
            "peer_router_id": self.peer_router_id,
            "uptime_seconds": uptime,
            "keepalives_tx": self.keepalives_tx,
            "keepalives_rx": self.keepalives_rx,
            "updates_tx": self.updates_tx,
            "updates_rx": self.updates_rx,
            "last_error": self.last_error,
            "announced_rules_count": len(self.announced_rule_ids),
        }


class NativeBGPSpeaker:
    """Coordinates multiple native BGP-4 FlowSpec/RTBH sessions + optional passive TCP listener."""

    def __init__(self, active_rules_provider: Optional[Callable[[str], List[Dict[str, Any]]]] = None):
        self.active_rules_provider = active_rules_provider
        self._sessions: Dict[str, BGPPeerSession] = {}
        self._lock = threading.RLock()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._server: Optional[asyncio.AbstractServer] = None
        self._listen_host = "127.0.0.1"
        self._listen_port = 1179
        self._local_asn = 65001
        self._router_id = "127.0.0.1"

    def is_running(self) -> bool:
        return self._loop is not None and not self._loop.is_closed()

    async def start(self, peers: List[Dict[str, Any]], local_cfg: Dict[str, Any]):
        self._loop = asyncio.get_running_loop()
        self._local_asn = int(local_cfg.get("local_asn") or 65001)
        self._router_id = str(local_cfg.get("router_id") or "127.0.0.1")
        self._listen_host = str(local_cfg.get("listen_host") or "127.0.0.1")
        self._listen_port = int(local_cfg.get("listen_port") or 1179)

        if local_cfg.get("listen_enabled", False):
            await self._start_listener()
        await self.sync_peers_async(peers, local_cfg)

    async def _start_listener(self):
        if self._server:
            return
        try:
            self._server = await asyncio.start_server(
                self._on_inbound_conn, self._listen_host, self._listen_port
            )
            logger.info(f"Native BGP FlowSpec passive listener bound to {self._listen_host}:{self._listen_port}")
        except Exception as exc:
            logger.warning(f"Could not bind BGP passive listener {self._listen_host}:{self._listen_port}: {exc}")

    async def _on_inbound_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        addr = writer.get_extra_info("peername")
        remote_ip = addr[0] if addr else ""
        matched_session = None
        with self._lock:
            for sess in self._sessions.values():
                if str(sess.peer.get("peer_ip")) == remote_ip and sess.peer.get("enabled", True):
                    matched_session = sess
                    break
        if matched_session is None:
            logger.warning(f"Rejected inbound BGP connection from unknown peer {remote_ip}")
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return
        await matched_session.attach_accepted(reader, writer)

    async def stop(self):
        if self._server:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for sess in sessions:
            await sess.stop()

    async def sync_peers_async(self, peers: List[Dict[str, Any]], local_cfg: Dict[str, Any]):
        self._local_asn = int(local_cfg.get("local_asn") or 65001)
        self._router_id = str(local_cfg.get("router_id") or "127.0.0.1")

        # Manage passive listener toggle
        if local_cfg.get("listen_enabled", False) and not self._server:
            self._listen_host = str(local_cfg.get("listen_host") or "127.0.0.1")
            self._listen_port = int(local_cfg.get("listen_port") or 1179)
            await self._start_listener()
        elif not local_cfg.get("listen_enabled", False) and self._server:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None

        desired = {
            p["peer_id"]: p
            for p in peers
            if p.get("transport") == "native_bgp" and p.get("enabled", True)
        }
        to_stop: List[BGPPeerSession] = []
        with self._lock:
            for pid in list(self._sessions.keys()):
                if pid not in desired:
                    to_stop.append(self._sessions.pop(pid))
            for pid, p in desired.items():
                existing = self._sessions.get(pid)
                if existing:
                    changed = (
                        existing.peer.get("peer_ip") != p.get("peer_ip")
                        or existing.peer.get("peer_port") != p.get("peer_port")
                        or existing.peer.get("remote_asn") != p.get("remote_asn")
                        or existing.local_asn != self._local_asn
                        or existing.router_id != self._router_id
                    )
                    if changed:
                        to_stop.append(existing)
                        existing = None
                    else:
                        existing.peer = dict(p)
                if not existing and self._loop and not self._loop.is_closed():
                    sess = BGPPeerSession(
                        peer=p,
                        local_asn=self._local_asn,
                        router_id=self._router_id,
                        active_rules_provider=self.active_rules_provider,
                    )
                    self._sessions[pid] = sess
                    sess.start(self._loop)

        for sess in to_stop:
            await sess.stop()

    def sync_peers(self, peers: List[Dict[str, Any]], local_cfg: Dict[str, Any]):
        """Thread-safe trigger to reconcile native BGP sessions."""
        if self._loop and not self._loop.is_closed():
            try:
                running = asyncio.get_running_loop()
            except RuntimeError:
                running = None
            if running is self._loop:
                self._loop.create_task(self.sync_peers_async(peers, local_cfg))
            else:
                asyncio.run_coroutine_threadsafe(self.sync_peers_async(peers, local_cfg), self._loop)

    def _run_coro(self, coro, timeout: float = 5.0):
        if not self._loop or self._loop.is_closed():
            return {"ok": False, "status": "SPEAKER_STOPPED", "error": "Native BGP speaker not running"}
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is self._loop:
            # Should not block the event loop thread
            raise RuntimeError("Use async methods when calling on the event loop thread")
        fut = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return fut.result(timeout=timeout)

    def announce_peer(self, peer_id: str, rule: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(peer_id)
        if not sess:
            return {"ok": False, "status": "SESSION_MISSING", "error": "Peer session not initialized"}
        return self._run_coro(sess.announce_rule(rule), timeout=5.0)

    def withdraw_peer(self, peer_id: str, rule: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(peer_id)
        if not sess:
            return {"ok": False, "status": "SESSION_MISSING", "error": "Peer session not initialized"}
        return self._run_coro(sess.withdraw_rule(rule), timeout=5.0)

    async def announce_peer_async(self, peer_id: str, rule: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(peer_id)
        if not sess:
            return {"ok": False, "status": "SESSION_MISSING", "error": "Peer session not initialized"}
        return await sess.announce_rule(rule)

    async def withdraw_peer_async(self, peer_id: str, rule: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(peer_id)
        if not sess:
            return {"ok": False, "status": "SESSION_MISSING", "error": "Peer session not initialized"}
        return await sess.withdraw_rule(rule)

    def get_peer_state(self, peer_id: str) -> Dict[str, Any]:
        with self._lock:
            sess = self._sessions.get(peer_id)
        if not sess:
            return {"state": "IDLE", "negotiated_families": [], "uptime_seconds": 0, "updates_tx": 0, "last_error": ""}
        return sess.get_state()

    def get_all_states(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {pid: sess.get_state() for pid, sess in self._sessions.items()}


class TransportDispatcher:
    """Dispatches FlowSpec / RTBH announcements and withdrawals across all peer transports."""

    def __init__(self, bgp_speaker: NativeBGPSpeaker):
        self.bgp_speaker = bgp_speaker

    def dispatch_rule(
        self,
        peer: Dict[str, Any],
        rule: Dict[str, Any],
        local_asn: int = 65001,
        withdraw: bool = False,
    ) -> Dict[str, Any]:
        transport = str(peer.get("transport") or "dry_run").lower()
        rendered = render_rule_all_vendors(rule, local_asn=local_asn)
        op = "withdraw" if withdraw else "announce"

        if transport == "dry_run":
            vendor_key = peer.get("vendor") or "exabgp"
            cmd_obj = rendered.get(vendor_key) or rendered["exabgp"]
            return {
                "peer_id": peer["peer_id"],
                "peer_name": peer.get("name", peer["peer_id"]),
                "transport": transport,
                "ok": True,
                "status": "DRY_RUN_OK",
                "command": cmd_obj.get(op, "") if isinstance(cmd_obj, dict) else str(cmd_obj),
            }

        if transport == "native_bgp":
            try:
                res = (
                    self.bgp_speaker.withdraw_peer(peer["peer_id"], rule)
                    if withdraw
                    else self.bgp_speaker.announce_peer(peer["peer_id"], rule)
                )
            except Exception as exc:
                res = {"ok": False, "status": "DISPATCH_ERROR", "error": str(exc)}
            return {
                "peer_id": peer["peer_id"],
                "peer_name": peer.get("name", peer["peer_id"]),
                "transport": transport,
                **res,
            }

        if transport == "exabgp_pipe":
            return self._dispatch_exabgp(peer, rendered["exabgp"][op], op)

        if transport == "gobgp_cli":
            argv = rendered["gobgp"]["del_argv" if withdraw else "add_argv"]
            return self._dispatch_gobgp(peer, argv, op)

        if transport == "ssh_cli":
            vendor_key = str(peer.get("vendor") or "cisco_iosxr").lower()
            cmd_obj = rendered.get(vendor_key) or rendered["cisco_iosxr"]
            cmd_text = cmd_obj.get(op, "") if isinstance(cmd_obj, dict) else str(cmd_obj)
            return self._dispatch_ssh(peer, cmd_text, op)

        return {
            "peer_id": peer["peer_id"],
            "peer_name": peer.get("name", peer["peer_id"]),
            "transport": transport,
            "ok": False,
            "status": "UNSUPPORTED_TRANSPORT",
            "error": f"Unknown transport '{transport}'",
        }

    def _dispatch_exabgp(self, peer: Dict[str, Any], line: str, op: str) -> Dict[str, Any]:
        target = str(peer.get("pipe_path") or "").strip()
        if not target:
            return {
                "peer_id": peer["peer_id"],
                "peer_name": peer.get("name", peer["peer_id"]),
                "transport": "exabgp_pipe",
                "ok": False,
                "status": "MISSING_PIPE_PATH",
                "error": "pipe_path is not configured for this ExaBGP peer.",
            }
        # Support air-gapped internal ExaBGP HTTP API
        if target.startswith("http://") or target.startswith("https://"):
            if not is_valid_private_url(target):
                return {
                    "peer_id": peer["peer_id"],
                    "peer_name": peer.get("name", peer["peer_id"]),
                    "transport": "exabgp_pipe",
                    "ok": False,
                    "status": "AIRGAP_BLOCKED",
                    "error": "Blocked non-private ExaBGP HTTP API destination (Air-Gap Mandate).",
                }
            try:
                resp = requests.post(target, data={"command": line}, timeout=3.0)
                ok = 200 <= resp.status_code < 300
                return {
                    "peer_id": peer["peer_id"],
                    "peer_name": peer.get("name", peer["peer_id"]),
                    "transport": "exabgp_pipe",
                    "ok": ok,
                    "status": "EXABGP_HTTP_OK" if ok else f"HTTP_{resp.status_code}",
                    "command": line,
                }
            except Exception as exc:
                return {
                    "peer_id": peer["peer_id"],
                    "peer_name": peer.get("name", peer["peer_id"]),
                    "transport": "exabgp_pipe",
                    "ok": False,
                    "status": "EXABGP_HTTP_ERROR",
                    "error": str(exc),
                }

        # Local FIFO / command file
        try:
            parent = os.path.dirname(target)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(target, "a", encoding="utf-8") as fh:
                fh.write(line.strip() + "\n")
                fh.flush()
            return {
                "peer_id": peer["peer_id"],
                "peer_name": peer.get("name", peer["peer_id"]),
                "transport": "exabgp_pipe",
                "ok": True,
                "status": "EXABGP_PIPE_OK",
                "command": line,
            }
        except Exception as exc:
            return {
                "peer_id": peer["peer_id"],
                "peer_name": peer.get("name", peer["peer_id"]),
                "transport": "exabgp_pipe",
                "ok": False,
                "status": "EXABGP_PIPE_ERROR",
                "error": str(exc),
            }

    def _dispatch_gobgp(self, peer: Dict[str, Any], argv: List[str], op: str) -> Dict[str, Any]:
        try:
            proc = subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=5)
            ok = proc.returncode == 0
            return {
                "peer_id": peer["peer_id"],
                "peer_name": peer.get("name", peer["peer_id"]),
                "transport": "gobgp_cli",
                "ok": ok,
                "status": "GOBGP_OK" if ok else f"EXIT_{proc.returncode}",
                "command": " ".join(argv),
                "error": (proc.stderr or "").strip()[:300] if not ok else "",
            }
        except FileNotFoundError:
            return {
                "peer_id": peer["peer_id"],
                "peer_name": peer.get("name", peer["peer_id"]),
                "transport": "gobgp_cli",
                "ok": False,
                "status": "GOBGP_NOT_INSTALLED",
                "error": "gobgp binary not found in PATH.",
                "command": " ".join(argv),
            }
        except Exception as exc:
            return {
                "peer_id": peer["peer_id"],
                "peer_name": peer.get("name", peer["peer_id"]),
                "transport": "gobgp_cli",
                "ok": False,
                "status": "GOBGP_ERROR",
                "error": str(exc),
            }

    def _dispatch_ssh(self, peer: Dict[str, Any], cmd_text: str, op: str) -> Dict[str, Any]:
        try:
            import paramiko  # type: ignore
        except ImportError:
            return {
                "peer_id": peer["peer_id"],
                "peer_name": peer.get("name", peer["peer_id"]),
                "transport": "ssh_cli",
                "ok": False,
                "status": "PARAMIKO_NOT_INSTALLED",
                "error": "Optional dependency 'paramiko' not installed. Install it on the collector or switch transport to native_bgp / exabgp_pipe.",
                "command": cmd_text,
            }
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(
                hostname=str(peer["peer_ip"]),
                port=int(peer.get("ssh_port") or 22),
                username=str(peer.get("ssh_username") or ""),
                password=str(peer.get("ssh_password") or ""),
                timeout=8.0,
                look_for_keys=False,
                allow_agent=False,
            )
            shell = client.invoke_shell()
            time.sleep(0.5)
            for line in cmd_text.splitlines():
                line = line.strip()
                if line and not line.startswith("!"):
                    shell.send(line + "\n")
                    time.sleep(0.15)
            time.sleep(0.5)
            out = ""
            if shell.recv_ready():
                out = shell.recv(8192).decode("utf-8", errors="ignore")
            client.close()
            return {
                "peer_id": peer["peer_id"],
                "peer_name": peer.get("name", peer["peer_id"]),
                "transport": "ssh_cli",
                "ok": True,
                "status": "SSH_PUSH_OK",
                "command": cmd_text,
                "output": out[-400:],
            }
        except Exception as exc:
            return {
                "peer_id": peer["peer_id"],
                "peer_name": peer.get("name", peer["peer_id"]),
                "transport": "ssh_cli",
                "ok": False,
                "status": "SSH_ERROR",
                "error": str(exc),
            }

    def test_peer(self, peer: Dict[str, Any]) -> Dict[str, Any]:
        transport = str(peer.get("transport") or "dry_run").lower()
        if transport == "dry_run":
            return {"ok": True, "status": "DRY_RUN_READY", "message": "Dry-run transport requires no network connection."}
        if transport == "exabgp_pipe":
            target = str(peer.get("pipe_path") or "").strip()
            if not target:
                return {"ok": False, "status": "MISSING_PIPE", "message": "pipe_path is empty."}
            if target.startswith("http"):
                ok_url = is_valid_private_url(target)
                return {
                    "ok": ok_url,
                    "status": "AIRGAP_OK" if ok_url else "AIRGAP_BLOCKED",
                    "message": "Internal ExaBGP API endpoint validated." if ok_url else "Public URL blocked by Air-Gap Mandate.",
                }
            exists = os.path.exists(target) or os.path.isdir(os.path.dirname(target) or ".")
            return {"ok": exists, "status": "PIPE_ACCESSIBLE" if exists else "PATH_MISSING", "message": f"Path '{target}' {'ready' if exists else 'directory missing'}."}
        if transport == "gobgp_cli":
            try:
                proc = subprocess.run(["gobgp", "global"], shell=False, capture_output=True, text=True, timeout=3)
                return {"ok": proc.returncode == 0, "status": "GOBGP_OK" if proc.returncode == 0 else "GOBGP_ERR", "message": (proc.stdout or proc.stderr or "").strip()[:200]}
            except FileNotFoundError:
                return {"ok": False, "status": "GOBGP_NOT_INSTALLED", "message": "gobgp binary not found in PATH."}
        if transport in ("native_bgp", "ssh_cli"):
            port = int(peer.get("ssh_port") or 22) if transport == "ssh_cli" else int(peer.get("peer_port") or 179)
            host = str(peer.get("peer_ip") or "")
            t0 = time.time()
            try:
                with socket.create_connection((host, port), timeout=3.0):
                    rtt = round((time.time() - t0) * 1000, 1)
                return {"ok": True, "status": "TCP_REACHABLE", "message": f"TCP {host}:{port} reachable ({rtt} ms)."}
            except Exception as exc:
                return {"ok": False, "status": "TCP_UNREACHABLE", "message": f"Cannot reach {host}:{port}: {exc}"}
        return {"ok": False, "status": "UNKNOWN_TRANSPORT", "message": f"Unsupported transport '{transport}'"}
