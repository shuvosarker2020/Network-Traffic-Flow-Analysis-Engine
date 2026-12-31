"""
AegisFlow FastAPI Application & Real-Time Telemetry Hub
Serves REST endpoints, WebSocket feeds, and UI static assets.
"""

import asyncio
import os
import time
import yaml
import logging
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse

from storage import get_storage_engine
from collector.listener import FlowListenerManager
from enrichment.pipeline import enrich_batch
from enrichment.snmp_cache import snmp_cache
from analytics.top_talkers import TopTalkersAnalyzer
from analytics.peering_analyzer import PeeringAnalyzer
from analytics.interface_analyzer import InterfaceAnalyzer
from analytics.qos_analyzer import QoSAnalyzer
from analytics.ddos_detector import DDoSDetector
from analytics.anomaly_detector import AnomalyDetector
from analytics.capacity_planner import CapacityPlanner
from analytics.billing_engine import BillingEngine
from analytics.pattern_engine import TrafficPatternEngine
from analytics.upstream_manager import upstream_manager
from mitigation import FlowSpecManager
from auth import (
    ALL_USER_TABS,
    auth_manager,
    build_user_scope_sql,
    clamp_minutes_for_user,
    device_allowed_by_scope,
    interface_allowed_by_scope,
    tab_allowed_for_user,
)
from reports import ReportManager, ReportScheduler, notifier
from simulation.flow_generator import seed_initial_telemetry, generate_random_flow_records
from simulation.attack_simulator import inject_attacks_into_storage, attack_controller

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("AegisFlow.Server")

# Load Configuration
config_path = "config/config.yaml"
if os.path.exists(config_path):
    with open(config_path, "r") as f:
        config = yaml.safe_load(f)
else:
    config = {}

storage = get_storage_engine(config)
ingest_queue = asyncio.Queue(maxsize=250000)
listener_mgr = FlowListenerManager(ingest_queue)

top_talkers = TopTalkersAnalyzer(storage)
peering_analyzer = PeeringAnalyzer(storage)
interface_analyzer = InterfaceAnalyzer(storage)
qos_analyzer = QoSAnalyzer(storage)
ddos_detector = DDoSDetector(storage, config)
anomaly_detector = AnomalyDetector(storage, config)
capacity_planner = CapacityPlanner(storage)
billing_engine = BillingEngine(storage)
pattern_engine = TrafficPatternEngine(storage)
flowspec_manager = FlowSpecManager(config=config, snmp_cache=snmp_cache)
report_manager = ReportManager(pattern_engine)
report_scheduler = ReportScheduler(report_manager)

# Active WebSocket connections mapped to authenticated user dict
connected_websockets: dict = {}

async def broadcast_ws(message: dict, unrestricted_only: bool = False):
    for ws, ws_user in list(connected_websockets.items()):
        if unrestricted_only and not auth_manager.is_unrestricted(ws_user):
            continue
        try:
            await ws.send_json(message)
        except Exception:
            connected_websockets.pop(ws, None)

_ingest_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ingest")

async def ingestion_worker():
    """High-throughput worker: drains UDP queue in bursts and offloads enrichment + storage writes."""
    loop = asyncio.get_running_loop()
    batch = []
    last_flush = loop.time()
    flush_interval = max(5.0, float(config.get("storage", {}).get("flush_interval_seconds", 5.0)))
    batch_size = max(100000, int(config.get("storage", {}).get("batch_size", 100000)))
    pending_write = None

    while True:
        try:
            # Wait for at least 1 batch if queue is currently empty
            if ingest_queue.empty():
                timeout = max(0.1, flush_interval - (loop.time() - last_flush))
                try:
                    records = await asyncio.wait_for(ingest_queue.get(), timeout=timeout)
                    batch.extend(records)
                    ingest_queue.task_done()
                except asyncio.TimeoutError:
                    pass

            # Drain available packets in a tight non-blocking burst up to batch_size
            while len(batch) < batch_size:
                try:
                    records = ingest_queue.get_nowait()
                    batch.extend(records)
                    ingest_queue.task_done()
                except asyncio.QueueEmpty:
                    break

            now = loop.time()
            if batch and (len(batch) >= batch_size or (now - last_flush >= flush_interval)):
                if pending_write is not None and not pending_write.done():
                    await pending_write
                to_process = list(batch)
                batch.clear()
                last_flush = now
                pending_write = loop.run_in_executor(
                    _ingest_executor,
                    lambda b=to_process: storage.insert_flows(enrich_batch(b))
                )
        except asyncio.CancelledError:
            if pending_write is not None and not pending_write.done():
                await pending_write
            break
        except Exception as e:
            logger.error(f"Error in ingestion worker: {e}")

async def live_traffic_ticker():
    """Broadcasts live KPI ticks and optionally generates ambient demo traffic if simulation is enabled."""
    sim_enabled = bool(config.get("simulation", {}).get("live_ticker_enabled", False))
    while True:
        try:
            await asyncio.sleep(15.0)
            loop = asyncio.get_running_loop()
            if sim_enabled:
                live_batch = await loop.run_in_executor(None, generate_random_flow_records, 80)
                await loop.run_in_executor(None, storage.insert_flows, live_batch)
            
            # Broadcast live KPI tick only to unrestricted authenticated WebSocket clients
            if connected_websockets and any(auth_manager.is_unrestricted(u) for u in connected_websockets.values()):
                kpi = await loop.run_in_executor(None, lambda: _ttl_get("admin:overview:15", 10.0, lambda: top_talkers.get_overview_kpis(15)))
                await broadcast_ws({"type": "KPI_TICK", "data": kpi}, unrestricted_only=True)
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.debug(f"Ticker error: {e}")

async def attack_campaign_worker():
    """Injects continuous attack flows into storage every 2 seconds while campaign is active."""
    while True:
        try:
            await asyncio.sleep(2.0)
            if attack_controller.is_active:
                attack_batch = attack_controller.generate_next_batch()
                if attack_batch:
                    storage.insert_flows(attack_batch)
                    status = attack_controller.get_status()
                    await broadcast_ws({"type": "ATTACK_TICK", "data": status})
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error(f"Error in attack campaign worker: {e}")

_snmp_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="snmp")

async def snmp_polling_worker():
    """Periodically polls SNMPv2c interface stats & rapidly resolves newly observed ifIndices."""
    await asyncio.sleep(5)
    last_full_poll: Dict[str, float] = {}
    while True:
        try:
            loop = asyncio.get_running_loop()
            idle_timeout = int(config.get("collector", {}).get("device_idle_timeout_seconds", 1800))
            if ingest_queue.qsize() < 1000:
                snmp_cache.prune_inactive_devices(max_idle_seconds=idle_timeout)
            now_ts = int(time.time())
            for dev_id, dev in list(snmp_cache.devices.items()):
                if not (dev.get("snmp_enabled") and dev.get("snmp_community")):
                    continue
                if now_ts < int(dev.get("next_poll_after") or 0):
                    continue
                if (now_ts - last_full_poll.get(dev_id, 0.0)) >= 120:
                    await loop.run_in_executor(_snmp_executor, snmp_cache.poll_device_and_update, dev_id, 2.0)
                    last_full_poll[dev_id] = time.time()
                else:
                    await loop.run_in_executor(_snmp_executor, snmp_cache.sync_missing_observed_interfaces, dev_id, 1.5)
            await asyncio.sleep(15)
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.debug(f"SNMP polling loop error: {e}")
            await asyncio.sleep(15)

async def retention_worker():
    """Periodically trims raw_flows beyond raw_retention_hours and 1m rollups beyond agg_1m_retention_days (only after hourly rollup)."""
    await asyncio.sleep(60)
    while True:
        try:
            if hasattr(storage, "prune_old_flows"):
                s_cfg = config.get("storage", {})
                raw_hrs = int(s_cfg.get("raw_retention_hours", 2))
                agg_1m_days = int(s_cfg.get("agg_1m_retention_days", 7))
                agg_days = int(s_cfg.get("retention_days", 90))
                loop = asyncio.get_running_loop()
                await loop.run_in_executor(
                    _ingest_executor, storage.prune_old_flows, raw_hrs, agg_1m_days, agg_days
                )
            await asyncio.sleep(1800)
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.debug(f"Retention worker error: {e}")
            await asyncio.sleep(1800)

async def hourly_rollup_worker():
    """Incrementally backfills historical 1m rollups into 1h rollups (1 hour per slice) and refreshes recent hours every 10m."""
    await asyncio.sleep(20)
    backfill_done = False
    while True:
        try:
            if hasattr(storage, "rollup_to_hourly"):
                loop = asyncio.get_running_loop()
                res = await loop.run_in_executor(_ingest_executor, storage.rollup_to_hourly, 12)
                if not isinstance(res, dict) or res.get("status") != "OK":
                    err_txt = res.get("error") if isinstance(res, dict) else "unknown error"
                    logger.warning(f"Hourly rollup batch failed (will retry in 60s): {err_txt}")
                    await asyncio.sleep(60)
                    continue
                hrs_done = int(res.get("hours_backfilled") or 0)
                rem_h = int(res.get("remaining_unrolled_hours") or 0)
                rem_d = float(res.get("remaining_unrolled_days") or 0.0)
                if hrs_done > 0:
                    logger.info(
                        f"Hourly rollup progress: backfilled={hrs_done}h, "
                        f"remaining={rem_h}h (~{rem_d}d), elapsed={res.get('elapsed_sec')}s"
                    )
                    _ttl_clear()
                if rem_h > 0:
                    backfill_done = False
                    await asyncio.sleep(3)
                    continue
                if not backfill_done and rem_h == 0:
                    backfill_done = True
                    logger.info("Hourly rollup backfill caught up with all historical hours.")
            await asyncio.sleep(600)
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.warning(f"Hourly rollup worker error: {e}")
            await asyncio.sleep(60)

async def flowspec_detection_worker():
    """Continuously scans for DDoS attacks, enforces FlowSpec TTL withdrawals, and triggers policy actions."""
    await asyncio.sleep(10)
    while True:
        interval = 15
        try:
            cfg = flowspec_manager.get_config()
            interval = max(5, min(120, int(cfg.get("scan_interval_seconds", 15))))
            loop = asyncio.get_running_loop()

            # 1. Auto-withdraw expired FlowSpec/RTBH rules
            expired = await loop.run_in_executor(None, flowspec_manager.expire_due_rules)
            for exp_rule in expired:
                await broadcast_ws({"type": "FLOWSPEC_EVENT", "data": {"action": "EXPIRED", "rule": exp_rule}}, unrestricted_only=True)

            # 2. Run DDoS detection & policy evaluation when enabled
            if flowspec_manager.is_detection_enabled():
                attacks = await loop.run_in_executor(None, ddos_detector.scan_for_attacks, 5)
                if attacks:
                    new_rules = await loop.run_in_executor(None, flowspec_manager.evaluate_detected_attacks, attacks)
                    for nr in new_rules:
                        await broadcast_ws({"type": "FLOWSPEC_EVENT", "data": {"action": nr.get("status"), "rule": nr}}, unrestricted_only=True)
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.debug(f"FlowSpec worker error: {e}")
        await asyncio.sleep(interval)

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Initializing AegisFlow Network Intelligence Engine...")
    snmp_cache.history_sink = storage
    
    # Pre-seed historical telemetry only if explicitly enabled in config.yaml
    if config.get("simulation", {}).get("seed_on_empty_db", False):
        count_check = storage.query("SELECT COUNT(*) AS c FROM raw_flows;")
        if not count_check or count_check[0].get("c", 0) < 500:
            seed_initial_telemetry(storage, hours=2, flows_per_batch=400)
            inject_attacks_into_storage(storage)
    else:
        logger.info("Production mode: sample telemetry seeding is disabled. Ready for live router flows.")

    # Start UDP Flow Listeners
    await listener_mgr.start_listeners(config)

    # Start background ingestion, ticker, SNMP poller, FlowSpec speaker/worker, and report scheduler tasks
    if flowspec_manager.get_status().get("enabled"):
        await flowspec_manager.start_bgp_speaker()
    else:
        logger.info("FlowSpec engine is STOPPED by default. Start it anytime from FlowSpec & RTBH tab.")
    worker_task = asyncio.create_task(ingestion_worker())
    ticker_task = asyncio.create_task(live_traffic_ticker())
    scheduler_task = asyncio.create_task(report_scheduler.start())
    attack_task = asyncio.create_task(attack_campaign_worker())
    snmp_task = asyncio.create_task(snmp_polling_worker())
    retention_task = asyncio.create_task(retention_worker())
    rollup_task = asyncio.create_task(hourly_rollup_worker())
    flowspec_task = asyncio.create_task(flowspec_detection_worker())

    yield

    logger.info("Shutting down AegisFlow...")
    report_scheduler.stop()
    listener_mgr.stop_listeners()
    worker_task.cancel()
    ticker_task.cancel()
    scheduler_task.cancel()
    attack_task.cancel()
    snmp_task.cancel()
    retention_task.cancel()
    rollup_task.cancel()
    flowspec_task.cancel()
    await flowspec_manager.stop_bgp_speaker()
    storage.close()

app = FastAPI(title="AegisFlow Network Intelligence Engine", version="2.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(GZipMiddleware, minimum_size=500)

# ---------------- FAST IN-MEMORY TTL RESPONSE CACHE ----------------
import threading as _threading
_ttl_lock = _threading.Lock()
_ttl_cache: dict = {}

def _ttl_get(key: str, ttl_sec: float, fn):
    now = time.time()
    with _ttl_lock:
        entry = _ttl_cache.get(key)
        if entry is not None and (now - entry[0]) < ttl_sec:
            return entry[1]
    val = fn()
    with _ttl_lock:
        if len(_ttl_cache) > 128:
            cutoff = now - 30.0
            for k in [k for k, v in _ttl_cache.items() if v[0] < cutoff]:
                _ttl_cache.pop(k, None)
        _ttl_cache[key] = (now, val)
    return val

def _ttl_clear():
    with _ttl_lock:
        _ttl_cache.clear()
    _pattern_options_cache["data"] = None
    _pattern_options_cache["ts"] = 0.0

# ---------------- AUTH & RBAC HELPERS + MIDDLEWARE ----------------
import ipaddress as _ipaddress
import socket as _socket
from urllib.parse import urlparse as _urlparse

_COOKIE_NAME = "aegisflow_session"
_PUBLIC_API_PATHS = {
    "/api/v1/health",
    "/api/v1/auth/login",
    "/api/v1/auth/logout",
    "/api/v1/auth/me",
    "/api/v1/alerts/mock-webhook",
}
_TAB_PREFIX_MAP = [
    ("/api/v1/raw-flows", "explorer"),
    ("/api/v1/billing", "billing"),
    ("/api/v1/capacity", "capacity"),
    ("/api/v1/qos", "qos"),
    ("/api/v1/flowspec", "flowspec"),
    ("/api/v1/security", "security"),
    ("/api/v1/geomap", "geomap"),
    ("/api/v1/peering", "peering"),
    ("/api/v1/reports", "reports"),
]

def _extract_token(request: Request) -> str:
    cookie_tok = request.cookies.get(_COOKIE_NAME)
    if cookie_tok:
        return cookie_tok
    auth_hdr = request.headers.get("Authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        return auth_hdr[7:].strip()
    return ""

def _user_scope_ctx(request: Request):
    user = getattr(request.state, "user", None)
    if not user or auth_manager.is_unrestricted(user):
        return user, None, "admin"
    return user, user.get("scope"), f"u:{user['username']}"

def _validate_private_webhook(url_str: str) -> tuple:
    raw = str(url_str or "").strip()
    if not raw:
        return True, ""
    parsed = _urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, "Webhook URL must use http:// or https:// with a valid host."
    host = parsed.hostname.strip().lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        return True, ""
    try:
        ip_obj = _ipaddress.ip_address(host)
        if ip_obj.is_private or ip_obj.is_loopback:
            return True, ""
        return False, f"Blocked public webhook destination IP '{host}' (Air-Gap Mandate)."
    except ValueError:
        try:
            infos = _socket.getaddrinfo(host, None)
            for info in infos:
                resolved = _ipaddress.ip_address(info[4][0])
                if not (resolved.is_private or resolved.is_loopback):
                    return False, f"Webhook host '{host}' resolves to public IP '{resolved}' (Air-Gap Mandate)."
            return True, ""
        except Exception:
            return False, f"Could not validate internal webhook host '{host}'."

@app.middleware("http")
async def auth_rbac_middleware(request: Request, call_next):
    path = request.url.path
    method = request.method.upper()

    if method == "OPTIONS" or not path.startswith("/api/v1/") or path in _PUBLIC_API_PATHS:
        return await call_next(request)

    token = _extract_token(request)
    user = auth_manager.verify_session_token(token)
    if not user:
        return JSONResponse(status_code=401, content={"error": "Authentication required"})

    request.state.user = user
    is_admin = user.get("role") == "admin"

    if not is_admin:
        # Admin-only paths and all state-modifying actions
        is_admin_only = (
            path.startswith("/api/v1/admin/")
            or (path.startswith("/api/v1/system/") and not (path == "/api/v1/system/retention-status" and method == "GET"))
            or path.startswith("/api/v1/simulate/")
            or (path.startswith("/api/v1/devices") and method != "GET")
            or (path.startswith("/api/v1/upstreams") and method != "GET")
            or (path.startswith("/api/v1/reports") and method != "GET")
            or (path.startswith("/api/v1/flowspec") and method != "GET" and path != "/api/v1/flowspec/preview")
            or path == "/api/v1/security/mitigate"
            or path == "/api/v1/notifications/test"
        )
        if is_admin_only:
            return JSONResponse(status_code=403, content={"error": "Administrator privileges required"})

        # CSV / report export gating
        if "/export" in path and not user.get("scope", {}).get("can_export_csv", True):
            return JSONResponse(status_code=403, content={"error": "Export permission disabled for this account"})

        # Tab-level endpoint gating
        for prefix, tab_id in _TAB_PREFIX_MAP:
            if path.startswith(prefix) and not tab_allowed_for_user(user, tab_id):
                return JSONResponse(status_code=403, content={"error": f"Access to '{tab_id}' module is restricted"})

    return await call_next(request)

# ---------------- AUTH & ADMIN ENDPOINTS ----------------

@app.post("/api/v1/auth/login")
async def auth_login(request: Request):
    try:
        body = await request.json()
    except Exception:
        body = {}
    res = auth_manager.authenticate(body.get("username", ""), body.get("password", ""))
    if not res:
        return JSONResponse(status_code=401, content={"error": "Invalid username or password"})
    resp = JSONResponse(content={"status": "SUCCESS", "user": res["user"], "token": res["token"]})
    resp.set_cookie(
        key=_COOKIE_NAME,
        value=res["token"],
        max_age=43200,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return resp

@app.post("/api/v1/auth/logout")
def auth_logout():
    resp = JSONResponse(content={"status": "SUCCESS"})
    resp.delete_cookie(key=_COOKIE_NAME, path="/")
    return resp

@app.get("/api/v1/auth/me")
def auth_me(request: Request):
    user = auth_manager.verify_session_token(_extract_token(request))
    if not user:
        return {"authenticated": False, "user": None}
    return {"authenticated": True, "user": user}

@app.post("/api/v1/auth/change-password")
async def auth_change_password(request: Request):
    user = getattr(request.state, "user", None)
    if not user:
        return JSONResponse(status_code=401, content={"error": "Authentication required"})
    body = await request.json()
    try:
        res = auth_manager.change_own_password(
            user["username"],
            body.get("current_password", ""),
            body.get("new_password", ""),
        )
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})
    resp = JSONResponse(content={"status": "SUCCESS", "user": res["user"], "token": res["token"]})
    resp.set_cookie(
        key=_COOKIE_NAME,
        value=res["token"],
        max_age=43200,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return resp

@app.get("/api/v1/admin/users")
def admin_list_users():
    # Supply active device/interface metadata so Admin can check boxes easily
    devices_meta = [
        {
            "device_id": d.get("device_id"),
            "hostname": d.get("hostname") or d.get("ip"),
            "ip": d.get("ip"),
            "site": d.get("site", "Default"),
            "vendor": d.get("vendor", "Generic"),
        }
        for d in sorted(
            snmp_cache.devices.values(),
            key=lambda x: (not bool(x.get("snmp_enabled")), not bool(x.get("auto_discovered")), str(x.get("hostname", ""))),
        )[:150]
    ]
    ifaces_meta = sorted(
        {
            str(m.get("name"))
            for m in snmp_cache.interfaces.values()
            if m.get("name")
        }
    )[:150]
    sites_meta = sorted({str(d.get("site")) for d in snmp_cache.devices.values() if d.get("site")})[:80]
    upstreams_meta = sorted({str(u.get("provider_name")) for u in upstream_manager.get_all() if u.get("provider_name")})
    return {
        "users": auth_manager.list_users(),
        "options": {
            "tabs": ALL_USER_TABS,
            "devices": devices_meta,
            "interfaces": ifaces_meta,
            "sites": sites_meta,
            "upstreams": upstreams_meta,
        },
    }

@app.post("/api/v1/admin/users")
async def admin_create_user(request: Request):
    body = await request.json()
    try:
        created = auth_manager.create_user(
            username=body.get("username", ""),
            password=body.get("password", ""),
            role=body.get("role", "user"),
            full_name=body.get("full_name", ""),
            scope=body.get("scope"),
            active=bool(body.get("active", True)),
        )
        _ttl_clear()
        return {"status": "SUCCESS", "user": created}
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})

@app.put("/api/v1/admin/users/{username}")
async def admin_update_user(username: str, request: Request):
    body = await request.json()
    try:
        updated = auth_manager.update_user(
            username=username,
            role=body.get("role"),
            full_name=body.get("full_name"),
            password=body.get("password"),
            scope=body.get("scope"),
            active=body.get("active"),
        )
        _ttl_clear()
        return {"status": "SUCCESS", "user": updated}
    except KeyError as e:
        return JSONResponse(status_code=404, content={"error": str(e)})
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})

@app.delete("/api/v1/admin/users/{username}")
def admin_delete_user(username: str, request: Request):
    actor = getattr(request.state, "user", {}).get("username", "")
    try:
        auth_manager.delete_user(username, acting_username=actor)
        _ttl_clear()
        return {"status": "SUCCESS", "deleted": username}
    except KeyError as e:
        return JSONResponse(status_code=404, content={"error": str(e)})
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})

@app.get("/api/v1/admin/config")
def admin_get_config():
    return {"config": config, "config_path": config_path}

@app.put("/api/v1/admin/config")
async def admin_update_config(request: Request):
    body = await request.json()
    new_cfg = body.get("config") if isinstance(body.get("config"), dict) else body
    if not isinstance(new_cfg, dict):
        return JSONResponse(status_code=400, content={"error": "Invalid configuration payload"})

    # Enforce Air-Gap webhook IP validation (AGENTS.md)
    webhook_url = (new_cfg.get("alerting") or {}).get("dispatch_webhook", "")
    ok, err_msg = _validate_private_webhook(webhook_url)
    if not ok:
        return JSONResponse(status_code=400, content={"error": err_msg})

    # Merge top-level sections cleanly
    restart_keys = ("server", "listeners")
    old_restart_snap = {k: config.get(k) for k in restart_keys}
    merged = dict(config)
    for section, vals in new_cfg.items():
        if isinstance(vals, dict) and isinstance(merged.get(section), dict):
            sec_copy = dict(merged[section])
            sec_copy.update(vals)
            merged[section] = sec_copy
        else:
            merged[section] = vals

    tmp_cfg = f"{config_path}.tmp"
    os.makedirs(os.path.dirname(config_path) or "config", exist_ok=True)
    with open(tmp_cfg, "w", encoding="utf-8") as f:
        yaml.safe_dump(merged, f, sort_keys=False)
    os.replace(tmp_cfg, config_path)

    # Apply live-reloadable settings in memory
    config.clear()
    config.update(merged)
    snmp_cache.default_snmp_community = str(
        (config.get("enrichment") or {}).get("default_snmp_community", "") or ""
    ).strip()
    ddos_detector.reload_config(config)
    anomaly_detector.config = config
    _ttl_clear()

    restart_required = any(config.get(k) != old_restart_snap.get(k) for k in restart_keys)
    return {
        "status": "SUCCESS",
        "restart_required": restart_required,
        "config": config,
    }

# ---------------- API ENDPOINTS ----------------

@app.get("/api/v1/health")
def get_system_health():
    return {
        "status": "HEALTHY",
        "service": "AegisFlow",
        "timestamp": int(time.time()),
        "ingest_queue_size": ingest_queue.qsize(),
    }

@app.get("/api/v1/system/retention-status")
def get_retention_status():
    """Returns configured 3-tier pyramid retention policy and live stored coverage across tiers."""
    s_cfg = config.get("storage", {})
    policy = {
        "raw_retention_hours": int(s_cfg.get("raw_retention_hours", 2)),
        "agg_1m_retention_days": int(s_cfg.get("agg_1m_retention_days", 7)),
        "retention_days": int(s_cfg.get("retention_days", 90)),
    }
    stats = _ttl_get(
        "system:retention-stats",
        15.0,
        lambda: storage.get_retention_stats() if hasattr(storage, "get_retention_stats") else {"tables": {}, "unrolled_days": 0, "db_size_mb": 0.0},
    )
    return {
        "policy": policy,
        "stats": stats,
    }

@app.post("/api/v1/system/run-rollup")
async def trigger_hourly_rollup():
    """Admin-only: immediately runs up to 24 hours of OOM-proof 1h-at-a-time rollup backfill."""
    if not hasattr(storage, "rollup_to_hourly"):
        return JSONResponse(status_code=400, content={"error": "Storage engine does not support hourly rollups"})
    loop = asyncio.get_running_loop()
    result = await loop.run_in_executor(_ingest_executor, storage.rollup_to_hourly, 24)
    _ttl_clear()
    stats = storage.get_retention_stats() if hasattr(storage, "get_retention_stats") else {}
    return {
        "status": result.get("status", "OK"),
        "rollup": result,
        "stats": stats,
    }

@app.post("/api/v1/system/clear-data")
async def clear_historical_data(request: Request):
    """Purges historical flow telemetry, alerts, and optionally sample devices/reports."""
    import json, glob, shutil
    try:
        body = await request.json()
    except Exception:
        body = {}

    clear_flows = bool(body.get("clear_flows", True))
    clear_devices = bool(body.get("clear_devices", False))
    clear_reports = bool(body.get("clear_reports", False))

    cleared = {"flows": False, "devices": False, "reports": False}

    if clear_flows:
        if attack_controller.is_active:
            attack_controller.stop()
        try:
            if hasattr(storage, "clear_all"):
                storage.clear_all()
            elif getattr(storage, "con", None) is not None:
                with storage._rwlock.write_lock():
                    storage.con.execute("DELETE FROM raw_flows;")
                    storage.con.execute("DELETE FROM flows_1m_agg;")
                    storage.con.execute("DELETE FROM flows_5m_rollup;")
                    storage.con.execute("DELETE FROM alerts;")
                    storage.con.execute("CHECKPOINT;")
            elif getattr(storage, "client", None) is not None:
                storage.client.command("TRUNCATE TABLE IF EXISTS raw_flows")
                storage.client.command("TRUNCATE TABLE IF EXISTS flows_5m_rollup")
        except Exception as e:
            logger.error(f"Error clearing storage tables: {e}")

        for fpath in ("data/report_runs.json",):
            if os.path.exists(fpath):
                try:
                    os.remove(fpath)
                except Exception:
                    pass
        for dpath in ("data/spooled_emails", "reports/spool", "reports/generated"):
            if os.path.isdir(dpath):
                for item in glob.glob(os.path.join(dpath, "*")):
                    try:
                        if os.path.isfile(item):
                            os.remove(item)
                        elif os.path.isdir(item):
                            shutil.rmtree(item)
                    except Exception:
                        pass
        cleared["flows"] = True

    if clear_devices:
        snmp_cache.devices.clear()
        snmp_cache.device_by_ip.clear()
        snmp_cache.interfaces.clear()
        for cfg_file in ("config/devices.json", "config/interfaces.json"):
            try:
                with open(cfg_file, "w", encoding="utf-8") as f:
                    json.dump({}, f, indent=2)
            except Exception:
                pass
        cleared["devices"] = True

    if clear_reports:
        report_manager.reports.clear()
        try:
            with open("data/reports.json", "w", encoding="utf-8") as f:
                json.dump({}, f, indent=2)
        except Exception:
            pass
        cleared["reports"] = True

    _ttl_clear()
    logger.info(f"Historical data purge executed: {cleared}")
    return {"status": "SUCCESS", "cleared": cleared, "timestamp": int(time.time())}

@app.get("/api/v1/overview")
def get_overview(request: Request, minutes: int = Query(60, ge=1, le=1440)):
    user, scope, ckey = _user_scope_ctx(request)
    eff_min = clamp_minutes_for_user(user, minutes)
    return _ttl_get(f"{ckey}:overview:{eff_min}", 5.0, lambda: top_talkers.get_overview_kpis(minutes=eff_min, user_scope=scope))

@app.get("/api/v1/throughput-timeseries")
def get_timeseries(request: Request, minutes: int = Query(60, ge=5, le=1440)):
    user, scope, ckey = _user_scope_ctx(request)
    eff_min = clamp_minutes_for_user(user, minutes)
    return _ttl_get(f"{ckey}:ts:{eff_min}", 5.0, lambda: top_talkers.get_throughput_timeseries(minutes=eff_min, user_scope=scope))

@app.get("/api/v1/top-talkers/sources")
def get_top_sources(request: Request, limit: int = 10, minutes: int = 60):
    user, scope, ckey = _user_scope_ctx(request)
    eff_min = clamp_minutes_for_user(user, minutes)
    return _ttl_get(f"{ckey}:src:{limit}:{eff_min}", 5.0, lambda: top_talkers.get_top_source_ips(limit=limit, minutes=eff_min, user_scope=scope))

@app.get("/api/v1/top-talkers/destinations")
def get_top_destinations(request: Request, limit: int = 10, minutes: int = 60):
    user, scope, ckey = _user_scope_ctx(request)
    eff_min = clamp_minutes_for_user(user, minutes)
    return _ttl_get(f"{ckey}:dst:{limit}:{eff_min}", 5.0, lambda: top_talkers.get_top_destination_ips(limit=limit, minutes=eff_min, user_scope=scope))

@app.get("/api/v1/conversations")
def get_conversations(request: Request, limit: int = 15, minutes: int = 60):
    user, scope, ckey = _user_scope_ctx(request)
    eff_min = clamp_minutes_for_user(user, minutes)
    return _ttl_get(f"{ckey}:conv:{limit}:{eff_min}", 5.0, lambda: top_talkers.get_top_conversations(limit=limit, minutes=eff_min, user_scope=scope))

@app.get("/api/v1/applications")
def get_applications(request: Request, limit: int = 10, minutes: int = 60):
    user, scope, ckey = _user_scope_ctx(request)
    eff_min = clamp_minutes_for_user(user, minutes)
    return _ttl_get(f"{ckey}:apps:{limit}:{eff_min}", 5.0, lambda: top_talkers.get_top_applications(limit=limit, minutes=eff_min, user_scope=scope))

@app.get("/api/v1/directions")
def get_directions(request: Request, minutes: int = 60):
    user, scope, ckey = _user_scope_ctx(request)
    eff_min = clamp_minutes_for_user(user, minutes)
    return _ttl_get(f"{ckey}:dirs:{eff_min}", 5.0, lambda: top_talkers.get_direction_breakdown(minutes=eff_min, user_scope=scope))

@app.get("/api/v1/peering/matrix")
def get_peering_matrix(request: Request, limit: int = 20, minutes: int = 60):
    user, scope, ckey = _user_scope_ctx(request)
    eff_min = clamp_minutes_for_user(user, minutes)
    return _ttl_get(f"{ckey}:peer_mat:{limit}:{eff_min}", 8.0, lambda: peering_analyzer.get_asn_matrix(limit=limit, minutes=eff_min, user_scope=scope))

@app.get("/api/v1/peering/summary")
def get_peering_summary(request: Request, minutes: int = 60):
    user, scope, ckey = _user_scope_ctx(request)
    eff_min = clamp_minutes_for_user(user, minutes)
    return _ttl_get(f"{ckey}:peer_sum:{eff_min}", 8.0, lambda: peering_analyzer.get_transit_vs_peering_summary(minutes=eff_min, user_scope=scope))

@app.get("/api/v1/interfaces/utilization")
def get_interface_utilization(
    request: Request,
    limit: int = 50,
    minutes: int = 15,
    device_name: str = None,
    if_description: str = None,
    status: str = None,
):
    user, scope, ckey = _user_scope_ctx(request)
    eff_min = clamp_minutes_for_user(user, minutes)
    key = f"{ckey}:if_util:{limit}:{eff_min}:{device_name or ''}:{if_description or ''}:{status or ''}"
    return _ttl_get(
        key,
        10.0,
        lambda: interface_analyzer.get_interface_utilization(
            limit=limit,
            minutes=eff_min,
            device_name=device_name,
            if_description=if_description,
            status_filter=status,
            user_scope=scope,
        ),
    )

@app.get("/api/v1/interfaces/history")
def get_interface_history(
    request: Request,
    device_id: str = Query(...),
    if_index: int = Query(...),
    minutes: int = 60,
    start_time: str = None,
    end_time: str = None,
):
    user, scope, _ = _user_scope_ctx(request)
    eff_min = clamp_minutes_for_user(user, minutes)
    res = interface_analyzer.get_interface_history(
        device_id=device_id,
        if_index=if_index,
        minutes=eff_min,
        start_time=start_time,
        end_time=end_time,
        user_scope=scope,
    )
    if isinstance(res, dict) and res.get("source") == "BLOCKED":
        return JSONResponse(status_code=403, content={"error": "Interface access restricted by account policy"})
    return res

@app.get("/api/v1/subnets/history")
async def get_subnet_history(
    request: Request,
    subnet: str = Query(...),
    minutes: int = 60,
    start_time: str = None,
    end_time: str = None,
    device_name: str = None,
    in_if_name: str = None,
):
    user, scope, ckey = _user_scope_ctx(request)
    eff_min = clamp_minutes_for_user(user, minutes)
    key = f"{ckey}:sub_hist:{subnet}:{eff_min}:{start_time or ''}:{end_time or ''}:{device_name or ''}:{in_if_name or ''}"
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(
        None,
        lambda: _ttl_get(
            key,
            10.0,
            lambda: pattern_engine.get_subnet_history(
                subnet=subnet,
                minutes=eff_min,
                start_time=start_time,
                end_time=end_time,
                device_name=device_name,
                in_if_name=in_if_name,
                user_scope=scope,
            ),
        ),
    )

@app.get("/api/v1/interfaces/utilization/export")
def export_interface_utilization_csv(
    request: Request,
    minutes: int = 60,
    device_name: str = None,
    if_description: str = None,
):
    import csv, io
    from fastapi.responses import Response
    user, scope, _ = _user_scope_ctx(request)
    eff_min = clamp_minutes_for_user(user, minutes)
    rows = interface_analyzer.get_interface_utilization(
        limit=500,
        minutes=eff_min,
        device_name=device_name,
        if_description=if_description,
        user_scope=scope,
    )
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Device Hostname", "Device IP", "Site", "Vendor",
        "Interface Name", "Interface Description (ifAlias)", "Capacity", "Oper Status",
        "Flow IN Mbps", "SNMP IN Mbps", "SNMP OUT Mbps", "Utilization %", "Health Status"
    ])
    for r in rows:
        writer.writerow([
            r.get("device_name"), r.get("device_ip"), r.get("site"), r.get("vendor"),
            r.get("if_name"), r.get("if_alias"), r.get("speed_readable"), r.get("oper_status", "UP"),
            r.get("current_in_mbps", 0), r.get("snmp_in_mbps", 0), r.get("snmp_out_mbps", 0),
            r.get("utilization_pct", 0), r.get("status")
        ])
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=aegisflow_interface_utilization.csv"},
    )

@app.get("/api/v1/site-to-site")
def get_site_to_site(minutes: int = 60):
    return _ttl_get(f"site_to_site:{minutes}", 30.0, lambda: interface_analyzer.get_site_to_site_traffic(minutes=minutes))

@app.get("/api/v1/geomap")
def get_geomap(minutes: int = 30):
    return interface_analyzer.get_geographic_flow_map(minutes=minutes)

@app.get("/api/v1/qos/breakdown")
def get_qos_breakdown(minutes: int = 60):
    return qos_analyzer.get_qos_breakdown(minutes=minutes)

@app.get("/api/v1/qos/compliance")
def get_qos_compliance(minutes: int = 60):
    return qos_analyzer.validate_policy_compliance(minutes=minutes)

@app.get("/api/v1/security/ddos")
def get_ddos_attacks(window_minutes: int = 15):
    attacks = ddos_detector.scan_for_attacks(window_minutes=window_minutes)
    for att in attacks:
        state_info = flowspec_manager.get_mitigation_state_for_target(att.get("target_ip", ""))
        att["mitigation_state"] = state_info.get("mitigation_state", "UNMITIGATED")
        att["mitigation_rule_id"] = state_info.get("mitigation_rule_id")
        if state_info.get("whitelist_reason"):
            att["whitelist_reason"] = state_info["whitelist_reason"]
    return attacks

@app.get("/api/v1/security/anomalies")
def get_anomalies(window_minutes: int = 15):
    return anomaly_detector.scan_for_anomalies(window_minutes=window_minutes)

@app.post("/api/v1/security/mitigate")
async def apply_mitigation(
    request: Request,
    alert_id: str = Query(None),
    action: str = Query(None),
    target_ip: str = Query(None),
    attack_type: str = Query(None),
):
    """Deploys a real BGP FlowSpec or RTBH mitigation rule via FlowSpecManager."""
    user = getattr(request.state, "user", None)
    actor = (user or {}).get("username", "admin")
    try:
        body = await request.json()
        if not isinstance(body, dict):
            body = {}
    except Exception:
        body = {}

    eff_alert_id = str(body.get("alert_id") or alert_id or "")
    eff_target_ip = str(body.get("target_ip") or target_ip or "")
    eff_attack_type = str(body.get("attack_type") or attack_type or "Manual DDoS Mitigation")
    eff_action_raw = body.get("action") or action or "discard"
    if isinstance(eff_action_raw, str):
        action_obj = {"type": eff_action_raw}
    else:
        action_obj = dict(eff_action_raw)

    match_obj = dict(body.get("match") or {})
    if eff_target_ip and not match_obj.get("destination_prefix"):
        match_obj["destination_prefix"] = eff_target_ip

    # If target_ip was omitted (legacy alert_id-only call), look up alert record from storage
    if not match_obj.get("destination_prefix") and eff_alert_id:
        rows = storage.query(f"SELECT target_ip, title FROM alerts WHERE alert_id = '{eff_alert_id.replace(chr(39), '')}' LIMIT 1;")
        if rows and rows[0].get("target_ip"):
            match_obj["destination_prefix"] = str(rows[0]["target_ip"])
            if not body.get("attack_type") and rows[0].get("title"):
                eff_attack_type = str(rows[0]["title"])

    if not match_obj.get("destination_prefix"):
        return JSONResponse(status_code=400, content={"error": "target_ip or match.destination_prefix is required"})

    if body.get("rate_limit_mbps") is not None:
        action_obj["rate_limit_mbps"] = body["rate_limit_mbps"]
    if body.get("redirect_rt"):
        action_obj["redirect_rt"] = body["redirect_rt"]
    if body.get("dscp") is not None:
        action_obj["dscp"] = body["dscp"]

    try:
        rule = await asyncio.get_running_loop().run_in_executor(
            None,
            lambda: flowspec_manager.create_and_deploy_rule(
                payload={
                    "alert_id": eff_alert_id,
                    "attack_type": eff_attack_type,
                    "match": match_obj,
                    "action": action_obj,
                    "ttl_minutes": body.get("ttl_minutes"),
                    "target_peer_ids": body.get("peer_ids") or body.get("target_peer_ids") or [],
                },
                actor=actor,
                force_mode=body.get("mode") or "AUTO_MITIGATE",
            ),
        )
        await broadcast_ws({"type": "FLOWSPEC_EVENT", "data": {"action": rule.get("status"), "rule": rule}}, unrestricted_only=True)
        return {
            "status": rule.get("status"),
            "alert_id": eff_alert_id,
            "rule_id": rule.get("rule_id"),
            "action_taken": rule["action"]["type"],
            "rule": rule,
            "delivery": rule.get("delivery", []),
            "vendor_configs": rule.get("vendor_configs", {}),
            "message": f"Rule {rule['rule_id']} ({rule['action']['type']} -> {rule['match']['destination_prefix']}) status: {rule['status']} ({len(rule.get('delivery', []))} peer target(s)).",
        }
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})

# ================= CARRIER-GRADE BGP FLOWSPEC & RTBH APIs =================

@app.get("/api/v1/flowspec/status")
def flowspec_status():
    return flowspec_manager.get_status()

@app.get("/api/v1/flowspec/config")
def flowspec_get_config():
    return flowspec_manager.get_config()

@app.put("/api/v1/flowspec/config")
async def flowspec_update_config(request: Request):
    user = getattr(request.state, "user", None)
    body = await request.json()
    try:
        updated = flowspec_manager.update_config(body, actor=(user or {}).get("username", "admin"))
        return {"status": "SUCCESS", "config": updated}
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})

@app.post("/api/v1/flowspec/start")
async def flowspec_start_engine(request: Request):
    user = getattr(request.state, "user", None)
    try:
        body = await request.json()
        if not isinstance(body, dict):
            body = {}
    except Exception:
        body = {}
    try:
        st = await flowspec_manager.start_engine_async(
            mode=body.get("mode"),
            auto_dry_run=body.get("auto_dry_run"),
            actor=(user or {}).get("username", "admin"),
        )
        await broadcast_ws({"type": "FLOWSPEC_EVENT", "data": {"action": "STARTED", "status": st}}, unrestricted_only=True)
        return {"status": "SUCCESS", "flowspec_status": st, "config": flowspec_manager.get_config()}
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})

@app.post("/api/v1/flowspec/stop")
async def flowspec_stop_engine(request: Request):
    user = getattr(request.state, "user", None)
    try:
        body = await request.json()
        if not isinstance(body, dict):
            body = {}
    except Exception:
        body = {}
    st = await flowspec_manager.stop_engine_async(
        withdraw_active=bool(body.get("withdraw_active", False)),
        actor=(user or {}).get("username", "admin"),
    )
    await broadcast_ws({"type": "FLOWSPEC_EVENT", "data": {"action": "STOPPED", "status": st}}, unrestricted_only=True)
    return {"status": "SUCCESS", "flowspec_status": st, "config": flowspec_manager.get_config()}

@app.post("/api/v1/flowspec/auto-dry-run")
async def flowspec_toggle_auto_dry_run(request: Request):
    user = getattr(request.state, "user", None)
    actor = (user or {}).get("username", "admin")
    try:
        body = await request.json()
    except Exception:
        body = {}
    enable = bool(body.get("enabled", False))
    if enable:
        st = await flowspec_manager.start_engine_async(mode="DRY_RUN", auto_dry_run=True, actor=actor)
    else:
        flowspec_manager.update_config({"auto_dry_run": False}, actor=actor)
        st = flowspec_manager.get_status()
    await broadcast_ws({"type": "FLOWSPEC_EVENT", "data": {"action": "AUTO_DRY_RUN", "status": st}}, unrestricted_only=True)
    return {"status": "SUCCESS", "flowspec_status": st}

@app.post("/api/v1/flowspec/rules/clear-history")
async def flowspec_clear_rule_history(request: Request):
    user = getattr(request.state, "user", None)
    try:
        body = await request.json()
    except Exception:
        body = {}
    res = flowspec_manager.clear_rule_history(
        include_dry_run=bool(body.get("include_dry_run", True)),
        actor=(user or {}).get("username", "admin"),
    )
    return {"status": "SUCCESS", **res}

@app.get("/api/v1/flowspec/peers")
def flowspec_list_peers():
    return {"peers": flowspec_manager.list_peers()}

@app.post("/api/v1/flowspec/peers")
async def flowspec_add_peer(request: Request):
    user = getattr(request.state, "user", None)
    body = await request.json()
    try:
        peer = flowspec_manager.add_peer(body, actor=(user or {}).get("username", "admin"))
        return {"status": "SUCCESS", "peer": peer}
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})

@app.put("/api/v1/flowspec/peers/{peer_id}")
async def flowspec_update_peer(peer_id: str, request: Request):
    user = getattr(request.state, "user", None)
    body = await request.json()
    try:
        peer = flowspec_manager.update_peer(peer_id, body, actor=(user or {}).get("username", "admin"))
        return {"status": "SUCCESS", "peer": peer}
    except KeyError as e:
        return JSONResponse(status_code=404, content={"error": str(e)})
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})

@app.delete("/api/v1/flowspec/peers/{peer_id}")
def flowspec_delete_peer(peer_id: str, request: Request):
    user = getattr(request.state, "user", None)
    try:
        return flowspec_manager.delete_peer(peer_id, actor=(user or {}).get("username", "admin"))
    except KeyError as e:
        return JSONResponse(status_code=404, content={"error": str(e)})

@app.post("/api/v1/flowspec/peers/{peer_id}/test")
async def flowspec_test_peer(peer_id: str):
    try:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, flowspec_manager.test_peer, peer_id)
    except KeyError as e:
        return JSONResponse(status_code=404, content={"error": str(e)})

@app.get("/api/v1/flowspec/peers/{peer_id}/router-config")
def flowspec_peer_router_config(peer_id: str):
    try:
        return flowspec_manager.get_peer_router_config(peer_id)
    except KeyError as e:
        return JSONResponse(status_code=404, content={"error": str(e)})

@app.get("/api/v1/flowspec/policies")
def flowspec_list_policies():
    return {"policies": flowspec_manager.list_policies()}

@app.post("/api/v1/flowspec/policies")
async def flowspec_add_policy(request: Request):
    user = getattr(request.state, "user", None)
    body = await request.json()
    try:
        pol = flowspec_manager.add_policy(body, actor=(user or {}).get("username", "admin"))
        return {"status": "SUCCESS", "policy": pol}
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})

@app.put("/api/v1/flowspec/policies/{policy_id}")
async def flowspec_update_policy(policy_id: str, request: Request):
    user = getattr(request.state, "user", None)
    body = await request.json()
    try:
        pol = flowspec_manager.update_policy(policy_id, body, actor=(user or {}).get("username", "admin"))
        return {"status": "SUCCESS", "policy": pol}
    except KeyError as e:
        return JSONResponse(status_code=404, content={"error": str(e)})
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})

@app.delete("/api/v1/flowspec/policies/{policy_id}")
def flowspec_delete_policy(policy_id: str, request: Request):
    user = getattr(request.state, "user", None)
    try:
        return flowspec_manager.delete_policy(policy_id, actor=(user or {}).get("username", "admin"))
    except KeyError as e:
        return JSONResponse(status_code=404, content={"error": str(e)})

@app.get("/api/v1/flowspec/rules")
def flowspec_list_rules(status: str = None, limit: int = 200):
    return {"rules": flowspec_manager.list_rules(status=status, limit=limit)}

@app.post("/api/v1/flowspec/rules")
async def flowspec_create_rule(request: Request):
    user = getattr(request.state, "user", None)
    body = await request.json()
    try:
        force_mode = body.get("mode")
        rule = await asyncio.get_running_loop().run_in_executor(
            None,
            lambda: flowspec_manager.create_and_deploy_rule(
                body,
                actor=(user or {}).get("username", "admin"),
                force_mode=force_mode,
            ),
        )
        await broadcast_ws({"type": "FLOWSPEC_EVENT", "data": {"action": rule.get("status"), "rule": rule}}, unrestricted_only=True)
        return {"status": "SUCCESS", "rule": rule}
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})

@app.post("/api/v1/flowspec/rules/{rule_id}/approve")
async def flowspec_approve_rule(rule_id: str, request: Request):
    user = getattr(request.state, "user", None)
    try:
        rule = await asyncio.get_running_loop().run_in_executor(
            None,
            lambda: flowspec_manager.approve_rule(rule_id, actor=(user or {}).get("username", "admin")),
        )
        await broadcast_ws({"type": "FLOWSPEC_EVENT", "data": {"action": rule.get("status"), "rule": rule}}, unrestricted_only=True)
        return {"status": "SUCCESS", "rule": rule}
    except KeyError as e:
        return JSONResponse(status_code=404, content={"error": str(e)})
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})

@app.post("/api/v1/flowspec/rules/{rule_id}/withdraw")
async def flowspec_withdraw_rule(rule_id: str, request: Request):
    user = getattr(request.state, "user", None)
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        rule = await asyncio.get_running_loop().run_in_executor(
            None,
            lambda: flowspec_manager.withdraw_rule(
                rule_id,
                actor=(user or {}).get("username", "admin"),
                reason=str(body.get("reason") or "MANUAL_WITHDRAW"),
            ),
        )
        await broadcast_ws({"type": "FLOWSPEC_EVENT", "data": {"action": "WITHDRAWN", "rule": rule}}, unrestricted_only=True)
        return {"status": "SUCCESS", "rule": rule}
    except KeyError as e:
        return JSONResponse(status_code=404, content={"error": str(e)})

@app.post("/api/v1/flowspec/rules/{rule_id}/extend")
async def flowspec_extend_rule(rule_id: str, request: Request):
    user = getattr(request.state, "user", None)
    try:
        body = await request.json()
    except Exception:
        body = {}
    extra = int(body.get("extra_minutes") or 15)
    try:
        rule = flowspec_manager.extend_rule(rule_id, extra_minutes=extra, actor=(user or {}).get("username", "admin"))
        return {"status": "SUCCESS", "rule": rule}
    except KeyError as e:
        return JSONResponse(status_code=404, content={"error": str(e)})

@app.post("/api/v1/flowspec/withdraw-all")
async def flowspec_withdraw_all(request: Request):
    user = getattr(request.state, "user", None)
    res = await asyncio.get_running_loop().run_in_executor(
        None,
        lambda: flowspec_manager.withdraw_all_rules(actor=(user or {}).get("username", "admin")),
    )
    await broadcast_ws({"type": "FLOWSPEC_EVENT", "data": {"action": "WITHDRAW_ALL", "result": res}}, unrestricted_only=True)
    return {"status": "SUCCESS", **res}

@app.post("/api/v1/flowspec/preview")
async def flowspec_preview_rule(request: Request):
    body = await request.json()
    try:
        return flowspec_manager.preview_rule(body)
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})

@app.get("/api/v1/flowspec/audit")
def flowspec_audit(limit: int = 100):
    return {"entries": flowspec_manager.get_audit_log(limit=limit)}

@app.post("/api/v1/alerts/mock-webhook")
async def mock_webhook_receiver(request: Request):
    """Receives webhook notifications for testing and SIEM integration."""
    payload = await request.json()
    logger.info(f"Mock Webhook received notification: {payload.get('title', 'Alert')}")
    return {"status": "DELIVERED", "received_at": int(time.time())}

@app.get("/api/v1/capacity/forecast")
def get_capacity_forecast(device_id: str = Query("dev-0001"), in_ifindex: int = Query(1)):
    return capacity_planner.forecast_interface_capacity(device_id, in_ifindex)

@app.get("/api/v1/billing/p95")
def get_p95_billing(days: int = 30, interface: str = None):
    return billing_engine.calculate_95th_percentile(interface_filter=interface, days=days)

@app.get("/api/v1/billing/chargebacks")
def get_chargebacks(days: int = 30):
    return billing_engine.generate_tenant_chargeback_report(days=days)

@app.get("/api/v1/devices")
def get_devices(request: Request, limit: int = 100, vendor: str = None, site: str = None, auto_discovered: bool = None):
    user, scope, _ = _user_scope_ctx(request)
    idle_timeout = int(config.get("collector", {}).get("device_idle_timeout_seconds", 1800))
    if ingest_queue.qsize() < 1000:
        snmp_cache.prune_inactive_devices(max_idle_seconds=idle_timeout)
    devices = [d for d in snmp_cache.devices.values() if device_allowed_by_scope(d, scope)]
    if auto_discovered is True:
        devices = [d for d in devices if d.get("auto_discovered") is True or d.get("vendor") == "Auto-Discovered"]
    if vendor:
        devices = [d for d in devices if d.get("vendor", "").lower() == vendor.lower()]
    if site:
        devices = [d for d in devices if site.lower() in d.get("site", "").lower()]
    safe_devices = []
    for d in devices[:limit]:
        item = dict(d)
        comm = item.pop("snmp_community", "")
        item["snmp_configured"] = bool(comm)
        item["snmp_community_masked"] = ("••••" + comm[-2:]) if len(comm) > 2 else ("••••" if comm else "")
        safe_devices.append(item)
    return {
        "total_count": len(devices),
        "filtered_count": len(devices),
        "devices": safe_devices
    }

@app.post("/api/v1/devices")
async def add_or_update_device(request: Request):
    """Allows optional manual registration or metadata override for an exporter router, including SNMP community."""
    req = await request.json()
    ip = req.get("ip")
    if not ip:
        return JSONResponse(status_code=400, content={"error": "Device IP is required"})
    dev_id = req.get("device_id") or f"dev-{ip.replace('.', '-')}"
    existing = snmp_cache.devices.get(dev_id, {})
    comm = (req.get("snmp_community") if req.get("snmp_community") is not None else existing.get("snmp_community", "")) or ""
    comm = str(comm).strip()
    snmp_enabled = bool(req.get("snmp_enabled", bool(comm))) and bool(comm)
    dev_entry = {
        "device_id": dev_id,
        "hostname": req.get("hostname") or existing.get("hostname") or f"router-{ip}",
        "ip": ip,
        "vendor": req.get("vendor") or existing.get("vendor") or "Cisco",
        "model": req.get("model") or existing.get("model") or "Core Router",
        "role": req.get("role") or existing.get("role") or "Edge / Peering",
        "site": req.get("site") or existing.get("site") or "Central DC",
        "city": req.get("city") or existing.get("city") or "Unknown",
        "country": req.get("country") or existing.get("country") or "US",
        "flow_protocol": req.get("flow_protocol") or existing.get("flow_protocol") or "IPFIX / NetFlow",
        "sampling_rate": int(req.get("sampling_rate") or existing.get("sampling_rate") or 1000),
        "status": "ONLINE",
        "snmp_community": comm,
        "snmp_version": req.get("snmp_version") or existing.get("snmp_version") or "v2c",
        "snmp_port": int(req.get("snmp_port") or existing.get("snmp_port") or 161),
        "snmp_enabled": snmp_enabled,
        "snmp_status": "PENDING_POLL" if snmp_enabled else "NOT_CONFIGURED",
        "last_snmp_poll": existing.get("last_snmp_poll"),
    }
    snmp_cache.devices[dev_id] = dev_entry
    snmp_cache.device_by_ip[ip] = dev_entry
    snmp_cache.save_metadata()

    poll_result = None
    if req.get("poll_now") and snmp_enabled:
        loop = asyncio.get_running_loop()
        poll_result = await loop.run_in_executor(None, snmp_cache.poll_device_and_update, dev_id, 2.5)

    safe_dev = dict(dev_entry)
    safe_dev.pop("snmp_community", None)
    safe_dev["snmp_configured"] = bool(comm)
    return {"status": "SUCCESS", "device": safe_dev, "poll_result": poll_result}

@app.post("/api/v1/devices/{device_id}/snmp")
async def configure_device_snmp(device_id: str, request: Request):
    """Configures SNMP community & metadata on a flow-discovered or manual device, optionally polling immediately."""
    req = await request.json()
    dev = snmp_cache.update_device_snmp(
        device_id=device_id,
        snmp_community=req.get("snmp_community", ""),
        snmp_version=req.get("snmp_version", "v2c"),
        snmp_port=int(req.get("snmp_port", 161) or 161),
        snmp_enabled=req.get("snmp_enabled"),
        hostname=req.get("hostname"),
        vendor=req.get("vendor"),
        site=req.get("site"),
        sampling_rate=req.get("sampling_rate"),
    )
    if not dev:
        return JSONResponse(status_code=404, content={"error": f"Device {device_id} not found"})

    poll_result = None
    if req.get("poll_now") and dev.get("snmp_enabled"):
        loop = asyncio.get_running_loop()
        poll_result = await loop.run_in_executor(_snmp_executor, snmp_cache.poll_device_and_update, device_id, 2.5)

    safe_dev = dict(dev)
    comm = safe_dev.pop("snmp_community", "")
    safe_dev["snmp_configured"] = bool(comm)
    return {"status": "SUCCESS", "device": safe_dev, "poll_result": poll_result}

@app.post("/api/v1/devices/{device_id}/snmp/poll")
async def poll_device_snmp_endpoint(device_id: str):
    """Triggers an immediate SNMPv2c poll for interface descriptions, speeds, and traffic counters."""
    loop = asyncio.get_running_loop()
    result = await loop.run_in_executor(_snmp_executor, snmp_cache.poll_device_and_update, device_id, 2.5)
    if result.get("status") != "SUCCESS":
        return JSONResponse(status_code=400, content=result)
    return result

@app.get("/api/v1/devices/{device_id}/details")
def get_device_details(device_id: str, request: Request):
    """Returns full device metadata and all interfaces belonging to this router."""
    user, scope, _ = _user_scope_ctx(request)
    dev = snmp_cache.devices.get(device_id)
    if not dev:
        return JSONResponse(status_code=404, content={"error": f"Device {device_id} not found"})
    if scope and not device_allowed_by_scope(dev, scope):
        return JSONResponse(status_code=403, content={"error": "Device access restricted by account policy"})
    safe_dev = dict(dev)
    comm = safe_dev.pop("snmp_community", "")
    safe_dev["snmp_configured"] = bool(comm)
    safe_dev["snmp_community_masked"] = ("••••" + comm[-2:]) if len(comm) > 2 else ("••••" if comm else "")

    dev_ip = dev.get("ip", "")
    interfaces = interface_analyzer.get_interface_utilization(
        limit=200, minutes=clamp_minutes_for_user(user, 60), device_name=dev.get("hostname") or dev_ip, user_scope=scope
    )
    interfaces = [i for i in interfaces if i.get("device_id") == device_id or i.get("device_ip") == dev_ip]

    return {
        "device": safe_dev,
        "interface_count": len(interfaces),
        "interfaces": interfaces
    }

@app.get("/api/v1/raw-flows")
def get_raw_flows(
    request: Request,
    limit: int = 50,
    src_ip: str = None,
    dst_ip: str = None,
    any_ip: str = None,
    device_id: str = None,
    device_name: str = None,
    interface: str = None,
    src_as: str = None,
    dst_as: str = None,
    protocol: str = None,
    dscp: str = None,
    port: str = None,
    ip_version: str = None,
    logic: str = "AND",
    minutes: int = None,
    start_time: str = None,
    end_time: str = None,
):
    from analytics.filter_builder import compile_multi_field_clauses, sql_escape
    user, scope, _ = _user_scope_ctx(request)
    eff_limit = max(1, min(500, int(limit or 50)))
    time_clauses = []
    if start_time:
        time_clauses.append(f"timestamp >= CAST('{sql_escape(start_time)}' AS TIMESTAMP)")
    if end_time:
        time_clauses.append(f"timestamp <= CAST('{sql_escape(end_time)}' AS TIMESTAMP)")
    if minutes is not None and not start_time and not end_time:
        from analytics.time_utils import utc_cutoff_sql
        eff_min = clamp_minutes_for_user(user, int(minutes or 60))
        time_clauses.append(f"timestamp >= {utc_cutoff_sql(minutes=eff_min)}")

    attr_clauses = []
    for field_name, val in (
        ("src_ip", src_ip),
        ("dst_ip", dst_ip),
        ("any_ip", any_ip),
        ("device_id", device_id),
        ("device_name", device_name),
        ("interface", interface),
        ("src_as", src_as),
        ("dst_as", dst_as),
        ("protocol", protocol),
        ("dscp", dscp),
        ("port", port),
        ("ip_version", ip_version),
    ):
        if val not in (None, ""):
            attr_clauses.extend(compile_multi_field_clauses(field_name, val, use_agg=False, snmp_cache=snmp_cache))

    joiner = " OR " if str(logic or "AND").strip().upper() == "OR" else " AND "
    conditions = ["1=1"] + time_clauses
    if attr_clauses:
        conditions.append("(" + joiner.join(attr_clauses) + ")")

    # SECURITY INVARIANT: RBAC scope always outer-ANDed
    scope_sql = build_user_scope_sql(scope, use_agg=False)
    if scope_sql:
        conditions.append(scope_sql)

    where_sql = " AND ".join(conditions)
    sql = f"""
    SELECT
        timestamp, device_name, vendor, site,
        in_if_name, out_if_name,
        src_ip, src_country, src_as_name,
        dst_ip, dst_country, dst_as_name,
        protocol, src_port, dst_port,
        application, dscp_name, flow_direction,
        packets, bytes
    FROM raw_flows
    WHERE {where_sql}
    ORDER BY timestamp DESC
    LIMIT {eff_limit};
    """
    rows = storage.query(sql)
    for r in rows:
        if "timestamp" in r and hasattr(r["timestamp"], "isoformat"):
            r["timestamp"] = r["timestamp"].isoformat()
    return rows

@app.post("/api/v1/raw-flows/query")
async def query_raw_flows_advanced(request: Request):
    """Advanced multi-value & nested AND/OR/NOT boolean query endpoint for Raw Flow Explorer."""
    user, scope, _ = _user_scope_ctx(request)
    req = await request.json()
    criteria = dict(req or {})
    criteria.pop("_user_scope", None)
    eff_limit = max(1, min(500, int(criteria.pop("limit", 100) or 100)))
    raw_min = int(criteria.pop("minutes", criteria.pop("time_window_minutes", 60)) or 60)
    eff_min = clamp_minutes_for_user(user, raw_min)
    if scope:
        criteria["_user_scope"] = scope

    def _run():
        where_sql = pattern_engine.build_where_clause(criteria, minutes=eff_min, use_agg=False)
        sql = f"""
        SELECT
            timestamp, device_name, vendor, site,
            in_if_name, out_if_name,
            src_ip, src_country, src_as_name,
            dst_ip, dst_country, dst_as_name,
            protocol, src_port, dst_port,
            application, dscp_name, flow_direction,
            packets, bytes
        FROM raw_flows
        WHERE {where_sql}
        ORDER BY timestamp DESC
        LIMIT {eff_limit};
        """
        rows = storage.query(sql)
        for r in rows:
            if "timestamp" in r and hasattr(r["timestamp"], "isoformat"):
                r["timestamp"] = r["timestamp"].isoformat()
        return rows

    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _run)

# ================= MULTI-CONDITION PATTERN ENGINE =================

@app.post("/api/v1/pattern/query")
async def query_traffic_pattern(request: Request):
    import json as _json
    user, scope, ckey = _user_scope_ctx(request)
    req = await request.json()
    criteria = dict(req)
    criteria.pop("_user_scope", None)
    minutes = clamp_minutes_for_user(user, int(criteria.pop("time_window_minutes", 60) or 60))
    lightweight = bool(criteria.pop("lightweight", False))
    cache_key = f"{ckey}:pat_q:{minutes}:{int(lightweight)}:{_json.dumps(criteria, sort_keys=True)}"
    if scope:
        criteria["_user_scope"] = scope
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, lambda: _ttl_get(cache_key, 15.0, lambda: pattern_engine.analyze_pattern(criteria, minutes=minutes, lightweight=lightweight)))

@app.post("/api/v1/pattern/multiview")
async def get_pattern_multiview(request: Request):
    import json as _json
    user, scope, ckey = _user_scope_ctx(request)
    req = await request.json()
    criteria = dict(req)
    criteria.pop("_user_scope", None)
    minutes = clamp_minutes_for_user(user, int(criteria.pop("time_window_minutes", 60) or 60))
    preset = str(criteria.pop("preset", "DYNAMIC") or "DYNAMIC")
    cache_key = f"{ckey}:pat_mv:{minutes}:{preset}:{_json.dumps(criteria, sort_keys=True)}"
    if scope:
        criteria["_user_scope"] = scope
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, lambda: _ttl_get(cache_key, 15.0, lambda: pattern_engine.get_multiview_flow_data(criteria, minutes=minutes, preset=preset)))

def _clamp_prefix_range_for_user(user, start_time, end_time, date_str, tz_offset_minutes: int = 0):
    """If user has max_time_window_minutes > 0, clamp requested range to stay within policy."""
    if not user or auth_manager.is_unrestricted(user):
        return start_time, end_time, date_str
    max_min = int((user.get("scope") or {}).get("max_time_window_minutes") or 0)
    if max_min <= 0:
        return start_time, end_time, date_str
    from datetime import timedelta as _td
    _, dur_sec, s_iso, e_iso = pattern_engine._resolve_date_bounds(
        date_str=date_str, start_time=start_time, end_time=end_time, tz_offset_minutes=tz_offset_minutes
    )
    if dur_sec > max_min * 60:
        e_dt = pattern_engine._parse_iso_to_utc_naive(e_iso)
        s_dt = e_dt - _td(minutes=max_min)
        return s_dt.strftime("%Y-%m-%dT%H:%M:%SZ"), e_dt.strftime("%Y-%m-%dT%H:%M:%SZ"), None
    return start_time, end_time, date_str

@app.post("/api/v1/pattern/prefix-utilization")
async def get_prefix_peak_utilization_endpoint(request: Request):
    """Aggregated coincident Max (Peak) BW utilization for 1 or multiple prefixes on a selected date."""
    import json as _json
    user, scope, ckey = _user_scope_ctx(request)
    req = await request.json()
    prefixes = req.get("prefixes")
    tz_off = int(req.get("tz_offset_minutes") or 0)
    start_time, end_time, date_str = _clamp_prefix_range_for_user(
        user, req.get("start_time"), req.get("end_time"), req.get("date"), tz_off
    )
    direction = str(req.get("direction") or "dst").lower()
    bucket_seconds = int(req.get("bucket_seconds") or 0)
    device_ids = req.get("device_ids")
    interfaces = req.get("interfaces")
    cache_key = f"{ckey}:pbw_util:{_json.dumps({'p': prefixes, 'd': date_str, 's': start_time, 'e': end_time, 'tz': tz_off, 'dir': direction, 'b': bucket_seconds, 'dev': device_ids, 'if': interfaces}, sort_keys=True)}"
    try:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None,
            lambda: _ttl_get(
                cache_key,
                15.0,
                lambda: pattern_engine.get_prefix_peak_utilization(
                    prefixes=prefixes,
                    date=date_str,
                    start_time=start_time,
                    end_time=end_time,
                    tz_offset_minutes=tz_off,
                    direction=direction,
                    bucket_seconds=bucket_seconds,
                    device_ids=device_ids,
                    interfaces=interfaces,
                    user_scope=scope,
                ),
            ),
        )
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})
    except Exception as e:
        logger.exception(f"Prefix utilization query failed: {e}")
        return JSONResponse(status_code=500, content={"error": f"Prefix query failed: {e}"})

@app.post("/api/v1/pattern/prefix-conversations")
async def get_prefix_conversations_endpoint(request: Request):
    """On-demand detailed conversations for 1 or multiple prefixes (raw_flows with 1m rollup fallback)."""
    user, scope, _ = _user_scope_ctx(request)
    req = await request.json()
    tz_off = int(req.get("tz_offset_minutes") or 0)
    start_time, end_time, date_str = _clamp_prefix_range_for_user(
        user, req.get("start_time"), req.get("end_time"), req.get("date"), tz_off
    )
    try:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None,
            lambda: pattern_engine.get_prefix_conversations(
                prefixes=req.get("prefixes"),
                date=date_str,
                start_time=start_time,
                end_time=end_time,
                tz_offset_minutes=tz_off,
                direction=str(req.get("direction") or "dst").lower(),
                device_ids=req.get("device_ids"),
                interfaces=req.get("interfaces"),
                limit=int(req.get("limit") or 100),
                user_scope=scope,
            ),
        )
    except ValueError as e:
        return JSONResponse(status_code=400, content={"error": str(e)})
    except Exception as e:
        logger.exception(f"Prefix conversations query failed: {e}")
        return JSONResponse(status_code=500, content={"error": f"Prefix conversations failed: {e}"})

@app.post("/api/v1/pattern/compare")
async def compare_traffic_patterns_endpoint(request: Request):
    """Compares traffic patterns across two time horizons (Day-to-Day, Week-to-Week, Month-by-Month, or Custom)."""
    user, scope, _ = _user_scope_ctx(request)
    req = await request.json()
    criteria = dict(req.get("criteria", {}))
    criteria.pop("_user_scope", None)
    if scope:
        criteria["_user_scope"] = scope
    compare_mode = req.get("compare_mode", "DAY_TO_DAY")
    period_current = req.get("period_current")
    period_baseline = req.get("period_baseline")
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(
        None,
        lambda: pattern_engine.compare_traffic_patterns(
            criteria=criteria,
            compare_mode=compare_mode,
            period_current=period_current,
            period_baseline=period_baseline
        )
    )

@app.get("/api/v1/pattern/compare")
def get_traffic_pattern_comparison(
    request: Request,
    mode: str = "DAY_TO_DAY",
    src_as: int = None,
    dst_as: int = None,
    src_prefix: str = None,
    dst_prefix: str = None,
    device_id: str = None,
    application: str = None,
    upstream_provider: str = None,
    service_name: str = None,
    selected_date: str = None
):
    """GET endpoint for traffic pattern comparison."""
    user, scope, _ = _user_scope_ctx(request)
    criteria = {}
    if src_as: criteria["src_as"] = src_as
    if dst_as: criteria["dst_as"] = dst_as
    if src_prefix: criteria["src_prefix"] = src_prefix
    if dst_prefix: criteria["dst_prefix"] = dst_prefix
    if device_id: criteria["device_id"] = device_id
    if application: criteria["application"] = application
    if upstream_provider: criteria["upstream_provider"] = upstream_provider
    if service_name: criteria["service_name"] = service_name
    if selected_date: criteria["selected_date"] = selected_date
    if scope: criteria["_user_scope"] = scope
    return pattern_engine.compare_traffic_patterns(criteria=criteria, compare_mode=mode)

_pattern_options_cache: dict = {"ts": 0.0, "data": None}

@app.get("/api/v1/pattern/options")
def get_pattern_filter_options(request: Request):
    """Provides fast cached autocomplete dropdown lists for active devices, interfaces, ASNs, countries, and apps."""
    user, scope, _ = _user_scope_ctx(request)
    now = time.time()
    if not scope and _pattern_options_cache["data"] is not None and (now - _pattern_options_cache["ts"]) < 10.0:
        return _pattern_options_cache["data"]

    from analytics.time_utils import utc_cutoff_sql

    active_bytes: Dict[str, tuple] = {}
    try:
        active_dev_rows = storage.query(
            f"SELECT device_id, MAX(device_name) AS device_name, SUM(bytes) AS b "
            f"FROM flows_1m_agg WHERE timestamp >= {utc_cutoff_sql(minutes=1440)} GROUP BY device_id "
            f"UNION ALL "
            f"SELECT device_id, MAX(device_name) AS device_name, SUM(bytes) AS b "
            f"FROM raw_flows WHERE timestamp >= {utc_cutoff_sql(minutes=120)} GROUP BY device_id"
        )
        for row in active_dev_rows:
            did = str(row.get("device_id") or "").strip()
            if not did:
                continue
            prev_b, prev_name = active_bytes.get(did, (0, ""))
            active_bytes[did] = (
                prev_b + int(row.get("b") or 0),
                str(row.get("device_name") or prev_name or did),
            )
    except Exception:
        pass

    devs_res = []
    seen_devs = set()
    for did, (_, db_name) in sorted(active_bytes.items(), key=lambda kv: kv[1][0], reverse=True):
        d = snmp_cache.devices.get(did, {})
        devs_res.append({
            "device_id": did,
            "device_name": d.get("hostname") or db_name or d.get("ip") or did,
            "vendor": d.get("vendor", "Generic"),
            "site": d.get("site", "Core Backbone"),
        })
        seen_devs.add(did)

    if devs_res:
        for did, d in snmp_cache.devices.items():
            if did not in seen_devs and d.get("snmp_enabled"):
                devs_res.append({
                    "device_id": did,
                    "device_name": d.get("hostname") or d.get("ip") or did,
                    "vendor": d.get("vendor", "Generic"),
                    "site": d.get("site", "Core Backbone"),
                })
                seen_devs.add(did)
    else:
        devs_res = [
            {
                "device_id": d.get("device_id"),
                "device_name": d.get("hostname") or d.get("ip"),
                "vendor": d.get("vendor", "Generic"),
                "site": d.get("site", "Default"),
            }
            for d in list(snmp_cache.devices.values())[:100]
        ]

    ifaces = sorted(list({m.get("name") for m in snmp_cache.interfaces.values() if m.get("name")}))[:60]

    interface_details = []
    for meta in snmp_cache.interfaces.values():
        if_name = str(meta.get("name") or "").strip()
        if not if_name:
            continue
        dev_id = meta.get("device_id") or snmp_cache.device_by_ip.get(meta.get("device_ip", ""), {}).get("device_id") or ""
        dev_obj = snmp_cache.devices.get(dev_id, {})
        if scope:
            if not device_allowed_by_scope(dev_obj or {"device_id": dev_id, "ip": meta.get("device_ip", "")}, scope):
                continue
            if not interface_allowed_by_scope(meta, scope):
                continue
        interface_details.append({
            "device_id": dev_id,
            "device_name": dev_obj.get("hostname") or dev_obj.get("ip") or dev_id,
            "if_index": int(meta.get("if_index") or 0),
            "if_name": if_name,
            "if_alias": str(meta.get("alias") or "").strip(),
        })
    interface_details.sort(key=lambda x: (x["device_name"].lower(), x["if_name"].lower()))
    interface_details = interface_details[:300]

    cutoff = utc_cutoff_sql(minutes=60)
    asns_res = storage.query(f"SELECT DISTINCT dst_as, dst_as_name FROM raw_flows WHERE timestamp >= {cutoff} AND dst_as != 0 LIMIT 30;")
    countries_res = storage.query(f"SELECT DISTINCT dst_country FROM raw_flows WHERE timestamp >= {cutoff} AND dst_country NOT IN ('UN', 'UNKNOWN') LIMIT 30;")
    apps_res = storage.query(f"SELECT DISTINCT application FROM raw_flows WHERE timestamp >= {cutoff} LIMIT 30;")

    if scope:
        devs_res = [
            d for d in devs_res
            if device_allowed_by_scope(snmp_cache.devices.get(d["device_id"], d), scope)
        ]

    result = {
        "asns": [{"as": r["dst_as"], "name": r["dst_as_name"]} for r in asns_res],
        "devices": devs_res,
        "interfaces": ifaces,
        "interface_details": interface_details,
        "countries": [r["dst_country"] for r in countries_res],
        "applications": [r["application"] for r in apps_res],
        "upstream_providers": sorted(list(set(u["provider_name"] for u in upstream_manager.get_all()))),
        "services": sorted(list(set(u["service_name"] for u in upstream_manager.get_all())))
    }
    if not scope:
        _pattern_options_cache["ts"] = now
        _pattern_options_cache["data"] = result
    return result

# ================= AUTOMATED REPORTS & NOTIFICATIONS =================

@app.get("/api/v1/reports")
def list_reports():
    return report_manager.list_reports()

@app.post("/api/v1/reports")
async def create_or_update_report(request: Request):
    req = await request.json()
    saved = report_manager.save_report(req)
    return {"status": "SUCCESS", "report": saved}

@app.get("/api/v1/reports/history/all")
def get_report_runs_history(limit: int = 50):
    return report_manager.get_runs_history(limit=limit)

@app.delete("/api/v1/reports")
def delete_all_reports():
    removed = report_manager.delete_all_reports()
    return {"status": "SUCCESS", "removed_count": removed}

@app.get("/api/v1/reports/{report_id}")
def get_report(report_id: str):
    rep = report_manager.get_report(report_id)
    if not rep:
        return JSONResponse(status_code=404, content={"error": "Report not found"})
    return rep

@app.delete("/api/v1/reports/{report_id}")
def delete_report(report_id: str):
    success = report_manager.delete_report(report_id)
    return {"status": "SUCCESS" if success else "NOT_FOUND"}

@app.post("/api/v1/reports/{report_id}/run")
def run_report_endpoint(report_id: str, notify: bool = True):
    try:
        run_record = report_manager.execute_report(report_id, send_notifications=notify)
        return {"status": "SUCCESS", "run": run_record}
    except Exception as e:
        logger.error(f"Error running report {report_id}: {e}")
        return JSONResponse(status_code=500, content={"error": str(e)})

from fastapi.responses import HTMLResponse, Response

@app.get("/api/v1/reports/{report_id}/export/html")
def export_report_html(report_id: str):
    runs = [r for r in report_manager.report_runs if r["report_id"] == report_id]
    if runs:
        latest_run = runs[0]
    else:
        latest_run = report_manager.execute_report(report_id, send_notifications=False)
    html = report_manager.generate_html_report(latest_run)
    return HTMLResponse(content=html)

@app.get("/api/v1/reports/{report_id}/export/csv")
def export_report_csv(report_id: str):
    runs = [r for r in report_manager.report_runs if r["report_id"] == report_id]
    if runs:
        latest_run = runs[0]
    else:
        latest_run = report_manager.execute_report(report_id, send_notifications=False)
    csv_text = report_manager.generate_csv_report(latest_run)
    return Response(content=csv_text, media_type="text/csv", headers={"Content-Disposition": f"attachment; filename={report_id}.csv"})

@app.get("/api/v1/notifications")
def get_notifications(limit: int = 50):
    return notifier.get_notifications(limit=limit)

@app.post("/api/v1/notifications/test")
def send_test_notification(email: str = Query(None), webhook: str = Query(None)):
    results = {}
    if email:
        results["email"] = notifier.send_email(
            recipients=[email],
            subject="🔔 [AegisFlow Test] System Notification Dispatch",
            html_content="<h3>AegisFlow Notification Verification</h3><p>Your email notification channel is operating correctly.</p>"
        )
    if webhook:
        results["webhook"] = notifier.send_webhook(
            webhook_url=webhook,
            payload={"title": "AegisFlow Test Webhook", "message": "Notification channel verified."}
        )
    notifier.record_in_app_notification({
        "type": "TEST_NOTIFICATION",
        "summary": f"Test alert dispatched to email={email}, webhook={webhook}",
        "results": results
    })
    return {"status": "SUCCESS", "results": results}

@app.post("/api/v1/simulate/inject-attack")
def trigger_attack():
    inject_attacks_into_storage(storage)
    return {"status": "SUCCESS", "message": "Injected SYN flood, UDP amplification and Lateral Movement into active pipeline."}

@app.post("/api/v1/simulate/attack/start")
async def start_simulated_attack(request: Request):
    """Starts a continuous attack campaign against user-defined target IP and protocol."""
    req = await request.json()
    target_ip = req.get("target_ip", "10.0.1.50")
    protocol = req.get("protocol", "TCP_SYN")
    target_port = req.get("target_port")
    intensity = req.get("intensity", "high")
    
    status = attack_controller.start_attack(
        target_ip=target_ip,
        protocol=protocol,
        target_port=target_port,
        intensity=intensity
    )
    # Inject initial batch immediately
    initial_batch = attack_controller.generate_next_batch()
    if initial_batch:
        storage.insert_flows(initial_batch)
    
    cur_status = attack_controller.get_status()
    await broadcast_ws({"type": "ATTACK_TICK", "data": cur_status})
    return {
        "status": "SUCCESS",
        "message": f"Attack campaign started against {target_ip} ({protocol}) at {intensity.upper()} intensity",
        "campaign": cur_status
    }

@app.post("/api/v1/simulate/attack/stop")
async def stop_simulated_attack():
    """Stops the active attack campaign immediately."""
    status = attack_controller.stop_attack()
    await broadcast_ws({"type": "ATTACK_TICK", "data": status})
    return {
        "status": "SUCCESS",
        "message": "Attack campaign stopped successfully",
        "campaign": status
    }

@app.get("/api/v1/simulate/attack/status")
def get_simulated_attack_status():
    """Returns the current state and metrics of the attack simulation engine."""
    return attack_controller.get_status()

# ================= UPSTREAM PROVIDERS & IIG TRAFFIC SHIFT ENGINE =================

@app.get("/api/v1/upstreams")
def get_upstreams(request: Request, minutes: int = 5):
    """Returns all Upstream Providers & Services with real-time wire-rate Gbps and utilization %."""
    user, scope, _ = _user_scope_ctx(request)
    res = upstream_manager.calculate_utilization(storage, window_minutes=clamp_minutes_for_user(user, minutes))
    if scope and scope.get("allowed_upstreams"):
        allowed = {u.lower() for u in scope["allowed_upstreams"]}
        filtered = [
            u for u in res.get("upstreams", [])
            if str(u.get("provider_name", "")).lower() in allowed or str(u.get("service_name", "")).lower() in allowed
        ]
        res = dict(res)
        res["upstreams"] = filtered
    return res

@app.post("/api/v1/upstreams")
async def create_upstream(request: Request):
    """Adds a new Upstream Provider & Service with purchased bandwidth capacity."""
    data = await request.json()
    created = upstream_manager.add_upstream(data)
    return {"status": "SUCCESS", "upstream": created}

@app.put("/api/v1/upstreams/{upstream_id}")
async def update_upstream(upstream_id: str, request: Request):
    """Updates an existing Upstream Provider & Service."""
    data = await request.json()
    updated = upstream_manager.update_upstream(upstream_id, data)
    if not updated:
        return JSONResponse(status_code=404, content={"error": "Upstream not found"})
    return {"status": "SUCCESS", "upstream": updated}

@app.delete("/api/v1/upstreams/{upstream_id}")
def delete_upstream(upstream_id: str):
    """Deletes an Upstream Provider & Service configuration."""
    deleted = upstream_manager.delete_upstream(upstream_id)
    if not deleted:
        return JSONResponse(status_code=404, content={"error": "Upstream not found"})
    return {"status": "SUCCESS", "message": f"Upstream {upstream_id} removed"}

@app.get("/api/v1/upstreams/shift-suggestions")
def get_traffic_shift_suggestions(minutes: int = 5):
    """Returns smart traffic shift suggestions from congested IIGs to available IIGs with headroom."""
    return upstream_manager.generate_shift_suggestions(storage, window_minutes=minutes)

@app.post("/api/v1/upstreams/shift-execute")
async def execute_traffic_shift(request: Request):
    """Simulates or deploys recommended BGP traffic shift policy to rebalance IIG traffic."""
    data = await request.json()
    suggestion_id = data.get("suggestion_id", "manual")
    title = data.get("title", "Traffic Shift Executed")
    notifier.record_in_app_notification({
        "category": "TRAFFIC_ENGINEERING",
        "severity": "INFO",
        "title": f"BGP Traffic Shift Deployed: {title}",
        "message": "Successfully applied BGP routing policy to rebalance traffic to target IIG.",
        "payload": data
    })
    return {"status": "EXECUTED", "message": "BGP route policy applied successfully.", "suggestion_id": suggestion_id}

@app.get("/api/v1/upstreams/multi-parameter-flows")
def get_multi_parameter_flows(request: Request, group_by: str = "IP_TO_IP", minutes: int = 60, limit: int = 50, start_time: str = None, end_time: str = None):
    """Multi-parameter flow mapping across IP-to-IP, Prefix-to-Prefix, Device-to-IP, ASN-to-ASN, and Upstream-to-Service."""
    user, scope, _ = _user_scope_ctx(request)
    eff_min = clamp_minutes_for_user(user, minutes)
    return pattern_engine.get_multi_parameter_flows(group_by=group_by, minutes=eff_min, limit=limit, start_time=start_time, end_time=end_time, user_scope=scope)

# ================= MOBILE APP API HUB =================

@app.get("/api/v1/mobile/summary")
def get_mobile_summary():
    """Optimized lightweight executive summary tailored for mobile app and PWA."""
    upstreams_data = upstream_manager.calculate_utilization(storage, window_minutes=5)
    shift_suggestions = upstream_manager.generate_shift_suggestions(storage, window_minutes=5)
    ddos_alerts = ddos_detector.scan_for_attacks(window_minutes=15)
    
    return {
        "network_status": "CRITICAL" if len(ddos_alerts) > 0 or upstreams_data["summary"]["congested_count"] > 0 else "HEALTHY",
        "total_capacity_tbps": upstreams_data["summary"]["total_capacity_tbps"],
        "total_utilized_gbps": upstreams_data["summary"]["total_utilized_gbps"],
        "overall_utilization_pct": upstreams_data["summary"]["overall_utilization_pct"],
        "congested_upstreams_count": upstreams_data["summary"]["congested_count"],
        "active_ddos_count": len(ddos_alerts),
        "shift_suggestions_count": len(shift_suggestions),
        "top_shift_suggestion": shift_suggestions[0] if shift_suggestions else None,
        "upstreams": [
            {
                "id": u["id"],
                "name": u["provider_name"],
                "service": u["service_name"],
                "util_pct": u["utilization_pct"],
                "gbps": u["current_gbps"],
                "cap_gbps": u["capacity_gbps"],
                "health": u["health"]
            }
            for u in upstreams_data["upstreams"][:6]
        ]
    }

# WebSocket for real-time live events (authenticated)
@app.websocket("/ws/live")
async def websocket_endpoint(websocket: WebSocket):
    ws_tok = websocket.cookies.get(_COOKIE_NAME)
    ws_user = auth_manager.verify_session_token(ws_tok)
    if not ws_user:
        await websocket.close(code=4401)
        return
    await websocket.accept()
    connected_websockets[websocket] = ws_user
    try:
        while True:
            # Keepalive receiver
            await websocket.receive_text()
    except WebSocketDisconnect:
        connected_websockets.pop(websocket, None)

# Serve Frontend static directory
ui_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "ui")
if os.path.exists(ui_dir):
    app.mount("/static", StaticFiles(directory=ui_dir), name="static")
    app.mount("/ui", StaticFiles(directory=ui_dir), name="ui_mount")
    vendor_dir = os.path.join(ui_dir, "vendor")
    if os.path.exists(vendor_dir):
        app.mount("/vendor", StaticFiles(directory=vendor_dir), name="vendor")

@app.get("/")
@app.get("/index.html")
@app.get("/dashboard")
def serve_index():
    index_file = os.path.join(ui_dir, "index.html")
    if os.path.exists(index_file):
        return FileResponse(index_file, headers={"Cache-Control": "no-cache, no-store, must-revalidate"})
    return JSONResponse({"status": "AegisFlow Engine Running", "docs": "/docs"})
