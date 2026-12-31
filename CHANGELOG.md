# Changelog

All notable changes to **AegisFlow** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/) and conventional Git commit tracking (`feat:`, `fix:`, `docs:`, `deploy:`).

## [2.16.1] - 2026-12-31

### Fixed
- **OOM-Proof 1-Hour-at-a-Time Rollup Engine & Zero-Scan Progress Tracking (`storage/duckdb_driver.py`, `api/main.py`, `ui/`)**:
  - Fixed production DuckDB OOM error (`failed to offload data block ... 1.8 GiB/1.8 GiB used`) observed on the 163 GB database during `v2.16.0` hourly backfill:
    - Raised `PRAGMA max_temp_directory_size` from `2GB` to `16GB` and added `PRAGMA preserve_insertion_order=false;` to cut hash-aggregation memory 2–3×.
    - Refactored `rollup_to_hourly()` to process **exactly 1 UTC hour per lock slice** (both for live recent hours and historical backfill, skipping empty hours via O(1) zonemap `LIMIT 1` checks) instead of aggregating full 24-hour / 3-hour windows at once.
    - Added lightweight `rollup_completed_hours(hour_ts PRIMARY KEY, pruned BOOLEAN)` watermark table so discovering un-rolled hours in `rollup_to_hourly()` and `get_retention_stats()` uses O(1) `MIN/MAX` zonemap bounds instead of scanning 163 GB with `SELECT DISTINCT ... EXCEPT`.
    - Updated `prune_old_flows()` to safely delete `flows_1m_agg` / `src_prefix_1m_agg` in chunks of up to **48 oldest un-pruned completed hours** per pass (marking `pruned = TRUE` in `rollup_completed_hours`), preventing multi-GB `DELETE` OOMs while keeping zero data loss.
  - Fixed `hourly_rollup_worker()` logging `"caught up"` on error: now checks `res.get("status") == "OK"`, logs explicit warning + retries after 60s on error, and reports progress in hours and days (`backfilled=12h, remaining=...h`).
  - Updated `POST /api/v1/system/run-rollup` to process up to 24 hours (1 hour at a time), updated UI retention banner & toast to show hour/day progress, and bumped static assets/PWA cache to `2.16.1`.

## [2.16.0] - 2026-12-31

### Added & Fixed
- **3-Tier Pyramid Retention & Hourly Rollup Engine (`config/config.yaml`, `storage/duckdb_driver.py`, `api/main.py`)**:
  - Added `agg_1m_retention_days: 7` under `storage:` to establish a 3-tier pyramid retention policy:
    - **Tier 1 (`raw_flows`, `raw_retention_hours: 2`)**: Per-flow raw telemetry (Src/Dst IP, ports, TCP flags, DSCP).
    - **Tier 2 (`flows_1m_agg` + `src_prefix_1m_agg`, `agg_1m_retention_days: 7`)**: 1-minute resolution for `<= 48h` queries.
    - **Tier 3 (`flows_1h_agg` + `src_prefix_1h_agg`, `retention_days: 90`, configurable up to 3650d)**: 1-hour resolution (~60× smaller & faster) for 7d / 15d / 30d / 90d historical queries.
  - Added chunked, idempotent `DuckDBStorageEngine.rollup_to_hourly(max_days_per_call=3)` (detecting un-rolled days by missing **hour**, newest first, releasing write locks between day chunks) and background `hourly_rollup_worker()` so existing 1-minute history rolls up automatically without stalling live UDP ingestion.
  - Upgraded `prune_old_flows(raw_retention_hours=2, agg_1m_retention_days=7, agg_retention_days=90)` with a **zero-data-loss guard** that refuses to prune any 1-minute UTC day until that day exists in the corresponding 1-hour rollup table.
  - Added `get_retention_stats()`, `GET /api/v1/system/retention-status` (available to authenticated users), and admin-only `POST /api/v1/system/run-rollup`.
- **Sub-Second 7d / 15d / 30d / 90d Historical Query Routing (`analytics/pattern_engine.py`, `analytics/top_talkers.py`, `analytics/interface_analyzer.py`)**:
  - Added smart `_select_agg_table()` routing `> 48h` queries to `flows_1h_agg` / `src_prefix_1h_agg` (with graceful fallback to 1-minute tables during backfill, and fallback to 1-hour tables for single historical days older than 7d).
  - Enforced `bucket_sec >= 3600` / `interval_sec >= 3600` whenever reading hourly tables to prevent Mbps inflation.
  - Eliminated redundant `raw_flows` scans (`sql_convs` and `sql_pfx_to_pfx`) in `analyze_pattern()` when `lightweight=True` or on `> 2h` rollup queries.
  - Fixed `_build_dynamic_multiview()` to query `src_table` instead of hardcoded `flows_1m_agg`, and fixed `get_prefix_conversations()` to use `src_table` with accurate tier labels.
- **UI Presets, Live Retention Status & Better Error Diagnostics (`ui/index.html`, `ui/js/app.js`, `ui/sw.js`)**:
  - Added **Last 15 Days** (`21600`) and **Last 90 Days (3 Months)** (`129600`) presets to `#pat-time` and `Last 15D` / `Last 90D` buttons to custom date presets; replaced hardcoded `2026-10-xx` dates in `setPatternDatePreset()` with dynamic local browser dates.
  - Added live `#pat-retention-banner` in Traffic Pattern Studio, `#cfg-agg-1m-days` input + `#admin-retention-summary` + **Run Hourly Rollup Now** button in Admin Config, and displayed active data tier (`1h Rollup` / `1m Rollup` / `Raw Flows`) after Pattern queries.
  - Increased Pattern Studio request timeout from 60s to 120s and surfaced exact HTTP/error details instead of a generic timeout message.
  - Bumped static assets to `?v=2.16.0` and PWA cache to `aegisflow-pwa-v2.16.0`.

## [2.15.2] - 2026-12-31

### Added & Fixed
- **FlowSpec Master Start/Stop, Auto DRY-RUN Toggle & Rule History Compaction (`mitigation/flowspec_manager.py`, `api/main.py`, `config/config.yaml`, `ui/`)**:
  - Set safe default `flowspec.enabled: false` and `flowspec.auto_dry_run: false` in `config/config.yaml` so FlowSpec stays stopped until explicitly started by an administrator.
  - Added `POST /api/v1/flowspec/start`, `POST /api/v1/flowspec/stop`, `POST /api/v1/flowspec/auto-dry-run`, and `POST /api/v1/flowspec/rules/clear-history` (all admin-only via RBAC middleware).
  - Fixed unbounded `data/flowspec_rules.json` growth (e.g., 30 MB file from continuous `DRY_RUN` rules): stripped `vendor_configs` from persisted JSON (regenerated lazily in `list_rules()`), capped closed history at `MAX_HISTORY_RULES=200` and `DRY_RUN` at `max_active_rules`, auto-compacts legacy bloated files on startup, and throttled `auto_extend` disk writes to `>= 60s` deltas.
  - Added **Start FlowSpec / Stop FlowSpec**, **Auto DRY-RUN: ON/OFF**, live **`● RUNNING` / `● STANDBY` / `● STOPPED`** pill, and **Clear History** button inside **FlowSpec & RTBH** (`#tab-flowspec`).
  - Bumped static assets to `?v=2.15.2` and PWA cache to `aegisflow-pwa-v2.15.2`.

## [2.15.1] - 2026-12-31

### Added & Fixed
- **90-Day Source-Prefix 1m Rollup (`storage/duckdb_driver.py`, `analytics/pattern_engine.py`)**:
  - Added lightweight `src_prefix_1m_agg` rollup table (pruned/cleared alongside `flows_1m_agg`) so **Source Prefix** Peak BW queries continue working across the full 90-day retention window after `raw_flows` rotates out (with strict RBAC scoping for device/interface/IP-version accounts).
  - Added contextual `hint` message when historical `Source Prefix` / `Both` queries predate `src_prefix_1m_agg` collection.
- **Prefix Peak BW Diagnostics & Error Reporting (`api/main.py`, `ui/index.html`, `ui/js/app.js`, `ui/sw.js`)**:
  - Added structured JSON `500` exception handling on `POST /api/v1/pattern/prefix-utilization` and `POST /api/v1/pattern/prefix-conversations`.
  - Added inline `#pbw-error-banner` showing exact HTTP status, error message, historical hints, and an explicit backend restart message on HTTP `404` (when updated UI runs against a stale backend process).
  - Bumped static assets to `?v=2.15.1` and PWA cache to `aegisflow-pwa-v2.15.1`.

## [2.15.0] - 2026-12-31

### Added
- **Single & Multi-Prefix Max (Peak) BW Utilization Analyzer by Date (`analytics/pattern_engine.py`, `api/main.py`)**:
  - Added `TrafficPatternEngine.get_prefix_peak_utilization()` and `POST /api/v1/pattern/prefix-utilization` computing true coincident combined **Max (Peak) BW**, exact **Peak Time**, **Average BW**, **95th Percentile**, **Peak PPS**, **Total Volume**, and per-prefix breakdown across 1 or multiple IPv4/IPv6 prefixes on any selected local calendar date or custom range — with zero double-counting on overlapping prefixes.
  - Uses `flows_1m_agg` fast path for `/24` (IPv4) and `/48` (IPv6) or broader destination prefixes (works across full 90-day retention) and falls back seamlessly to `raw_flows` for host/narrower/source/both-direction queries.
  - Added `TrafficPatternEngine.get_prefix_conversations()` and `POST /api/v1/pattern/prefix-conversations` triggered **on demand** only when clicking the aggregated output card, chart peak/point, or individual prefix row — returning IP-to-IP conversations, ASN-to-ASN matrix, Router/Interface (`ifAlias`) breakdown, and Applications/Ports (with automatic `flows_1m_agg` rollup fallback when older raw flows have rotated out).
  - Enforces server-side RBAC scoping and `max_time_window_minutes` clamping on both endpoints.
- **Prefix Peak BW UI Mode & Drill-Down (`ui/index.html`, `ui/js/app.js`, `ui/sw.js`)**:
  - Added **Prefix Peak BW** sidebar shortcut (`#nav-prefix-bw`) and 3rd Traffic Pattern Studio mode (`#container-studio-prefix-bw`) with local-time date picker (`Today`, `Yesterday`, `Custom Range`), Direction & Bucket Resolution selectors, clickable **Aggregated Output** card, interactive ECharts trend chart with explicit **PEAK** marker (click any point for ±15m conversations), and clickable per-prefix breakdown table.
  - Added on-demand **Detailed Conversations** panel with **Full Selected Date** vs **Peak Window ±15m** toggle, 4 sub-tabs, CSV export, and **Open in Sankey**.
  - Bumped static assets to `?v=2.15.0` and PWA cache to `aegisflow-pwa-v2.15.0`.

## [2.14.0] - 2026-12-31

### Added
- **Multi-Source/Dest IP, Multi-Prefix, Multi-Device, Multi-Interface & Nested Boolean Logic Filter Engine (`analytics/filter_builder.py`, `analytics/pattern_engine.py`, `api/main.py`)**:
  - Added `analytics/filter_builder.py` compiling comma/semicolon/newline-separated multi-value inputs (with `!` negation exclusions) and nested **`AND` / `OR` / `NOT` boolean `filter_groups`** into safe, dual-stack IPv4 + IPv6 DuckDB SQL (`in`, `not_in`, `contains`, `not_contains`).
  - Supports multi-value filtering across **Source IP(s)**, **Destination IP(s)**, **Any IP (Src/Dst)**, **Source/Dest CIDR Prefixes** (IPv4 & IPv6), **Devices** (hostname/ID/IP), **Interfaces** (name, SNMP `ifAlias`, `ifIndex-N`, or `device_id:if_index`), **ASNs** (numeric, `AS`-prefixed, or name), **Countries**, **Protocols**, **Ports/Ranges**, **Applications**, **DSCP**, **Upstream Providers**, **Services**, and **Sites**.
  - Enforced strict security invariant: RBAC `build_user_scope_sql()` is **always** outer-`AND`ed after all custom `OR` / `NOT` logic groups so scoped users cannot bypass restrictions.
  - Added `POST /api/v1/raw-flows/query`, upgraded `GET /api/v1/raw-flows` for multi-value + `logic=AND|OR` filtering (clamped `1..500`), and added RBAC-filtered `interface_details` to `GET /api/v1/pattern/options`.
- **Traffic Pattern Studio & Raw Flow Explorer UI (`ui/index.html`, `ui/js/app.js`, `ui/sw.js`)**:
  - Added dedicated **Source IP(s)** & **Destination IP(s)** inputs, searchable **Multi-Device** and **Multi-Interface** checkbox popovers (auto-filtered by selected devices), and collapsible **Advanced Multi-Logic Filter Builder (`AND` / `OR` / `NOT`)** with quick presets (`Multi-Prefix OR`, `Multi-Device + Interface`, `Src ↔ Dst IP`, `Exclude Prefix`) and live SQL expression preview.
  - Fixed `executePatternQuery()` to pass multi-value ASN strings (removing `parseInt()` truncation), updated drilldown chips, and upgraded **Raw Flow Explorer** to use `POST /api/v1/raw-flows/query` with multi-value IPs/devices/interfaces, `AND`/`OR` combiner, `ICMPv6`, time/limit controls, and an **Interface** column.
  - Bumped static assets to `?v=2.14.0` and PWA cache to `aegisflow-pwa-v2.14.0`.

## [2.13.0] - 2026-12-30

### Added
- **Carrier-Grade BGP FlowSpec (RFC 8955 / RFC 8956) & RTBH Automated Mitigation Engine (`mitigation/`, `analytics/ddos_detector.py`, `api/main.py`)**:
  - Added zero-dependency `mitigation/` package: RFC 8955/8956 rule models & validation (`mitigation/models.py`), pure-Python RFC 4271/4760/8955/8956 wire encoder/decoder (`mitigation/bgp_encoder.py`), multi-vendor config renderer (`mitigation/vendor_renderers.py`), asyncio native BGP-4 FlowSpec speaker & multi-transport dispatcher (`mitigation/bgp_speaker.py`), and central orchestrator (`mitigation/flowspec_manager.py`).
  - Supports **IPv4 & IPv6 FlowSpec** (`dst/src prefix`, `protocol`, `ports`, `dst/src port`, `tcp-flags`, `packet-length`, `dscp`, `fragment`, `icmp type/code`) and **RFC 7999 RTBH** actions (`discard`, `rate-limit`, `redirect-vrf`, `redirect-ip`, `mark-dscp`, `rtbh`).
  - Supports **multi-transport router delivery**: Native BGP-4 FlowSpec TCP speaker (with automatic rule replay on reconnect and optional passive listener), ExaBGP pipe / air-gapped internal HTTP API, GoBGP CLI (`shell=False`), optional Paramiko SSH CLI push, and Dry-Run simulation.
  - Generates copy-paste rule syntax and router-side BGP peering guides for **Cisco IOS-XR**, **Juniper Junos**, **Huawei NE8000 VRP**, **Nokia SR OS**, **Arista EOS**, **FRRouting**, **ExaBGP**, and **GoBGP**.
  - Added carrier-grade safety guardrails: prefix-length floor (`min_ipv4_prefix_len=24`, `min_ipv6_prefix_len=48`), `max_active_rules` TCAM cap, whitelist & auto-protected infrastructure/router IPs, hold-down counter, TTL auto-withdrawal, auto-extend while attack persists, priority-ordered protection policies with RTBH escalation, emergency Withdraw-All kill switch, and persistent local audit log (`data/flowspec_*.json`, gitignored & `0600` on POSIX).
  - Upgraded `DDoSDetector` (`analytics/ddos_detector.py`) with `reload_config()`, dual-stack IPv4/IPv6 detection, generic UDP flood detection, expanded reflection ports, dominant port/protocol/avg-packet-size extraction, ICMPv6 flood detection, and structured `recommended_match` / `vendor_rules`.
  - Added background `flowspec_detection_worker()`, `/api/v1/flowspec/*` REST APIs, real `POST /api/v1/security/mitigate` execution, enriched `GET /api/v1/security/ddos`, WebSocket `FLOWSPEC_EVENT` broadcasts, and RBAC `"flowspec"` tab gating (admin-only writes, masked peer secrets).
- **FlowSpec & RTBH Console UI (`ui/index.html`, `ui/js/app.js`, `ui/sw.js`)**:
  - Added `#tab-flowspec` with KPI bar, global mode switcher (`DISABLED`, `DRY_RUN`, `MANUAL_APPROVAL`, `AUTO_MITIGATE`), Rules table, Router Peers & BGP Session manager (with Import Discovered Routers, TCP/pipe test & peering guide modal), Protection Policies & Guardrails editor, Audit Log, live multi-vendor Rule Builder modal with NLRI hex preview, and upgraded DDoS Radar cards.
  - Bumped static assets to `?v=2.13.0` and PWA cache to `aegisflow-pwa-v2.13.0`.

## [2.12.0] - 2026-12-24

### Added
- **Local Air-Gapped Authentication, RBAC & Scoped View Limitations (`auth/`, `api/main.py`, `.gitignore`)**:
  - Added stdlib-only `AuthManager` (`auth/auth_manager.py`) with `PBKDF2-HMAC-SHA256` (`200,000` iterations), constant-time verification, HMAC-SHA256 signed `HttpOnly` session cookies (`aegisflow_session`, 12-hour TTL, optional `Bearer` token), and `password_version` invalidation on password reset/change. Persists accounts locally in gitignored `data/users.json` (`0600` on POSIX).
  - Bootstraps default `admin` account (`AEGISFLOW_ADMIN_PASSWORD` env var or `Admin@1234`, `must_change_password: true`). Guards against deleting self or demoting/disabling the last active administrator.
  - Added `auth/scope_sql.py` enforcing server-side read-only view limitations for `user` accounts across **Devices**, **Interfaces** (`name`/`ifAlias`/`device_id:if_index`), **ASNs** (src/dst), **Prefixes** (IPv4 & IPv6 CIDR, falling back to `raw_flows` when narrower than `/24` or `/48`), **Sites/PoPs**, **Upstreams/Services**, **IP Version** (`4`/`6`), **Allowed Portal Tabs**, **Max Historical Window**, and **CSV Export** permissions.
  - Added FastAPI HTTP auth & RBAC middleware (`auth_rbac_middleware`) + authenticated `/ws/live` WebSocket (broadcasting global `KPI_TICK` only to unrestricted users), `/api/v1/auth/{login,logout,me,change-password}`, and admin-only `/api/v1/admin/users` CRUD + `/api/v1/admin/config` live YAML editor with air-gap RFC 1918 / loopback webhook validation.
  - Wired `user_scope`, clamped time windows, and per-user TTL cache isolation into `TrafficPatternEngine`, `TopTalkersAnalyzer`, `InterfaceAnalyzer`, `PeeringAnalyzer`, devices, raw flows, subnet history, and upstreams endpoints.
- **Login Gate & Full Admin Console UI (`ui/index.html`, `ui/js/app.js`, `ui/sw.js`)**:
  - Added `#auth-login-overlay`, `#header-user-bar` (username, role badge, active scope summary, Change Password modal, Logout), `data-admin-only` & `data-tab-id` UI gating, and global `fetch` wrapper for `401`/`403` handling.
  - Added **Admin & Access Control** (`#tab-admin`) with **Users & View Scopes** manager (`#modal-user-editor` with live device/interface/tab checkboxes + ASN/prefix/site/upstream inputs) and **System Configuration** editor for server/UDP ports, DuckDB retention, default SNMP community, DDoS/anomaly thresholds, alerting, and simulation.
  - Bumped static assets to `?v=2.12.0` and PWA cache to `aegisflow-pwa-v2.12.0`.

## [2.11.0] - 2026-12-24

### Added & Improved
- **Dual-Stack IPv4 + IPv6 Collectors (`collector/netflow_v9.py`, `collector/ipfix.py`, `collector/sflow_v5.py`)**:
  - Added full RFC 3954 / RFC 5102 IPv6 field decoding (`SRC_ADDR=27`, `DST_ADDR=28`, `SRC_MASK=29`, `DST_MASK=30`, `IP_VERSION=60`, `NEXT_HOP=62`, `BGP_NEXT_HOP=63`) in NetFlow v9 and IPFIX (including `::` next-hop normalization).
  - Added sFlow v5 raw Ethernet IPv6 (`0x86DD`) decoding with single/QinQ VLAN (`0x8100`/`0x88A8`) traversal and IPv6 extension header skipping (Hop-by-Hop `0`, Routing `43`, Fragment `44`, Destination Options `60`).
- **IPv6 Enrichment (`enrichment/rfc1918.py`, `enrichment/geoip.py`, `enrichment/application.py`)**:
  - Classified IPv6 internal ranges (`fc00::/7` ULA, `fe80::/10` link-local, `::1/128`) for East-West vs North-South detection.
  - Added major IPv6 Cloud/CDN/Internal prefixes (Google, Cloudflare, Meta, Akamai, Fastly, AWS, Azure, Netflix, Apple, ULA/link-local) and RIR fallback regions (`2400::/12` APAC, `2600::/12` ARIN, `2a00::/12` RIPE, `2800::/12` LACNIC, `2c00::/12` AFRINIC), partitioned by IP version.
  - Added `ICMPv6` (protocol `58`) classification in `classify_application()`.
- **IPv6 `/48` Aggregation & Zero-Lambda DuckDB Macros (`storage/duckdb_driver.py`)**:
  - Normalized IPv6 destination prefixes to canonical `/48` (and IPv4 to `/24`) in `flows_1m_agg.dst_prefix24` with zero schema changes required on existing databases.
  - Registered zero-lambda DuckDB SQL macros (`ipv6_expand`, `ipv6_hex32`, `ipv6_prefix48`, `ipv6_prefix32`, `ip_prefix_default`, `ip_prefix_supernet`, `ip_prefix_host`) persisted in `main` for read-write engines and installed as `TEMP` macros on cursors for read-only connections.
- **Dual-Stack Analytics, API & UI (`analytics/pattern_engine.py`, `analytics/top_talkers.py`, `api/main.py`, `ui/index.html`, `ui/js/app.js`, `ui/sw.js`)**:
  - Added NULL-safe `TRY_CAST` IPv4 conversion and dual-stack `cidr_to_sql_clause()` / `ip_version` filtering across `analyze_pattern()`, `_build_dynamic_multiview()`, `get_multi_parameter_flows()`, and `get_subnet_history()` (supporting `/48` and `/32` IPv6 aggregates via `flows_1m_agg`, plus `/128` host fallback via `raw_flows`).
  - Added single-scan IPv4 vs IPv6 bandwidth & flow breakdown (`ipv4_mbps`, `ipv6_mbps`, `ipv4_pct`, `ipv6_pct`, `ipv6_flows`) to `TopTalkersAnalyzer.get_overview_kpis()` and `#kpi-ip-split` on the Overview KPI card.
  - Added `ip_version` parameter to `GET /api/v1/raw-flows`, `#pat-ip-version` filter (`All`, `IPv4 Only`, `IPv6 Only`) in Pattern Studio, dual-stack `/24·/48` / `/16·/32` / `/32·/128` granularity labels, `ICMPv6` display, and `v6` badges.
  - Version-busted static assets to `?v=2.11.0` and updated PWA cache to `aegisflow-pwa-v2.11.0`.

## [2.10.2] - 2026-12-17

### Fixed & Improved
- **Full-View Sankey & Clickable `< 100 Mbps` Combined Prefixes (`analytics/pattern_engine.py`, `ui/js/charts.js`, `ui/index.html`, `ui/js/app.js`, `ui/sw.js`)**:
  - Added configurable `min_prefix_mbps` threshold (`#pat-min-mbps`, default **`100 Mbps`**) in `_build_dynamic_multiview()`: prefixes and Source ASNs at or above the threshold render individually at the top of Sankey, while all entities below the threshold combine cleanly into a clickable amber **`⊕ Combined < 100 Mbps (N Prefixes)`** (or **`Sources`**) node and header badge (`#btn-combined-prefixes-pill`).
  - Added **`#modal-combined-entities`** (searchable, sortable CSV-exportable table of every combined `< 100 Mbps` prefix/source with router hostname, top interface `ifAlias`, Mbps, GB, share %, one-click Historical BW modal, and Sankey Filter drilldown).
  - Removed the `max-h-[80vh]` scroll wrapper around `#chart-pattern-sankey`, tuned responsive compact Sankey height (`560px–860px` for typical combined views while guaranteeing `ky > 0`), widened right margin (`210px`), and added live Mbps totals directly on Stage 1 router labels.
  - Version-busted script URLs (`?v=2.10.2`), added `Cache-Control: no-cache, no-store, must-revalidate` to `serve_index()` in `api/main.py`, and bumped PWA service worker cache to `aegisflow-pwa-v2.10.2`.
- **Multi-Device ("All Active Devices") Calibration & Visibility (`analytics/pattern_engine.py`, `collector/netflow_v9.py`, `collector/ipfix.py`, `api/main.py`, `ui/js/app.js`)**:
  - Added per-device active flow timespan (`dev_span`), `ifIndex = 0` global-flow router retention (`{dev_entity} (Global Flow)`), directional SNMP hardware rate lookup (`snmp_in_mbps` / `snmp_out_mbps`), and per-device aggregate flow-to-SNMP ratio calibration (`dev_snmp_ratio`) so secondary routers (including unscaled `1:1000` / `1:10,000` NetStream exporters) render alongside primary core routers at true hardware Mbps.
  - Added fallback decoding for `FIELD_OUT_BYTES (23)` / `FIELD_OUT_PKTS (24)` in NetFlow v9 and `postOctetDeltaCount (23)` / `postPacketDeltaCount (24)` / `octetTotalCount (85)` / `packetTotalCount (86)` in IPFIX when inbound counters are `0`.
  - Updated `/api/v1/pattern/options` to return flow-active routers sorted by traffic (plus SNMP-enabled routers) rather than the first 100 static entries from `config/devices.json`, and added `onPatternDeviceChange()` so selecting **All Active Devices** clears stale single-device/interface drilldown fields.

## [2.10.1] - 2026-12-17

### Fixed & Improved
- **Maximum Real Destination Prefixes & Source ASNs in Sankey (`analytics/pattern_engine.py`)**:
  - Replaced the `HAVING SUM(bytes) >= min_dev_bytes * 0.0005` filter and `dev_rn <= 35` 5-way cross-product truncation in `_build_dynamic_multiview()` with unfragmented pairwise queries (`Source ASN -> Router` up to `1,500` rows/device and `Interface -> Destination Prefix` up to `3,000` rows/device), eliminating the `"Other Sources / Long-Tail"` and `"Other Prefixes (Long-Tail)"` buckets that previously hid ~85% of carrier traffic.
  - Added multi-device fairness quotas and per-interface connectivity guarantees (up to 2 top prefixes per active interface), disambiguated shared interface labels across routers via `sankey_if_id` while preserving clean display labels (`sourceDisplay`/`targetDisplay`), and raised `table_rows` (`dev_rn <= 150`, top `300`), `treemap` (top `40` real Source ASNs), `bars` (`20` providers, `25` prefixes, `20` interfaces), and `analyze_pattern()` (`30` ASNs, `40` interfaces, `35` prefix-to-prefix, `40` prefix-to-interface).
- **Dynamic Sankey Scaling, Ordering, & Dark Tooltip Contrast (`ui/js/charts.js`, `ui/index.html`, `ui/js/app.js`)**:
  - Added `#pat-max-nodes` selector (`Top 80`, `Top 150` default, `Top 250`, `Top 400`) persisted across reloads and wrapped `#chart-pattern-sankey` in a `max-h-[80vh] overflow-y-auto` viewport so the stage legend and selector stay pinned while scrolling large prefix/ASN trees.
  - Dynamically scale Sankey container height, `nodeGap`, and `label.fontSize` based on maximum per-column node count and set `layoutIterations: 0` to keep deterministic descending-Mbps top-to-bottom ordering.
  - Merged `...darkTheme.tooltip` (with `appendToBody: true`) across `renderSankeyChart`, `renderRankedBarChart`, `renderTreemapChart`, `renderSunburstChart`, `renderAreaTrendChart`, and `updateThroughputChart` so tooltip backgrounds remain dark slate (`rgba(15, 23, 42, 0.95)`) instead of white.

## [2.10.0] - 2026-12-17

### Fixed & Improved
- **High-`ifIndex` SNMP Polling & Targeted Sync (`enrichment/snmp_poller.py`, `enrichment/snmp_cache.py`, `api/main.py`)**:
  - Raised `snmp_walk()` limits from `256` items / `20` steps (`1.0s` timeout) to `20,000` items / `1,200` steps (`2.0s` timeout with 1 UDP timeout retry) so carrier routers with thousands of logical subinterfaces (`ifIndex 1094`, `ifIndex 1582`, etc.) resolve completely.
  - Added `snmp_get_multi()` + `poll_specific_ifindices()` and `SNMPTelemetryCache.sync_missing_observed_interfaces()` (run every 15 seconds in `snmp_polling_worker()`) to immediately resolve flow-observed high `ifIndex` entries missing from `snmp_cache.interfaces`.
  - Eliminated misleading fabricated vendor fallbacks (`ge-0/0/1094`, `100GE1/0/1582`, `Gi0/0/0/...`) in `get_interface()` and via `clean_stored_if_name()`, returning honest `ifIndex-{N}` labels until SNMP sync completes.
- **Outbound NetStream & High-Scale Interface Visibility (`analytics/interface_analyzer.py`, `analytics/pattern_engine.py`)**:
  - Included outbound-only NetStream interfaces (`COALESCE(NULLIF(in_ifindex, 0), out_ifindex)` in Sankey / PatternEngine, and merged `sql_out` + `sql_in` in `InterfaceAnalyzer.get_interface_utilization()`) so subinterfaces like `Eth-Trunk42.1650` (`ifIndex 1582`) always appear even on `40+ Gbps` core routers.
  - Added SNMP hostname-to-`device_id` resolution to `InterfaceAnalyzer.get_interface_utilization()`.
- **Destination Subnet Historical Bandwidth Modal (`analytics/pattern_engine.py`, `api/main.py`, `ui/index.html`, `ui/js/app.js`, `ui/js/charts.js`)**:
  - Added `GET /api/v1/subnets/history` (`TrafficPatternEngine.get_subnet_history()`) querying `flows_1m_agg` (for `/24` and broader) or `raw_flows` for current, peak, average, 95th percentile Mbps, total GB, timeseries, top source ASNs, and top router interfaces.
  - Added `#modal-subnet-history` with `1H / 6H / 24H / 7D / 30D` + custom datetime range, interactive ECharts dual-axis trend, breakdown tables, and one-click `"Filter Sankey by Subnet"`.
  - Clicking any destination subnet in Sankey, Ranked Prefixes Bar Chart, Pattern Data Table, Prefix-to-Prefix Matrix, or Prefix->Interface->Device Matrix opens its historical bandwidth modal. Renamed `Ingress PoP` / `Egress PoP` table headers to `Interface (Port & Description)` / `Router / Device`.

## [2.9.1] - 2026-12-09

### Changed
- **Cleaner 4-Stage Sankey & Flow-Enabled Interface Filtering (`analytics/pattern_engine.py`, `ui/index.html`)**:
  - Removed the `Application / Service` stage (`depth 4`) from the Sankey flow diagram and legend so Sankey displays the 4 core routing stages: `Source ASN / Entity -> Router / Switch -> Interface (ifAlias) -> Destination Prefix`.
  - Filtered Sankey interfaces to active NetFlow/NetStream-enabled interfaces only (`in_ifindex > 0`, `SUM(bytes) > 0`, and per-device `>=2` flows & `>=0.2%` device share on multi-flow datasets while always keeping each device's primary interface), excluding `ifIndex=0` and stray/bycatch subinterfaces.

## [2.9.0] - 2026-12-08

### Added & Improved
- **Interactive Sankey Click-to-Drilldown (`ui/js/charts.js`, `ui/js/app.js`, `ui/index.html`)**:
  - Clicking any Sankey node or link (Source ASN/Provider, Router/Switch, Interface `ifAlias`, Destination Prefix, or Application) automatically populates the corresponding Pattern Studio filter, displays an active Drilldown Breadcrumb Bar (with one-click **Create Filtered Report** and **Reset Drilldown**), and updates all graphs and tables.
  - Updated Sankey stage legend labels to match the actual 5 stages (`Source ASN / Entity`, `Router / Switch`, `Interface (ifAlias)`, `Destination Prefix`, `Application`).
- **Prefix-to-Prefix & Prefix -> Interface -> Device Matrices (`analytics/pattern_engine.py`, `reports/report_manager.py`)**:
  - Added `top_prefix_to_prefix` (`/24 -> /24` bounded Top-N) and `top_prefix_to_interface` (`Prefix -> Interface (ifAlias) -> Device`) to Pattern Studio and to HTML/CSV Reports.
  - Made rows in ASN-to-ASN, Device & Interface, Prefix-to-Prefix, and Prefix-to-Interface-to-Device tables clickable for instant drilldown.
  - Enhanced `build_where_clause()` in `TrafficPatternEngine` so `src_as`/`dst_as` accept AS names (e.g. `Google LLC`) as well as numeric ASNs, and `device_name`/`in_if_name` resolve SNMP-cached hostnames and interface names/aliases cleanly.

## [2.8.3] - 2026-12-08

### Fixed
- **Automatic DuckDB WAL Mismatch Recovery (`storage/duckdb_driver.py`)**:
  - `DuckDBStorageEngine.__init__()` now catches WAL replay failures (`WAL does not match database file`), removes the stale `.wal` file, logs a warning, and retries `duckdb.connect()` automatically instead of crashing on startup.

## [2.8.2] - 2026-12-08

### Fixed
- **Strict Mutex Serialization for DuckDB (`storage/duckdb_driver.py`)**:
  - Replaced `_ReadWriteLock` condition-variable reader concurrency with a single `threading.RLock()` across all reads and writes (`read_lock()`, `write_lock()`, `self.lock`), eliminating concurrent `self.con.cursor()` calls that triggered `Resource In Use Error: connection is busy with another call` on DuckDB `0.10.x`–`1.x`.
- **Queue-Backlog Guard on Device Auto-Pruning (`api/main.py`)**:
  - Increased `device_idle_timeout_seconds` default from `300s` to `1800s` and skipped `prune_inactive_devices()` whenever `ingest_queue.qsize() >= 1000`, preventing active routers from being pruned during an ingestion backlog.

## [2.8.1] - 2026-12-08

### Fixed
- **Permanent Fix for DuckDB `Resource In Use Error` & Multi-Thread Contention (`storage/duckdb_driver.py`, `api/main.py`, `config/config.yaml`)**:
  - Unified all DuckDB write paths (`insert_flows`, `insert_interface_history`, `insert_alert`, `prune_old_flows`, `clear_all`, `close`) under `self._rwlock.write_lock()` (fixing `insert_alert()` which previously used `self.lock` and collided with `appender` on `self.con`).
  - Isolated every write operation onto its own `cur = self.con.cursor()` (closing in `finally:` and deleting `appender` handles immediately after `flush()`), and switched `insert_interface_history()` to native `Appender`.
  - Updated `prune_old_flows()` to skip `CHECKPOINT;` when no aged rows exist and tuned `raw_retention_hours: 2` in `config/config.yaml` (keeping 90 days of `flows_1m_agg` rollups) for smooth 45 Gbps → 1 Tbps carrier scale.

## [2.8.0] - 2026-12-08

### Added & Fixed
- **Zero-Spill 1-Minute Rollup & Retention Engine (`storage/duckdb_driver.py`, `api/main.py`, `config/config.yaml`)**:
  - Added `PRAGMA max_temp_directory_size='2GB'` in `DuckDBStorageEngine` to cap disk spill and prevent runaway 27GB `.tmp` growth.
  - Added `flows_1m_agg` pre-aggregated 1-minute rollup table populated via native DuckDB `Appender` inside `insert_flows()`.
  - Added `prune_old_flows(raw_retention_hours=6, agg_retention_days=90)` + `CHECKPOINT` and a background `retention_worker()` (every 30 minutes) so raw flow storage stays bounded while 1-minute analytics history is preserved for 90 days (`storage.raw_retention_hours: 6`).
  - Updated `/api/v1/system/clear-data` to clear `flows_1m_agg` and run `CHECKPOINT;`.
- **Zero-Spill Analytics Fast Paths (`analytics/pattern_engine.py`, `analytics/top_talkers.py`, `analytics/interface_analyzer.py`)**:
  - Routed Overview KPIs, Top Applications, Direction Breakdown, Throughput Timeseries, Interface Utilization, Site-to-Site Matrix, Pattern Studio Multiview, and Pattern Summary/ASN/Interface queries to `flows_1m_agg` whenever populated (10x–30x fewer rows, sub-second response).
  - Bounded high-cardinality IP conversation & raw fallback queries (`sql_convs`, `get_top_source_ips`, `get_top_destination_ips`, `get_top_conversations`, and `raw_flows` `/32` fallback in `_build_dynamic_multiview`) with Top-N CTEs (`LIMIT 50000`–`100000`) before `GROUP BY` to eliminate multi-GB DuckDB hash-table spills.

## [2.7.7] - 2026-12-08

### Fixed
- **Pattern Studio & DuckDB Query Performance (`analytics/pattern_engine.py`, `analytics/top_talkers.py`, `api/main.py`)**:
  - Folded total counts and active timestamp span into `_build_dynamic_multiview()`'s single-pass per-interface scan and derived Ranked Bars (`providers`, `prefixes`) directly from the bounded detailed rows + interface totals, cutting `_build_dynamic_multiview()` from 6 scans of `raw_flows` down to 3.
  - Narrowed the inner `GROUP BY` in `_build_dynamic_multiview()` to 6 columns and added a `HAVING SUM(bytes)` noise-pruning threshold (`0.05%` of smallest active device bytes on >5,000-flow windows) before `ROW_NUMBER() OVER (PARTITION BY device_id)` so high-cardinality `/24` sorting stays bounded in memory while keeping 100% of long-tail bandwidth via `"Other Prefixes (Long-Tail)"`.
  - Replaced `COUNT(DISTINCT src_ip/dst_ip)` with `APPROX_COUNT_DISTINCT` in `analyze_pattern()` and `TopTalkersAnalyzer.get_overview_kpis()`.
  - Added `lightweight=True` mode to `POST /api/v1/pattern/query` (used by `ui/js/app.js` `executePatternQuery()` to skip unused timeseries/country/app/upstream scans while `ReportManager` continues to use full mode by default).
  - Reduced DuckDB write-lock contention and redundant polling (`flush_interval = 5s`, `live_traffic_ticker` every `15s` via `_ttl_get`, cached `/api/v1/site-to-site` for `30s`, `if_util` for `10s`, Pattern endpoints for `15s`), and isolated `/api/v1/site-to-site` failures in `loadInterfaces()`.
  - Eliminated per-flow `time.time()` syscalls in `enrich_batch()` by passing one batch `now_ts` into `SNMPTelemetryCache.get_device()`.

## [2.7.6] - 2026-12-08

### Fixed
- **Untruncated Multi-Device Sankey, Ranked Bars & SNMP Calibration (`analytics/pattern_engine.py`)**:
  - Replaced the global `LIMIT 80` query in `_build_dynamic_multiview()` (which dropped long-tail `/24` prefixes—causing Sankey/graphs to under-report bandwidth—and starved lower-volume routers out of Sankey) with:
    1. Exact per-`(device_id, in_ifindex)` totals across all matching flows.
    2. `ROW_NUMBER() OVER (PARTITION BY device_id ORDER BY bytes DESC) <= 35` so **every active flow-enabled device** is guaranteed representation in Sankey, Treemap, Sunburst, and Table.
    3. Automatic `"Other Prefixes (Long-Tail)"` remainder grouping per interface so 100% of interface bandwidth is preserved.
    4. Live SNMP 64-bit counter calibration (when `snmp_in_mbps > 0` and unfiltered within `0.5x–2.5x` of sampled flow rate) across Sankey, Ranked Bars, Treemap, Summary, and Pattern Reports (`analyze_pattern()`).
- **Automatic Inactive Device Pruning (`enrichment/snmp_cache.py`, `api/main.py`)**:
  - Tracked `last_flow_ts` per exporter in `SNMPTelemetryCache.get_device()` and added `prune_inactive_devices(max_idle_seconds=300)` (called in `snmp_polling_worker` and `GET /api/v1/devices`) so devices that stop sending flows (and their cached interfaces) are automatically removed from Device Inventory without manual deletion.

## [2.7.5] - 2026-12-07

### Fixed
- **Relative Time-Window Upper Bound (`analytics/pattern_engine.py`)**:
  - Added `AND timestamp <= TIMESTAMP '{now_str}'` (with a `+2s` sub-second margin) to relative Pattern Studio queries (`parse_time_bounds`) so any pre-`v2.7.1` rows stored in `+06:00` local time (6 hours ahead of UTC) cannot leak into `Last 15m / 1h` aggregations and inflate `Mbps` by ~6.5x.

## [2.7.4] - 2026-12-07

### Fixed
- **Rate-Limited Queue-Full Log Flood (`collector/listener.py`)**:
  - Rate-limited `"Flow ingest queue is full!"` warnings in `FlowListenerManager.handle_records()` to once every 10 seconds (with a dropped-batch counter) instead of logging thousands of synchronous lines per second on the asyncio event loop thread.
- **Ingestion Burst & Allocation Tuning (`api/main.py`, `storage/duckdb_driver.py`)**:
  - Raised `ingestion_worker` burst `batch_size` floor to `100,000` flows and eliminated redundant tuple-to-list copies in `insert_flows()`.

## [2.7.3] - 2026-12-07

### Fixed
- **DuckDB `Appender` Column-Order Alignment for Migrated Databases (`storage/duckdb_driver.py`)**:
  - Databases created before `upstream_provider` and `service_name` were added to `CREATE TABLE raw_flows` had those columns appended at the end via `ALTER TABLE`, causing `con.appender("raw_flows")` to hit a column-order mismatch (`Conversion Error: Could not convert string 'Default Transit' to INT64`) and silently fall back to slow `executemany()`.
  - `DuckDBStorageEngine._init_schema()` now reads `PRAGMA table_info(raw_flows)` and `insert_flows()` aligns each row to the physical table column order before calling `appender.append_rows()`.
  - Verified on a migrated schema: 20,000 rows insert via `Appender` in `0.471s` with zero fallback.

## [2.7.2] - 2026-12-06

### Fixed
- **575x Faster DuckDB Flow Ingestion (`storage/duckdb_driver.py`, `api/main.py`)**:
  - Replaced `self.con.executemany(...)` in `DuckDBStorageEngine.insert_flows()` (which only achieved ~75 flows/sec and held the DuckDB write lock for minutes, starving all UI queries and backing up `ingest_queue` past 129k batches) with DuckDB's native `con.appender("raw_flows")` (`append_rows()` + `flush()`), with `executemany` kept as a fallback.
  - Increased `ingestion_worker` burst `batch_size` floor in `api/main.py` from `20,000` to `50,000` flows per flush.
  - Benchmark: 20,000 flows now enrich in `0.273s` and insert in `0.465s` (~43,000 flows/sec) instead of ~268 seconds.

## [2.7.1] - 2026-12-06

### Fixed
- **Naive UTC Timestamp Storage (`storage/duckdb_driver.py`)**:
  - Added `_to_utc_naive()` for `insert_flows`, `insert_snmp_history`, and `insert_alert` so DuckDB `TIMESTAMP` columns store naive UTC instead of converting timezone-aware `datetime` values to the host OS local timezone (`+06:00`).
  - Aligns ingested `raw_flows.timestamp` values with `utc_cutoff_sql()` and `utc_now_naive()`, fixing future-shifted chart `Z` labels and relative time-window mismatches.

## [2.7.0] - 2026-12-06

### Fixed
- **Timezone & DuckDB Zonemap Pruning Fix (`analytics/time_utils.py`)**:
  - Replaced `NOW() - INTERVAL '...'` (`TIMESTAMPTZ` in server local time) across all 10 analytics modules and `api/main.py` with `utc_cutoff_sql()`, which emits naive UTC `TIMESTAMP` literals matching `raw_flows.timestamp`.
  - Eliminates the 6-hour timezone mismatch on `+06:00` servers (where queries previously returned empty data) and restores DuckDB's native row-group min/max zonemap pruning (skipping old row groups in microseconds instead of full-table scans).

### Added
- **Session State Persistence Across Browser Refresh**: Added `saveUIState()` and `restoreUIStateInputs()` (`sessionStorage`) in `ui/js/app.js` so refreshing the browser (`F5` / `Ctrl+R`) preserves the active tab, Pattern Studio filters, graph view mode, and Interfaces filters.

## [2.6.2] - 2026-12-06

### Removed
- **Removed All Default / Sample Scheduled Reports**: Cleared `data/reports.json` (`{}`) and removed automatic `_init_default_reports()` seeding in `reports/report_manager.py`.
- **One-Click Delete All Reports**: Added `DELETE /api/v1/reports` endpoint (`api/main.py`) and **Delete All Reports** button in the Reports tab (`ui/index.html`, `ui/js/app.js`).

### Performance
- **Zero-Index Bulk Insert Speed**: Dropped `idx_flows_ts` ART index on `raw_flows` in `storage/duckdb_driver.py` (relying on DuckDB's native columnar min/max zonemaps), making bulk inserts 3x–5x faster.
- **O(1) Upstream Flow Attribution**: Pre-built `_if_lookup` and `_asn_lookup` hash tables in `analytics/upstream_manager.py` so `match_flow()` runs in constant O(1) time per flow during enrichment.

## [2.6.1] - 2026-12-06

### Fixed
- **High-Throughput Non-Blocking Flow Ingest Queue (`api/main.py`)**:
  - Increased `ingest_queue` capacity from `100,000` to `250,000` batches.
  - Updated `ingestion_worker()` to drain available UDP flow batches in a tight `get_nowait()` burst (up to `20,000` flows per flush) and dispatch enrichment + DuckDB writes to a dedicated `_ingest_executor` without blocking queue draining, preventing `Flow ingest queue is full! Dropping batch.` drops.
  - Exposed `ingest_queue_size` in `GET /api/v1/health` for live queue monitoring.

## [2.6.0] - 2026-12-06

### Performance
- **High-Speed In-Memory TTL Response Cache (`_ttl_get`)**: Added a thread-safe TTL cache in `api/main.py` across `/overview`, `/throughput-timeseries`, `/applications`, `/directions`, `/top-talkers/*`, `/conversations`, `/interfaces/utilization` (5s TTL), `/peering/*` (8s TTL), and `/pattern/query` + `/pattern/multiview` (10s TTL), delivering sub-5ms responses on repeated/concurrent loads.
- **10x Faster Bulk Flow Ingestion**: Dropped 3 heavy secondary ART indexes (`idx_flows_dev`, `idx_flows_src_dst`, `idx_flows_as`) on `raw_flows` in `storage/duckdb_driver.py` and increased batch flush interval to `2.5s` / `5,000` flows so ingestion writes no longer stall analytical queries.
- **Resilient `Promise.allSettled` Overview Loader**: Updated `loadOverview()` in `ui/js/app.js` with `Promise.allSettled` and `fetchWithTimeout` so each widget renders independently without blanking on transient errors.

## [2.5.2] - 2026-12-06

### Fixed
- **Unblocked FastAPI Event Loop on Pattern Queries**: Offloaded `query_traffic_pattern`, `get_pattern_multiview`, and `compare_traffic_patterns_endpoint` in `api/main.py` to `run_in_executor` so heavy analytical queries never freeze the server or cause timeouts.
- **15s Anchor Timestamp Cache**: Cached `_get_db_anchor_time()` in `analytics/pattern_engine.py` for 15 seconds, eliminating 4 redundant `MAX(timestamp)` full-table scans per filter execution; increased client pattern timeout to 60s.
- **Application & Direction Labels on Pie Graphs**: Enabled visible slice labels (`{b}: {d}%`) and scrollable legends on **Top Applications & Layer 7 Services** and **Traffic Flow Classification** pie charts in `ui/js/charts.js`.
- **Local Time Display Everywhere**: Updated header clock (`initClock()`), `TopTalkersAnalyzer`, `TrafficPatternEngine`, `InterfaceAnalyzer.get_interface_history()`, and `formatLocalTimeLabel()` in `ui/js/charts.js` to convert UTC timestamps to the browser's exact Local Time.

## [2.5.1] - 2026-12-06

### Added
- **Working / Complete Query Status Indicator**: Added live status indicator (`#query-status-pill` in top bar, `#pat-query-status` and `#btn-pat-filter` spinner in Pattern Studio) displaying `Working...` during queries and `✓ Complete (X.XXs)` when finished.
- **Laptop Sleep/Lock Session Auto-Recovery**: Added `visibilitychange` listener and `fetchWithTimeout` (`AbortController`) in `ui/js/app.js` so unlocking a laptop automatically reconnects the WebSocket and refreshes the active tab without hanging on `"Loading..."`.

### Performance
- **Concurrent DuckDB Read Cursors (`_ReadWriteLock`)**: Replaced single global lock in `storage/duckdb_driver.py` with a multi-reader / exclusive-writer lock using `con.cursor()`, allowing dashboard queries to execute in parallel instead of queuing.
- **Fast Cached `/api/v1/pattern/options` & Span Cache**: Served devices/interfaces directly from `snmp_cache` (0ms), bounded `SELECT DISTINCT` queries to 60 minutes with a 30s cache, and added a 5s span cache in `TopTalkersAnalyzer`.
- **Non-blocking FontAwesome & PWA Cache Bump**: Made FontAwesome CSS non-blocking in `ui/index.html` and bumped `ui/sw.js` to `aegisflow-pwa-v3`.

## [2.5.0] - 2026-12-05

### Added
- **Local Vendored UI Assets & GZip Compression**: Served Tailwind JS, ECharts, and Leaflet JS/CSS from local `ui/vendor/` and enabled `GZipMiddleware(minimum_size=500)` in `api/main.py`, eliminating external CDN delays on new browser opens.
- **Selectable `/24`, `/32`, and `/16` Prefix Granularity**: Changed Pattern Studio Sankey & multi-view prefix grouping default from `/16` to **`/24`**, and added a **`Graph Prefix Granularity`** selector (`/24 Subnet`, `/32 Exact Host IP`, `/16 Supernet`) in `ui/index.html` and `analytics/pattern_engine.py`.
- **Real Traffic Direction Breakdown Endpoint (`GET /api/v1/directions`)**: Replaced hardcoded synthetic direction percentages in `loadOverview()` with live SQL aggregation from `raw_flows`.

### Fixed
- **Active Flow Span in `TopTalkersAnalyzer`**: Updated `get_overview_kpis()`, `get_top_source_ips()`, `get_top_destination_ips()`, `get_top_conversations()`, and `get_top_applications()` to compute throughput over the actual active flow span (`GREATEST(60, span_sec)`) instead of diluting over the full query window.
- **Clean Empty-State Pie Charts**: `updateAppPieChart()` and `updateDirectionPieChart()` now display a clean empty-state label instead of a blank grey ring when no flows exist in the window, and fixed `active_devices || 0` KPI fallback.

## [2.4.1] - 2026-12-03

### Fixed
- **NetFlow v9 & IPFIX Sampling Rate Decoding**: Implemented Options Template (`flowset_id=1` in `collector/netflow_v9.py`, `set_id=3` in `collector/ipfix.py`) decoding for Flow Sampler / Sampling Interval (`IE 34`, `50`, `305`), automatically scaling `bytes` and `packets` to true wire-rate.
- **Traffic Pattern Studio Wire-Rate & Flow Count Accuracy**:
  - Updated `analyze_pattern()` and `_build_dynamic_multiview()` in `analytics/pattern_engine.py` to compute rates over the actual active flow span (`GREATEST(60, span_sec)`) instead of diluting short windows over the full 60-minute filter, and to return exact un-limited `COUNT(*)` flow totals instead of `LIMIT 60` row counts.

### Added
- **Interface & Description Stage Across All Pattern Studio Graphs**:
  - Added `Interface (ifAlias)` as Stage 3 in the Sankey Flow diagram (`Source ASN / Entity` -> `Router / Switch` -> `Interface (ifAlias)` -> `Destination Prefix` -> `Application`), plus `Interfaces & Descriptions` subcategory in Ranked Bars, Data Table, Treemap, and Sunburst.

## [2.4.0] - 2026-12-03

### Added
- **Separate IN / OUT Traffic Columns**: Split Interface Utilization table into distinct **IN Traffic** and **OUT Traffic** columns displaying true wire-rate Mbps & Gbps.
- **Interface Utilization History Modal with Date Range Picker**: Clicking any interface name opens an interactive ECharts IN/OUT history chart (`GET /api/v1/interfaces/history`, backed by `interface_snmp_history` table in DuckDB and `raw_flows` fallback) with `1H`, `6H`, `24H`, `7D`, `30D`, and custom date range selection.
- **Clickable Saturation & Warning Filter Buttons**: Clicking **`>80% Saturated`**, **`>65% Warning`**, **`Healthy`**, or **`All`** filters the Interfaces table to show only matching interfaces (`GET /api/v1/interfaces/utilization?status=...`).
- **Clickable Device Details Modal**: Clicking any Device Hostname or Management IP in the Devices or Interfaces tables opens a router details modal (`GET /api/v1/devices/{id}/details`) showing metadata, SNMP status, and all interfaces on that router.
- **Sampling Rate Configuration (`1:N`)**: Added optional NetFlow/IPFIX sampling rate override in Device SNMP Config (`enrichment/pipeline.py`).

### Fixed
- **Accurate Throughput Calculation**: `analytics/interface_analyzer.py` now uses true SNMP 64-bit hardware counter rates (`snmp_in_mbps`, `snmp_out_mbps`) when available and computes flow rates over actual active flow span (`GREATEST(60, span_sec)`) instead of diluting short bursts over the full 15-minute window.

## [2.3.2] - 2026-12-03

### Fixed
- **Performance & Non-Blocking Event Loop**:
  - Offloaded flow enrichment (`enrich_batch`), DuckDB batch inserts (`storage.insert_flows`), and WebSocket KPI ticker queries (`get_overview_kpis`) to executor threads in `api/main.py` so the asyncio event loop stays responsive (<5ms).
  - Moved SNMP background polling to a dedicated `ThreadPoolExecutor(max_workers=2)` with 120s intervals and exponential backoff (up to 5m) for unreachable devices.
  - Optimized `enrichment/snmp_poller.py` to fail fast on `sysName` (`1.0s` timeout) and skip redundant `ifDescr`/`ifSpeed` walks when `ifName`/`ifHighSpeed` succeed.
  - Split `save_devices()` from `save_interfaces()` with atomic writes in `enrichment/snmp_cache.py` so auto-discovery never rewrites `interfaces.json` on the hot ingestion path.

## [2.3.1] - 2026-12-03

### Changed
- **Auto-Discovered Device IP Picker for SNMP Setup**: Clicking **Add Device / SNMP** in the Devices tab now displays a dropdown listing only auto-discovered flow device IPs (`GET /api/v1/devices?auto_discovered=true`). Once an IP is selected, the SNMP Community and router polling options appear for immediate configuration and polling.

## [2.3.0] - 2026-12-03

### Added
- **Pure-Python SNMPv2c Poller (`enrichment/snmp_poller.py`)**: Polls `sysName`, `ifName`, `ifDescr`, `ifAlias` (Interface Description), `ifHighSpeed`/`ifSpeed`, `ifOperStatus`, and 64-bit `ifHCInOctets`/`ifHCOutOctets` counters over UDP 161 with zero external dependencies.
- **Per-Device SNMP Community Configuration**:
  - Auto-discovered flow devices and manually added devices now support inputting **SNMP Community**, **UDP Port**, and triggering immediate or periodic (60s) SNMP polling (`POST /api/v1/devices/{id}/snmp`, `POST /api/v1/devices/{id}/snmp/poll`, and `#modal-device-snmp` in the Devices tab).
  - Supports optional global `enrichment.default_snmp_community` in `config/config.yaml` for automatic SNMP polling of newly discovered flow exporters.
- **Interface-Wise Utilization & Description Reporting**:
  - Added **Device Hostname** and **Interface Description (`ifAlias`)** filtering across Pattern Studio, Interface Utilization (`GET /api/v1/interfaces/utilization`), CSV Export (`GET /api/v1/interfaces/utilization/export`), and Automated Reports (`reports/report_manager.py`).
  - HTML and CSV reports now include a dedicated **Interface-Wise Traffic Utilization & Description** table.

## [2.2.0] - 2026-12-03

### Added
- **In-UI Historical & Sample Data Purge**: Added `POST /api/v1/system/clear-data` endpoint and **Clear Data / Clear Historical Data** modal in the Web UI (`ui/index.html`, `ui/js/app.js`, `api/main.py`) allowing operators to purge historical flows, alerts, report run logs, sample devices/interfaces, and saved reports live without restarting.
- **Clean Empty-State Sankey Rendering**: Added empty-state graphic in `ui/js/charts.js` when zero flow records exist and removed legacy Saved View fallback text.

### Fixed
- Fixed `resetPatternFilters()` stale preset selector reference and updated default comparison target date to current UTC date (`ui/js/app.js`).

## [2.1.1] - 2026-12-03

### Changed
- **Dynamic Graph Generation Only**: Removed `★ Pic` badge from sidebar (`CDN Flow (Sankey)`), removed `★ Saved View: CDN Traffic Network Entry & Exit` badge and preset selector from Pattern Studio (`ui/index.html`, `ui/js/app.js`).
- **Real-Time Telemetry Default**: Changed `get_multiview_flow_data()` default preset in `analytics/pattern_engine.py` and `api/main.py` to `DYNAMIC` so all graphs are generated dynamically from live router flow telemetry rather than static saved views.

## [2.1.0] - 2026-12-03

### Added
- **Production Clean Mode (`simulation` config)**: Added `simulation.seed_on_empty_db` and `simulation.live_ticker_enabled` flags in `config/config.yaml` (default `false` so no sample/demo data is generated in production).
- **Historical & Sample Data Purge Utility**: Added `scripts/clear_historical_data.py` to wipe DuckDB/ClickHouse historical flows, report run history, spooled notifications, and optionally pre-seeded sample devices/interfaces (`--clear-sample-devices`, `--clear-reports`).
- **Version Tracking**: Added `VERSION` and `CHANGELOG.md` for release and GitHub tag tracking.

### Fixed
- Moved `from fastapi import Request` to top-level imports in `api/main.py` before route definitions (`0441d06`).
- Added missing `Tuple` import in `analytics/upstream_manager.py` (`6d0af01`).
- Anchored working directory and `sys.path` in `run.py` to script root (`0107c8c`).
- Added `/index.html` and `/dashboard` routes and non-blocking report scheduler execution in `api/main.py` and `reports/scheduler.py` (`f75c72a`).

## [2.0.0] - 2026-11-11

### Added
- **Server Deployment Suite**: Added `deploy/install.sh`, `deploy/aegisflow.service`, `deploy/nginx-aegisflow.conf`, and `deploy/sysctl-tuning.conf` (`8aba556`).
- **Custom Date Filtering & Demand Comparison Studio**: Added custom date range pickers, presets (`Today`, `Yesterday`, `Last 7D`, `Last 30D`), and Day-to-Day (DoD), Week-to-Week (WoW), Month-by-Month (MoM) comparison charts and dimensional deltas (`3600c94`).
- **Upstream Bandwidth Management & IIG Traffic Shift (>1,000 Gbps)**: Multi-provider capacity tracking, congestion alerts, automated BGP shift policies, multi-parameter flow mapping, and Mobile PWA support.
