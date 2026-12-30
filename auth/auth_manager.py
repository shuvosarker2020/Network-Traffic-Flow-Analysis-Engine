"""
Local Air-Gapped Authentication & Role-Based Access Control (RBAC) Manager.
Uses Python stdlib only (PBKDF2-HMAC-SHA256 + HMAC-SHA256 signed session tokens).
Persists credentials, roles, scopes, and signing secret locally in data/users.json.
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from typing import Any, Dict, List, Optional

logger = logging.getLogger("AegisFlow.Auth")

USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,32}$")
PBKDF2_ITERATIONS = 200_000
SESSION_TTL_SECONDS = 43_200  # 12 hours

ALL_USER_TABS: List[str] = [
    "overview",
    "upstreams",
    "pattern",
    "top-talkers",
    "peering",
    "interfaces",
    "geomap",
    "security",
    "flowspec",
    "qos",
    "reports",
    "capacity",
    "billing",
    "devices",
    "explorer",
]

DEFAULT_USER_SCOPE: Dict[str, Any] = {
    "allowed_devices": [],
    "allowed_interfaces": [],
    "allowed_asns": [],
    "allowed_prefixes": [],
    "allowed_sites": [],
    "allowed_upstreams": [],
    "allowed_ip_versions": "",
    "allowed_tabs": [],
    "max_time_window_minutes": 0,
    "can_export_csv": True,
}


def _clean_str_list(val: Any) -> List[str]:
    if val is None:
        return []
    if isinstance(val, str):
        items = [x.strip() for x in re.split(r"[,\n;]+", val) if x.strip()]
    elif isinstance(val, (list, tuple, set)):
        items = [str(x).strip() for x in val if str(x).strip()]
    else:
        items = []
    seen = set()
    out: List[str] = []
    for item in items:
        low = item.lower()
        if low not in seen:
            seen.add(low)
            out.append(item)
    return out


def _clean_int_list(val: Any) -> List[int]:
    raw_items = _clean_str_list(val)
    seen = set()
    out: List[int] = []
    for item in raw_items:
        s = item.upper()
        if s.startswith("AS"):
            s = s[2:].strip()
        if s.isdigit():
            n = int(s)
            if n > 0 and n not in seen:
                seen.add(n)
                out.append(n)
    return out


def normalize_scope(raw_scope: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Sanitizes and normalizes a user view-limitation scope dict."""
    src = raw_scope if isinstance(raw_scope, dict) else {}
    ip_ver = str(src.get("allowed_ip_versions") or "").strip()
    if ip_ver not in ("4", "6"):
        ip_ver = ""

    valid_tabs = set(ALL_USER_TABS)
    tabs = [t for t in _clean_str_list(src.get("allowed_tabs")) if t in valid_tabs]

    try:
        max_min = max(0, int(src.get("max_time_window_minutes") or 0))
    except (TypeError, ValueError):
        max_min = 0

    return {
        "allowed_devices": _clean_str_list(src.get("allowed_devices")),
        "allowed_interfaces": _clean_str_list(src.get("allowed_interfaces")),
        "allowed_asns": _clean_int_list(src.get("allowed_asns")),
        "allowed_prefixes": _clean_str_list(src.get("allowed_prefixes")),
        "allowed_sites": _clean_str_list(src.get("allowed_sites")),
        "allowed_upstreams": _clean_str_list(src.get("allowed_upstreams")),
        "allowed_ip_versions": ip_ver,
        "allowed_tabs": tabs,
        "max_time_window_minutes": max_min,
        "can_export_csv": bool(src.get("can_export_csv", True)),
    }


def _hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    hash_b64 = base64.urlsafe_b64encode(dk).decode("ascii")
    return f"pbkdf2_sha256${iterations}${salt_b64}${hash_b64}"


def _verify_password(password: str, encoded: str) -> bool:
    try:
        algo, iters_s, salt_b64, expected_b64 = encoded.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iters_s)
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(expected_b64.encode("ascii"))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


class AuthManager:
    def __init__(self, users_file: str = "data/users.json"):
        self.users_file = users_file
        self._lock = threading.RLock()
        self._session_secret = ""
        self._users: Dict[str, Dict[str, Any]] = {}
        self._load_or_bootstrap()

    def _load_or_bootstrap(self):
        with self._lock:
            loaded = False
            if os.path.exists(self.users_file):
                try:
                    with open(self.users_file, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    if isinstance(data, dict):
                        self._session_secret = str(data.get("session_secret") or "")
                        raw_users = data.get("users") or {}
                        self._users = {}
                        for uname, rec in raw_users.items():
                            if isinstance(rec, dict):
                                ukey = str(uname).strip().lower()
                                rec["username"] = ukey
                                rec["role"] = "admin" if rec.get("role") == "admin" else "user"
                                rec["active"] = bool(rec.get("active", True))
                                rec["password_version"] = int(rec.get("password_version") or 1)
                                rec["scope"] = normalize_scope(rec.get("scope"))
                                self._users[ukey] = rec
                        loaded = True
                except Exception as e:
                    logger.error(f"Failed to load {self.users_file}: {e}")

            changed = False
            if not self._session_secret:
                self._session_secret = secrets.token_urlsafe(48)
                changed = True

            has_active_admin = any(
                u.get("role") == "admin" and u.get("active", True)
                for u in self._users.values()
            )
            if not has_active_admin:
                bootstrap_pw = os.environ.get("AEGISFLOW_ADMIN_PASSWORD") or "Admin@1234"
                now_ts = int(time.time())
                self._users["admin"] = {
                    "username": "admin",
                    "full_name": "System Administrator",
                    "role": "admin",
                    "password_hash": _hash_password(bootstrap_pw),
                    "password_version": 1,
                    "active": True,
                    "must_change_password": True,
                    "scope": normalize_scope({}),
                    "created_at": now_ts,
                    "updated_at": now_ts,
                    "last_login": None,
                }
                changed = True
                logger.warning(
                    "Bootstrapped default 'admin' account in %s (change default password after first login).",
                    self.users_file,
                )

            if changed or not loaded:
                self._save_locked()

    def _save_locked(self):
        parent = os.path.dirname(self.users_file) or "."
        os.makedirs(parent, exist_ok=True)
        tmp_path = f"{self.users_file}.tmp"
        payload = {
            "session_secret": self._session_secret,
            "users": self._users,
        }
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        os.replace(tmp_path, self.users_file)
        if os.name == "posix":
            try:
                os.chmod(self.users_file, 0o600)
            except OSError:
                pass

    def _public_user(self, rec: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "username": rec["username"],
            "full_name": rec.get("full_name") or "",
            "role": rec.get("role", "user"),
            "active": bool(rec.get("active", True)),
            "must_change_password": bool(rec.get("must_change_password", False)),
            "scope": normalize_scope(rec.get("scope")),
            "created_at": rec.get("created_at"),
            "updated_at": rec.get("updated_at"),
            "last_login": rec.get("last_login"),
        }

    def is_unrestricted(self, user: Optional[Dict[str, Any]]) -> bool:
        if not user:
            return False
        if user.get("role") == "admin":
            return True
        scope = normalize_scope(user.get("scope"))
        return (
            not scope["allowed_devices"]
            and not scope["allowed_interfaces"]
            and not scope["allowed_asns"]
            and not scope["allowed_prefixes"]
            and not scope["allowed_sites"]
            and not scope["allowed_upstreams"]
            and not scope["allowed_ip_versions"]
            and int(scope["max_time_window_minutes"] or 0) == 0
        )

    def create_session_token(self, username: str, ttl_sec: int = SESSION_TTL_SECONDS) -> str:
        with self._lock:
            ukey = str(username).strip().lower()
            rec = self._users.get(ukey)
            if not rec or not rec.get("active", True):
                raise ValueError("User not found or inactive")
            payload = {
                "u": ukey,
                "r": rec["role"],
                "pv": int(rec.get("password_version") or 1),
                "exp": int(time.time()) + int(ttl_sec),
            }
            body = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
            sig = hmac.new(
                self._session_secret.encode("utf-8"),
                body.encode("ascii"),
                hashlib.sha256,
            ).digest()
            return f"{body}.{_b64url_encode(sig)}"

    def verify_session_token(self, token: Optional[str]) -> Optional[Dict[str, Any]]:
        if not token or "." not in token:
            return None
        try:
            body, sig_b64 = token.split(".", 1)
            expected_sig = hmac.new(
                self._session_secret.encode("utf-8"),
                body.encode("ascii"),
                hashlib.sha256,
            ).digest()
            actual_sig = _b64url_decode(sig_b64)
            if not hmac.compare_digest(actual_sig, expected_sig):
                return None
            payload = json.loads(_b64url_decode(body).decode("utf-8"))
            if int(payload.get("exp") or 0) < int(time.time()):
                return None
            ukey = str(payload.get("u") or "").strip().lower()
            with self._lock:
                rec = self._users.get(ukey)
                if not rec or not rec.get("active", True):
                    return None
                if int(rec.get("password_version") or 1) != int(payload.get("pv") or 0):
                    return None
                return self._public_user(rec)
        except Exception:
            return None

    def authenticate(self, username: str, password: str) -> Optional[Dict[str, Any]]:
        ukey = str(username or "").strip().lower()
        pw = str(password or "")
        if not ukey or not pw:
            return None
        with self._lock:
            rec = self._users.get(ukey)
            if not rec or not rec.get("active", True):
                return None
            if not _verify_password(pw, rec.get("password_hash", "")):
                return None
            rec["last_login"] = int(time.time())
            self._save_locked()
            pub = self._public_user(rec)
            token = self.create_session_token(ukey)
            return {"user": pub, "token": token}

    def list_users(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [
                self._public_user(u)
                for u in sorted(self._users.values(), key=lambda x: (x.get("role") != "admin", x["username"]))
            ]

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        ukey = str(username or "").strip().lower()
        with self._lock:
            rec = self._users.get(ukey)
            return self._public_user(rec) if rec else None

    def _active_admin_count_locked(self) -> int:
        return sum(1 for u in self._users.values() if u.get("role") == "admin" and u.get("active", True))

    def create_user(
        self,
        username: str,
        password: str,
        role: str = "user",
        full_name: str = "",
        scope: Optional[Dict[str, Any]] = None,
        active: bool = True,
    ) -> Dict[str, Any]:
        uname = str(username or "").strip().lower()
        if not USERNAME_RE.match(uname):
            raise ValueError("Username must be 3-32 characters (letters, numbers, '.', '_', '-').")
        pw = str(password or "")
        if len(pw) < 6:
            raise ValueError("Password must be at least 6 characters long.")
        r = str(role or "user").strip().lower()
        if r not in ("admin", "user"):
            raise ValueError("Role must be 'admin' or 'user'.")

        with self._lock:
            if uname in self._users:
                raise ValueError(f"User '{uname}' already exists.")
            now_ts = int(time.time())
            self._users[uname] = {
                "username": uname,
                "full_name": str(full_name or "").strip()[:80],
                "role": r,
                "password_hash": _hash_password(pw),
                "password_version": 1,
                "active": bool(active),
                "must_change_password": False,
                "scope": normalize_scope(scope if r == "user" else {}),
                "created_at": now_ts,
                "updated_at": now_ts,
                "last_login": None,
            }
            self._save_locked()
            return self._public_user(self._users[uname])

    def update_user(
        self,
        username: str,
        role: Optional[str] = None,
        full_name: Optional[str] = None,
        password: Optional[str] = None,
        scope: Optional[Dict[str, Any]] = None,
        active: Optional[bool] = None,
    ) -> Dict[str, Any]:
        uname = str(username or "").strip().lower()
        with self._lock:
            rec = self._users.get(uname)
            if not rec:
                raise KeyError(f"User '{uname}' not found.")

            new_role = rec["role"] if role is None else str(role).strip().lower()
            if new_role not in ("admin", "user"):
                raise ValueError("Role must be 'admin' or 'user'.")
            new_active = rec["active"] if active is None else bool(active)

            # Prevent demoting or disabling the last active admin
            was_active_admin = rec["role"] == "admin" and rec["active"]
            will_be_active_admin = new_role == "admin" and new_active
            if was_active_admin and not will_be_active_admin and self._active_admin_count_locked() <= 1:
                raise ValueError("Cannot demote or disable the last active administrator.")

            if password is not None and str(password) != "":
                pw = str(password)
                if len(pw) < 6:
                    raise ValueError("Password must be at least 6 characters long.")
                rec["password_hash"] = _hash_password(pw)
                rec["password_version"] = int(rec.get("password_version") or 1) + 1
                rec["must_change_password"] = False

            if full_name is not None:
                rec["full_name"] = str(full_name).strip()[:80]
            rec["role"] = new_role
            rec["active"] = new_active
            if scope is not None:
                rec["scope"] = normalize_scope(scope if new_role == "user" else {})
            elif new_role == "admin":
                rec["scope"] = normalize_scope({})
            rec["updated_at"] = int(time.time())
            self._save_locked()
            return self._public_user(rec)

    def delete_user(self, username: str, acting_username: str) -> bool:
        uname = str(username or "").strip().lower()
        actor = str(acting_username or "").strip().lower()
        if uname == actor:
            raise ValueError("You cannot delete your own active account.")
        with self._lock:
            rec = self._users.get(uname)
            if not rec:
                raise KeyError(f"User '{uname}' not found.")
            if rec["role"] == "admin" and rec["active"] and self._active_admin_count_locked() <= 1:
                raise ValueError("Cannot delete the last active administrator.")
            self._users.pop(uname)
            self._save_locked()
            return True

    def change_own_password(self, username: str, current_password: str, new_password: str) -> Dict[str, Any]:
        uname = str(username or "").strip().lower()
        new_pw = str(new_password or "")
        if len(new_pw) < 6:
            raise ValueError("New password must be at least 6 characters long.")
        with self._lock:
            rec = self._users.get(uname)
            if not rec or not rec.get("active", True):
                raise KeyError("User not found.")
            if not _verify_password(str(current_password or ""), rec.get("password_hash", "")):
                raise ValueError("Current password is incorrect.")
            rec["password_hash"] = _hash_password(new_pw)
            rec["password_version"] = int(rec.get("password_version") or 1) + 1
            rec["must_change_password"] = False
            rec["updated_at"] = int(time.time())
            self._save_locked()
            return {"user": self._public_user(rec), "token": self.create_session_token(uname)}


auth_manager = AuthManager()
