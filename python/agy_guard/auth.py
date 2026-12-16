"""Authentication, session store, CSRF protection, Host/Origin checks, and rate limiting.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import math
import re
import secrets
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from .config import (
    DEFAULT_API_BURST,
    DEFAULT_API_RATE_PER_MIN,
    DEFAULT_GLOBAL_BURST,
    DEFAULT_GLOBAL_RATE_PER_MIN,
    DEFAULT_SESSION_IDLE_SEC,
    DEFAULT_SESSION_TTL_SEC,
    now_ms,
)

# TODO(security): For shared or remote deployments, replace static admin/viewer
# bearer tokens with OIDC/OAuth 2.0, MFA, KMS-backed secret loading, and
# per-user all-session revocation on logout or deactivation.

_MAX_SESSIONS = 1024
_MAX_RATE_BUCKETS = 4096
_PREAUTH_CSRF_TTL_SEC = 600
_COOKIE_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def constant_time_eq(left: str | None, right: str | None) -> bool:
    """Compare two non-empty strings in constant time."""
    if not left or not right:
        return False
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def _is_valid_port(port_str: str) -> bool:
    if not port_str or not port_str.isascii() or not port_str.isdigit():
        return False
    return 1 <= int(port_str) <= 65535


def strip_host_port(host_header: str) -> str:
    """Extract the lowercase hostname (or ``[::1]``) from an HTTP Host header."""
    if "\r" in host_header or "\n" in host_header:
        return ""
    raw = host_header.strip(" \t").lower()
    if not raw or any(ch.isspace() or ch in {"/", "@"} for ch in raw):
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        if end <= 1:
            return ""
        rest = raw[end + 1 :]
        if rest and (not rest.startswith(":") or not _is_valid_port(rest[1:])):
            return ""
        return raw[: end + 1]
    if raw.count(":") > 1:
        # Bare IPv6 literal without brackets is invalid in Host.
        return ""
    host_part, sep, port_part = raw.partition(":")
    if not host_part or (sep and not _is_valid_port(port_part)):
        return ""
    return host_part


def is_allowed_host(
    host_header: str | None,
    bind_host: str,
    allowed_hosts: Sequence[str] = (),
) -> bool:
    """Validate the HTTP Host header against DNS-rebinding allow-list."""
    if not host_header:
        return False
    parsed = strip_host_port(host_header)
    if not parsed:
        return False
    allowed = {"127.0.0.1", "localhost", "[::1]"}
    bh = bind_host.strip().lower()
    if bh:
        raw_ip = bh[1:-1] if (bh.startswith("[") and bh.endswith("]")) else bh
        try:
            is_unspec = ipaddress.ip_address(raw_ip).is_unspecified
        except ValueError:
            is_unspec = False
        if not is_unspec:
            allowed.add(f"[{raw_ip}]" if ":" in raw_ip else raw_ip)
    for entry in allowed_hosts:
        cleaned = strip_host_port(entry)
        if cleaned:
            allowed.add(cleaned)
    return parsed in allowed


def check_origin(
    origin_header: str | None,
    host_header: str | None,
    allowed_origins: Sequence[str] = (),
    *,
    tls_enabled: bool = False,
) -> tuple[bool, str | None]:
    """Validate an Origin header with zero wildcard CORS support."""
    if not origin_header:
        return True, None
    origin = origin_header.strip()
    if origin == "null" or "*" in origin or "?" in origin or "#" in origin:
        return False, None
    try:
        parts = urlsplit(origin)
    except ValueError:
        return False, None
    if (
        parts.scheme not in {"http", "https"}
        or not parts.netloc
        or parts.path != ""
        or parts.query
        or parts.fragment
        or "@" in parts.netloc
    ):
        return False, None
    normalized = f"{parts.scheme}://{parts.netloc.lower()}"
    expected_scheme = "https" if tls_enabled else "http"
    if (
        host_header
        and parts.scheme == expected_scheme
        and parts.netloc.lower() == host_header.strip().lower()
    ):
        return True, normalized
    allowed_norm = {item.strip().rstrip("/").lower() for item in allowed_origins if item.strip()}
    if normalized in allowed_norm:
        return True, normalized
    return False, None


def parse_cookies(cookie_header: str | None) -> dict[str, str]:
    """Safely parse an HTTP Cookie header (RFC 6265), keeping the first valid entry."""
    if not cookie_header:
        return {}
    out: dict[str, str] = {}
    for part in cookie_header.split(";"):
        name, sep, val = part.partition("=")
        if not sep:
            continue
        clean_name = name.strip()
        if not _COOKIE_NAME_RE.match(clean_name):
            continue
        if clean_name not in out:
            out[clean_name] = val.strip()
    return out


def build_cookie_header(
    name: str,
    cookie_val: str,
    *,
    max_age_sec: int,
    tls_enabled: bool,
    http_only: bool = True,
) -> str:
    """Build a hardened Set-Cookie header with no Domain attribute.

    TODO(security): Plain loopback HTTP omits the ``__Host-`` prefix and ``Secure``
    flag so local HTTP clients accept the cookie. Enable ``--tls-cert`` and
    ``--tls-key`` to enforce ``__Host-`` and ``Secure`` on every cookie.
    """
    parts = [f"{name}={cookie_val}", "Path=/", f"Max-Age={max(0, int(max_age_sec))}", "SameSite=Strict"]
    if http_only:
        parts.append("HttpOnly")
    if tls_enabled:
        parts.append("Secure")
    return "; ".join(parts)


@dataclass
class _Bucket:
    tokens: float
    last_refill: float


class RateLimiter:
    """Thread-safe per-client-IP plus global token-bucket rate limiter."""

    def __init__(
        self,
        *,
        per_min: int = DEFAULT_API_RATE_PER_MIN,
        burst: int = DEFAULT_API_BURST,
        global_per_min: int = DEFAULT_GLOBAL_RATE_PER_MIN,
        global_burst: int = DEFAULT_GLOBAL_BURST,
        clock_fn: Callable[[], float] = time.monotonic,
        max_buckets: int = _MAX_RATE_BUCKETS,
    ) -> None:
        self._refill_per_sec = max(1, int(per_min)) / 60.0
        self._burst = float(max(1, int(burst)))
        self._global_refill = max(1, int(global_per_min)) / 60.0
        self._global_burst = float(max(1, int(global_burst)))
        self._clock = clock_fn
        self._max_buckets = max(16, int(max_buckets))
        self._lock = threading.Lock()
        self._buckets: dict[str, _Bucket] = {}
        self._global = _Bucket(tokens=self._global_burst, last_refill=self._clock())

    @staticmethod
    def _refill(bucket: _Bucket, now_t: float, refill_per_sec: float, cap: float) -> None:
        elapsed = max(0.0, now_t - bucket.last_refill)
        bucket.tokens = min(cap, bucket.tokens + elapsed * refill_per_sec)
        bucket.last_refill = now_t

    def allow(self, client_ip: str) -> tuple[bool, int]:
        """Consume one token for ``client_ip``; return ``(allowed, retry_after_sec)``."""
        now_t = self._clock()
        key = client_ip or "unknown"
        with self._lock:
            self._refill(self._global, now_t, self._global_refill, self._global_burst)
            if self._global.tokens < 1.0:
                wait = max(1, math.ceil((1.0 - self._global.tokens) / self._global_refill))
                return False, wait

            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= self._max_buckets:
                    oldest_key = min(self._buckets, key=lambda k: self._buckets[k].last_refill)
                    del self._buckets[oldest_key]
                bucket = _Bucket(tokens=self._burst, last_refill=now_t)
                self._buckets[key] = bucket
            else:
                self._refill(bucket, now_t, self._refill_per_sec, self._burst)

            if bucket.tokens < 1.0:
                wait = max(1, math.ceil((1.0 - bucket.tokens) / self._refill_per_sec))
                return False, wait

            bucket.tokens -= 1.0
            self._global.tokens -= 1.0
            return True, 0


@dataclass
class SessionRecord:
    """Server-side session record indexed strictly by SHA-256 of the opaque session ID."""

    role: str
    csrf_token: str
    created_at_ms: int
    last_seen_ms: int
    expires_at_ms: int


class SessionStore:
    """In-memory opaque session store with absolute TTL and idle timeout."""

    def __init__(
        self,
        *,
        ttl_sec: int = DEFAULT_SESSION_TTL_SEC,
        idle_sec: int = DEFAULT_SESSION_IDLE_SEC,
        clock_ms_fn: Callable[[], int] = now_ms,
        max_sessions: int = _MAX_SESSIONS,
    ) -> None:
        self._ttl_ms = max(1, int(ttl_sec)) * 1000
        self._idle_ms = max(1, int(idle_sec)) * 1000
        self._clock_ms = clock_ms_fn
        self._max_sessions = max(4, int(max_sessions))
        self._lock = threading.Lock()
        self._sessions: dict[str, SessionRecord] = {}

    def _evict_expired_locked(self, cur_ms: int) -> None:
        expired = [
            sid_hash
            for sid_hash, rec in self._sessions.items()
            if cur_ms >= rec.expires_at_ms or (cur_ms - rec.last_seen_ms) >= self._idle_ms
        ]
        for sid_hash in expired:
            del self._sessions[sid_hash]

    def create(self, role: str) -> tuple[str, SessionRecord]:
        """Create a new session and return ``(raw_session_id, record)``."""
        raw_sid = secrets.token_urlsafe(32)
        csrf_tok = secrets.token_urlsafe(32)
        cur_ms = self._clock_ms()
        rec = SessionRecord(
            role=role,
            csrf_token=csrf_tok,
            created_at_ms=cur_ms,
            last_seen_ms=cur_ms,
            expires_at_ms=cur_ms + self._ttl_ms,
        )
        with self._lock:
            self._evict_expired_locked(cur_ms)
            if len(self._sessions) >= self._max_sessions:
                oldest = min(self._sessions, key=lambda k: self._sessions[k].last_seen_ms)
                del self._sessions[oldest]
            self._sessions[_hash_token(raw_sid)] = rec
        return raw_sid, rec

    def get(self, raw_sid: str | None, *, touch: bool = True) -> SessionRecord | None:
        """Look up a live session (optionally updating idle timestamp), or None if expired."""
        if not raw_sid:
            return None
        sid_hash = _hash_token(raw_sid)
        cur_ms = self._clock_ms()
        with self._lock:
            rec = self._sessions.get(sid_hash)
            if rec is None:
                return None
            if cur_ms >= rec.expires_at_ms or (cur_ms - rec.last_seen_ms) >= self._idle_ms:
                del self._sessions[sid_hash]
                return None
            if touch:
                rec.last_seen_ms = cur_ms
            return SessionRecord(
                role=rec.role,
                csrf_token=rec.csrf_token,
                created_at_ms=rec.created_at_ms,
                last_seen_ms=rec.last_seen_ms,
                expires_at_ms=rec.expires_at_ms,
            )

    def invalidate(self, raw_sid: str | None) -> bool:
        """Remove a single active session by raw session ID."""
        if not raw_sid:
            return False
        with self._lock:
            return self._sessions.pop(_hash_token(raw_sid), None) is not None


@dataclass(frozen=True)
class AuthContext:
    """Result of authenticating a single HTTP request."""

    authenticated: bool
    role: str | None
    auth_mode: str
    via_cookie: bool
    raw_session_id: str | None
    csrf_token: str | None
    expires_at_ms: int | None


class AuthManager:
    """Central RBAC, Bearer, cookie-session, and CSRF coordinator."""

    def __init__(
        self,
        *,
        admin_token: str,
        viewer_token: str | None = None,
        token_source: str = "env",
        tls_enabled: bool = False,
        session_ttl_sec: int = DEFAULT_SESSION_TTL_SEC,
        session_idle_sec: int = DEFAULT_SESSION_IDLE_SEC,
        clock_ms_fn: Callable[[], int] = now_ms,
    ) -> None:
        if not admin_token:
            raise ValueError("admin_token must not be empty.")
        self._admin_token = admin_token
        self._viewer_token = viewer_token if viewer_token else None
        self.token_source = token_source
        self.tls_enabled = tls_enabled
        self.session_ttl_sec = session_ttl_sec
        self.sessions = SessionStore(
            ttl_sec=session_ttl_sec,
            idle_sec=session_idle_sec,
            clock_ms_fn=clock_ms_fn,
        )

    @property
    def session_cookie_name(self) -> str:
        return "__Host-agy_guard_session" if self.tls_enabled else "agy_guard_session"

    @property
    def csrf_cookie_name(self) -> str:
        return "__Host-agy_guard_csrf" if self.tls_enabled else "agy_guard_csrf"

    def verify_token(self, candidate: str | None) -> str | None:
        """Verify a candidate access token and return ``'admin'``, ``'viewer'``, or ``None``."""
        if not isinstance(candidate, str) or not candidate:
            return None
        is_admin = constant_time_eq(candidate, self._admin_token)
        is_viewer = (
            constant_time_eq(candidate, self._viewer_token)
            if self._viewer_token is not None
            else False
        )
        if is_admin:
            return "admin"
        if is_viewer:
            return "viewer"
        return None

    def issue_preauth_csrf(self) -> tuple[str, str]:
        """Generate a pre-authentication double-submit CSRF token and Set-Cookie header."""
        tok = secrets.token_urlsafe(32)
        cookie = build_cookie_header(
            self.csrf_cookie_name,
            tok,
            max_age_sec=_PREAUTH_CSRF_TTL_SEC,
            tls_enabled=self.tls_enabled,
            http_only=True,
        )
        return tok, cookie

    def verify_preauth_csrf(self, headers: Mapping[str, str]) -> bool:
        """Verify double-submit CSRF header against the pre-auth CSRF cookie."""
        cookies = parse_cookies(headers.get("Cookie"))
        cookie_tok = cookies.get(self.csrf_cookie_name)
        header_tok = headers.get("X-CSRF-Token")
        return constant_time_eq(cookie_tok, header_tok)

    def create_session_cookie(self, role: str) -> tuple[SessionRecord, str]:
        """Create a session and return ``(record, set_cookie_header)``."""
        raw_sid, rec = self.sessions.create(role)
        cookie = build_cookie_header(
            self.session_cookie_name,
            raw_sid,
            max_age_sec=self.session_ttl_sec,
            tls_enabled=self.tls_enabled,
            http_only=True,
        )
        return rec, cookie

    def clear_session_cookie(self) -> str:
        """Build an expiring Set-Cookie header for the session cookie."""
        return build_cookie_header(
            self.session_cookie_name,
            "",
            max_age_sec=0,
            tls_enabled=self.tls_enabled,
            http_only=True,
        )

    def authenticate(self, headers: Mapping[str, str], *, touch: bool = True) -> AuthContext:
        """Authenticate a request via Bearer token or session cookie (never query params)."""
        cookies = parse_cookies(headers.get("Cookie"))
        raw_sid = cookies.get(self.session_cookie_name)
        auth_header = headers.get("Authorization", "").strip()

        if auth_header:
            # Fail closed when an Authorization header is present but invalid.
            scheme, _, cred = auth_header.partition(" ")
            role = self.verify_token(cred.strip()) if scheme.lower() == "bearer" else None
            if role is None:
                return AuthContext(False, None, self.token_source, False, None, None, None)
            # If a session cookie is also attached, keep CSRF enforcement active.
            if raw_sid:
                rec = self.sessions.get(raw_sid, touch=touch)
                return AuthContext(
                    True,
                    role,
                    "bearer",
                    True,
                    raw_sid,
                    rec.csrf_token if rec else None,
                    rec.expires_at_ms if rec else None,
                )
            return AuthContext(True, role, "bearer", False, None, None, None)

        if raw_sid:
            rec = self.sessions.get(raw_sid, touch=touch)
            if rec is not None:
                return AuthContext(
                    True,
                    rec.role,
                    "session",
                    True,
                    raw_sid,
                    rec.csrf_token,
                    rec.expires_at_ms,
                )

        return AuthContext(False, None, self.token_source, False, None, None, None)
