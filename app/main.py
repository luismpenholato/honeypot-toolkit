from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import logging
import os
import secrets
import socket
import sqlite3
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta
from html import escape
from ipaddress import ip_address
from typing import Any
from urllib.parse import parse_qsl

from flask import Flask, Response, g, jsonify, redirect, render_template, request

try:
    import geoip2.database
    from geoip2.errors import GeoIP2Error
except ImportError:
    geoip2 = None

    class GeoIP2Error(Exception):
        pass


logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(message)s")
logger = logging.getLogger("honeypot")

APP_VERSION = "0.6.0"
PROFILE = os.getenv("DECOY_PROFILE", "wordpress")
PUBLIC_SERVICE_NAME = os.getenv("PUBLIC_SERVICE_NAME", "customer-portal")
MAX_INSPECT_BYTES = int(os.getenv("MAX_INSPECT_BYTES", "65536"))
IDENTITY_SALT = os.getenv("IDENTITY_SALT", "local-development-salt")
TRUST_PROXY = os.getenv("TRUST_PROXY", "false").lower() in {"1", "true", "yes"}
EVENT_DB_PATH = os.getenv("EVENT_DB_PATH", "")
GEOIP_DB = os.getenv("GEOIP_DB", "")
GEOIP_ASN_DB = os.getenv("GEOIP_ASN_DB", "")
ENABLE_REVERSE_DNS = os.getenv("ENABLE_REVERSE_DNS", "false").lower() in {"1", "true", "yes"}
EVENT_RETENTION_DAYS = int(os.getenv("EVENT_RETENTION_DAYS", "30"))
DASHBOARD_TOKEN = os.getenv("DASHBOARD_TOKEN", "")
DASHBOARD_ENABLED = os.getenv("DASHBOARD_ENABLED", "false").lower() in {"1", "true", "yes"}
EXPOSE_VERSION = os.getenv("EXPOSE_VERSION", "false").lower() in {"1", "true", "yes"}
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() in {"1", "true", "yes"}
RATE_LIMIT = int(os.getenv("RATE_LIMIT", "120"))
RATE_WINDOW = int(os.getenv("RATE_WINDOW", "60"))
WEBHOOK_URL = os.getenv("WEBHOOK_URL", "")
ALERT_MIN_RISK = int(os.getenv("ALERT_MIN_RISK", "70"))
MAX_EVENT_READ = 10000

SCANNER_MARKERS = (
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "gobuster",
    "feroxbuster",
    "dirbuster",
    "wpscan",
    "nuclei",
    "zgrab",
    "acunetix",
    "nessus",
)
ATTACK_TYPES = {
    "path_traversal": ("../", "..%2f", "%2e%2e", "/etc/passwd"),
    "sql_injection": ("union select", "select%20", "or 1=1", "sleep(", "benchmark("),
    "xss": ("<script", "%3cscript", "javascript:"),
    "command_injection": ("cmd=", "powershell", "base64_decode", "<?php", "jndi:", "${jndi:"),
}

_rate_state: dict[str, deque[float]] = defaultdict(deque)
_rate_lock = threading.Lock()
_db_lock = threading.Lock()
_geo_reader = None
_asn_reader = None
_dns_cache: dict[str, str | None] = {}


def _json_log(event: dict[str, Any]) -> None:
    line = json.dumps(event, ensure_ascii=False, sort_keys=True)
    logger.warning(line)
    if EVENT_DB_PATH:
        try:
            directory = os.path.dirname(EVENT_DB_PATH)
            if directory:
                os.makedirs(directory, exist_ok=True)
            with _db_lock, sqlite3.connect(EVENT_DB_PATH) as db:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, timestamp TEXT, event TEXT, risk INTEGER, payload TEXT)"
                )
                cursor = db.execute(
                    "INSERT INTO events(timestamp, event, risk, payload) VALUES (?, ?, ?, ?)",
                    (event.get("timestamp"), event.get("event"), event.get("risk_score", 0), line),
                )
                if EVENT_RETENTION_DAYS > 0 and cursor.lastrowid and cursor.lastrowid % 100 == 0:
                    cutoff = (datetime.now(UTC) - timedelta(days=EVENT_RETENTION_DAYS)).isoformat()
                    db.execute("DELETE FROM events WHERE timestamp < ?", (cutoff,))
                db.commit()
        except (OSError, sqlite3.Error) as error:
            logger.error(json.dumps({"event": "event_store_error", "error": type(error).__name__}))
    if (
        WEBHOOK_URL
        and event.get("event") != "request_completed"
        and event.get("risk_score", 0) >= ALERT_MIN_RISK
    ):
        threading.Thread(target=_send_alert, args=(event,), daemon=True).start()


def _send_alert(event: dict[str, Any]) -> None:
    try:
        body = json.dumps({"source": "honeypot-toolkit", "event": event}).encode("utf-8")
        request_data = urllib.request.Request(
            WEBHOOK_URL, data=body, headers={"Content-Type": "application/json"}, method="POST"
        )
        with urllib.request.urlopen(request_data, timeout=3):
            pass
    except (OSError, TimeoutError, urllib.error.URLError, ValueError) as error:
        logger.error(json.dumps({"event": "alert_delivery_error", "error": type(error).__name__}))


def _hash_identity(value: str) -> str:
    normalized = value.strip().lower().encode("utf-8", errors="ignore")
    return hashlib.sha256(IDENTITY_SALT.encode() + b":" + normalized).hexdigest()[:16]


def _client_ip() -> str:
    return request.remote_addr or "unknown"


def _observed_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if TRUST_PROXY and forwarded:
        return forwarded.split(",", 1)[0].strip() or _client_ip()
    return _client_ip()


def _geo_info(ip: str) -> dict[str, Any] | None:
    global _geo_reader, _asn_reader
    try:
        parsed_ip = ip_address(ip)
    except ValueError:
        return None
    if parsed_ip.is_private or parsed_ip.is_loopback or parsed_ip.is_reserved or not geoip2:
        return None
    result: dict[str, Any] = {}
    try:
        if GEOIP_DB and _geo_reader is None:
            _geo_reader = geoip2.database.Reader(GEOIP_DB)
        if _geo_reader:
            city = _geo_reader.city(ip)
            result.update(
                {
                    "country": city.country.iso_code,
                    "country_name": city.country.name,
                    "region": city.subdivisions.most_specific.name,
                    "city": city.city.name,
                    "latitude": city.location.latitude,
                    "longitude": city.location.longitude,
                }
            )
        if GEOIP_ASN_DB:
            if _asn_reader is None:
                _asn_reader = geoip2.database.Reader(GEOIP_ASN_DB)
            asn = _asn_reader.asn(ip)
            result.update(
                {
                    "asn": asn.autonomous_system_number,
                    "organization": asn.autonomous_system_organization,
                }
            )
        if ENABLE_REVERSE_DNS:
            if ip not in _dns_cache:
                try:
                    _dns_cache[ip] = socket.gethostbyaddr(ip)[0]
                except (TimeoutError, OSError):
                    _dns_cache[ip] = None
            if _dns_cache[ip]:
                result["reverse_dns"] = _dns_cache[ip]
        return result or None
    except (GeoIP2Error, OSError, ValueError, AttributeError):
        return None


def _body_metadata() -> tuple[int, str | None]:
    body = request.get_data(cache=True)[:MAX_INSPECT_BYTES]
    if not body:
        return 0, None
    return len(body), hashlib.sha256(body).hexdigest()


def _signals(body_text: str = "") -> list[str]:
    haystack = " ".join(
        [
            request.path,
            request.query_string.decode("utf-8", errors="ignore"),
            request.headers.get("User-Agent", ""),
            body_text[:MAX_INSPECT_BYTES],
        ]
    ).lower()
    found: list[str] = []
    if any(marker in haystack for marker in SCANNER_MARKERS):
        found.append("known_scanner")
    if any(marker in haystack for markers in ATTACK_TYPES.values() for marker in markers):
        found.append("attack_pattern")
    return found


def _attack_types(body_text: str = "") -> list[str]:
    haystack = " ".join(
        [
            request.path,
            request.query_string.decode("utf-8", errors="ignore"),
            body_text[:MAX_INSPECT_BYTES],
        ]
    ).lower()
    return [
        name
        for name, markers in ATTACK_TYPES.items()
        if any(marker in haystack for marker in markers)
    ]


def _risk_score(signals: list[str], attack_types: list[str], event: str) -> int:
    score = (
        5 + (25 if "known_scanner" in signals else 0) + (25 if "attack_pattern" in signals else 0)
    )
    score += min(30, len(attack_types) * 15)
    if event in {"wordpress_login_attempt", "wordpress_xmlrpc_probe", "decoy_login_attempt"}:
        score += 15
    return min(score, 100)


def _safe_query_preview() -> dict[str, Any]:
    pairs = parse_qsl(
        request.query_string.decode("utf-8", errors="replace"), keep_blank_values=True
    )
    sensitive = ("pass", "token", "secret", "key", "cookie", "auth", "session")
    return {
        "keys": sorted({key for key, _ in pairs}),
        "values": {
            key: "[REDACTED]" if any(word in key.lower() for word in sensitive) else value[:128]
            for key, value in pairs[:20]
        },
    }


def _header_fingerprint() -> str:
    selected = (
        request.headers.get("User-Agent", ""),
        request.headers.get("Accept", ""),
        request.headers.get("Accept-Language", ""),
        request.headers.get("Accept-Encoding", ""),
        request.headers.get("Sec-CH-UA", ""),
        request.headers.get("Sec-Fetch-Site", ""),
    )
    return hashlib.sha256(("|".join(selected) + "|" + IDENTITY_SALT).encode()).hexdigest()[:20]


def _request_event(event: str, **extra: Any) -> dict[str, Any]:
    body_size, body_sha256 = _body_metadata()
    body_text = request.get_data(cache=True)[:MAX_INSPECT_BYTES].decode("utf-8", errors="ignore")
    signals = _signals(body_text)
    attack_types = _attack_types(body_text)
    return {
        "event": event,
        "profile": PROFILE,
        "request_id": g.get("request_id", request.headers.get("X-Request-ID", str(uuid.uuid4()))),
        "session_hash": g.get("session_hash"),
        "timestamp": datetime.now(UTC).isoformat(),
        "client_ip": _client_ip(),
        "observed_ip": _observed_ip(),
        "forwarded_for": request.headers.get("X-Forwarded-For"),
        "geo": _geo_info(_observed_ip()),
        "method": request.method,
        "path": request.path,
        "query": _safe_query_preview(),
        "user_agent": request.headers.get("User-Agent", ""),
        "referer": request.headers.get("Referer"),
        "accept_language": request.headers.get("Accept-Language"),
        "accept": request.headers.get("Accept"),
        "sec_ch_ua": request.headers.get("Sec-CH-UA"),
        "sec_fetch_site": request.headers.get("Sec-Fetch-Site"),
        "cookies_present": bool(request.headers.get("Cookie")),
        "authorization_present": bool(request.headers.get("Authorization")),
        "header_fingerprint": _header_fingerprint(),
        "content_type": request.content_type,
        "body_size": body_size,
        "body_sha256": body_sha256,
        "signals": signals,
        "attack_types": attack_types,
        "risk_score": 0
        if event == "request_completed"
        else _risk_score(signals, attack_types, event),
        **extra,
    }


def _log_request(event: str = "http_request", **extra: Any) -> None:
    _json_log(_request_event(event, **extra))


def _wordpress_login_page(error: bool = False) -> str:
    message = (
        '<p id="login_error" class="message">Erro: nome de usuário ou senha incorretos.</p>'
        if error
        else ""
    )
    return f"""<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><title>Entrar ‹ WordPress</title><style>body{{font-family:system-ui;background:#f0f0f1;display:grid;place-items:center;min-height:100vh}}main{{background:#fff;padding:28px;width:320px;box-shadow:0 1px 4px #9995}}input{{box-sizing:border-box;width:100%;padding:9px;margin:5px 0 14px}}button{{padding:9px 14px;background:#2271b1;color:white;border:0;border-radius:3px}}</style></head><body><main><h1>WordPress</h1>{message}<form method="post" action="/wp-login.php"><label>Nome de usuário ou endereço de e-mail</label><input name="log" autocomplete="username"><label>Senha</label><input type="password" name="pwd" autocomplete="current-password"><label><input type="checkbox" name="rememberme"> Lembrar-me</label><button type="submit">Acessar</button></form><p><a href="/wp-login.php?action=lostpassword">Perdeu a senha?</a></p></main></body></html>"""


def _decoy_page(title: str, action: str) -> str:
    return f"""<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><title>{escape(title)}</title><style>body{{font-family:system-ui;background:#f4f6f8;display:grid;place-items:center;min-height:100vh}}main{{background:white;padding:28px;width:360px;box-shadow:0 2px 8px #0002}}input{{width:100%;box-sizing:border-box;padding:10px;margin:6px 0 14px}}button{{padding:10px 18px}}</style></head><body><main><h1>{escape(title)}</h1><form method="post" action="{escape(action)}"><label>Usuário</label><input name="username"><label>Senha</label><input name="password" type="password"><button>Entrar</button></form></main></body></html>"""


def _dashboard_allowed() -> bool:
    supplied = request.headers.get("X-Dashboard-Token", "") or request.args.get("token", "")
    return (
        DASHBOARD_ENABLED
        and bool(DASHBOARD_TOKEN)
        and hmac.compare_digest(supplied, DASHBOARD_TOKEN)
    )


def _read_events(limit: int = 100) -> list[dict[str, Any]]:
    if not EVENT_DB_PATH or not os.path.exists(EVENT_DB_PATH):
        return []
    with _db_lock, sqlite3.connect(EVENT_DB_PATH) as db:
        rows = db.execute(
            "SELECT payload FROM events WHERE event != 'request_completed' ORDER BY id DESC LIMIT ?",
            (min(max(limit, 0), MAX_EVENT_READ),),
        ).fetchall()
    return [json.loads(row[0]) for row in rows]


def _event_matches(
    event: dict[str, Any],
    query: str = "",
    ip: str = "",
    attack: str = "",
    method: str = "",
    min_risk: int = 0,
) -> bool:
    if ip and event.get("observed_ip") != ip:
        return False
    if attack and attack not in event.get("attack_types", []):
        return False
    if method and event.get("method") != method:
        return False
    if int(event.get("risk_score") or 0) < min_risk:
        return False
    if not query:
        return True
    searchable = " ".join(
        str(event.get(field, ""))
        for field in (
            "event",
            "path",
            "observed_ip",
            "client_ip",
            "user_agent",
            "referer",
            "header_fingerprint",
            "signals",
            "attack_types",
            "query",
        )
    ).lower()
    return query.lower() in searchable


def _query_events(
    page: int = 1,
    page_size: int = 25,
    query: str = "",
    ip: str = "",
    attack: str = "",
    method: str = "",
    min_risk: int = 0,
) -> dict[str, Any]:
    all_events = _read_events(MAX_EVENT_READ)
    filtered = [
        event
        for event in all_events
        if _event_matches(
            event, query=query, ip=ip, attack=attack, method=method, min_risk=min_risk
        )
    ]
    total = len(filtered)
    pages = max(1, (total + page_size - 1) // page_size)
    page = min(max(page, 1), pages)
    start = (page - 1) * page_size
    return {
        "events": filtered[start : start + page_size],
        "page": page,
        "page_size": page_size,
        "total": total,
        "pages": pages,
        "query": query,
        "ip": ip,
        "attack": attack,
        "method": method,
        "min_risk": min_risk,
    }


def _filtered_events(
    query: str = "", ip: str = "", attack: str = "", method: str = "", min_risk: int = 0
) -> list[dict[str, Any]]:
    return [
        event
        for event in _read_events(MAX_EVENT_READ)
        if _event_matches(
            event, query=query, ip=ip, attack=attack, method=method, min_risk=min_risk
        )
    ]


def _request_params() -> dict[str, Any]:
    try:
        min_risk = min(max(int(request.args.get("min_risk", "0")), 0), 100)
    except ValueError:
        min_risk = 0
    return {
        "query": request.args.get("q", "")[:120],
        "ip": request.args.get("ip", "")[:64],
        "attack": request.args.get("attack", "")[:64],
        "method": request.args.get("method", "")[:12].upper(),
        "min_risk": min_risk,
    }


def _find_event(request_id: str) -> dict[str, Any] | None:
    return next(
        (event for event in _read_events(MAX_EVENT_READ) if event.get("request_id") == request_id),
        None,
    )


def _actors(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for event in events:
        ip = event.get("observed_ip") or "unknown"
        fingerprint = event.get("header_fingerprint") or "unknown"
        key = (ip, fingerprint)
        actor = grouped.setdefault(
            key,
            {
                "observed_ip": ip,
                "geo": event.get("geo"),
                "header_fingerprint": fingerprint,
                "user_agent": event.get("user_agent") or "—",
                "events": 0,
                "max_risk": 0,
                "attack_types": set(),
                "methods": set(),
                "paths": set(),
                "signals": set(),
                "cookies_seen": False,
                "authorization_seen": False,
                "first_seen": event.get("timestamp"),
                "last_seen": event.get("timestamp"),
            },
        )
        if not actor["geo"] and event.get("geo"):
            actor["geo"] = event["geo"]
        actor["events"] += 1
        actor["max_risk"] = max(actor["max_risk"], int(event.get("risk_score") or 0))
        actor["attack_types"].update(event.get("attack_types", []))
        actor["methods"].add(event.get("method") or "—")
        if event.get("path"):
            actor["paths"].add(event["path"])
        actor["signals"].update(event.get("signals", []))
        actor["cookies_seen"] = actor["cookies_seen"] or bool(event.get("cookies_present"))
        actor["authorization_seen"] = actor["authorization_seen"] or bool(
            event.get("authorization_present")
        )
        timestamp = event.get("timestamp") or ""
        if timestamp and (not actor["first_seen"] or timestamp < actor["first_seen"]):
            actor["first_seen"] = timestamp
        if timestamp and (not actor["last_seen"] or timestamp > actor["last_seen"]):
            actor["last_seen"] = timestamp
    result = []
    for actor in grouped.values():
        for field in ("attack_types", "methods", "paths", "signals"):
            actor[field] = sorted(actor[field])
        result.append(actor)
    return sorted(result, key=lambda item: (item["max_risk"], item["events"]), reverse=True)[:100]


def _summary(events: list[dict[str, Any]]) -> dict[str, Any]:
    attacks: dict[str, int] = defaultdict(int)
    paths: dict[str, int] = defaultdict(int)
    ips: dict[str, int] = defaultdict(int)
    for event in events:
        for attack in event.get("attack_types", []):
            attacks[attack] += 1
        path = event.get("path")
        if path:
            paths[path] += 1
        ip = event.get("observed_ip")
        if ip:
            ips[ip] += 1
    return {
        "total_events": len(events),
        "high_risk_events": sum(1 for event in events if event.get("risk_score", 0) >= 70),
        "unique_ips": len(ips),
        "top_attacks": sorted(attacks.items(), key=lambda item: item[1], reverse=True)[:8],
        "top_paths": sorted(paths.items(), key=lambda item: item[1], reverse=True)[:8],
    }


def create_app() -> Flask:
    app = Flask(__name__)

    @app.before_request
    def prepare_request() -> Response | None:
        if request.path == "/healthz":
            return None
        cookie = request.cookies.get("hp_session") or secrets.token_urlsafe(18)
        g.session_cookie = cookie
        g.session_hash = _hash_identity(cookie)
        g.request_id = request.headers.get("X-Request-ID", str(uuid.uuid4()))
        g.started_at = time.perf_counter()
        now = time.monotonic()
        with _rate_lock:
            bucket = _rate_state[_observed_ip()]
            while bucket and now - bucket[0] > RATE_WINDOW:
                bucket.popleft()
            if len(bucket) >= RATE_LIMIT:
                _log_request("rate_limited")
                return jsonify(error="rate limited"), 429
            bucket.append(now)
        return None

    @app.after_request
    def add_headers(response: Response) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if EXPOSE_VERSION:
            response.headers["X-Honeypot-Version"] = APP_VERSION
        if request.path != "/healthz" and not request.cookies.get("hp_session"):
            response.set_cookie(
                "hp_session",
                g.get("session_cookie", secrets.token_urlsafe(18)),
                httponly=True,
                secure=COOKIE_SECURE,
                samesite="Lax",
                max_age=86400,
            )
        if request.path != "/healthz" and g.get("started_at"):
            _log_request(
                "request_completed",
                response_status=response.status_code,
                duration_ms=round((time.perf_counter() - g.started_at) * 1000, 2),
            )
        return response

    @app.get("/healthz")
    def healthz() -> Response:
        payload = {"status": "ok", "service": PUBLIC_SERVICE_NAME}
        if EXPOSE_VERSION:
            payload.update(version=APP_VERSION, profile=PROFILE)
        return jsonify(payload)

    @app.route("/robots.txt", methods=["GET", "HEAD"])
    def robots() -> Response:
        _log_request("robots_requested")
        return Response(
            """User-agent: *
Disallow: /wp-admin/
Disallow: /wp-login.php
Disallow: /xmlrpc.php
Disallow: /cpanel/
Disallow: /phpmyadmin/
Disallow: /backup/
Disallow: /private/
Disallow: /.env
Disallow: /admin-old/
""",
            mimetype="text/plain",
        )

    @app.route("/wp-login.php", methods=["GET", "POST"])
    def wp_login() -> Response:
        if request.method == "POST":
            username = request.form.get("log", "")
            _log_request(
                "wordpress_login_attempt",
                username_hash=_hash_identity(username) if username else None,
                username_length=len(username),
                password_supplied=bool(request.form.get("pwd")),
                form_fields=sorted(request.form.keys()),
            )
            return Response(_wordpress_login_page(error=True), mimetype="text/html")
        _log_request("wordpress_login_page")
        return Response(_wordpress_login_page(), mimetype="text/html")

    @app.get("/wp-admin/")
    def wp_admin() -> Response:
        _log_request("wordpress_admin_probe")
        return redirect("/wp-login.php?redirect_to=%2Fwp-admin%2F")

    @app.route("/xmlrpc.php", methods=["GET", "POST"])
    def xmlrpc() -> Response:
        _log_request("wordpress_xmlrpc_probe")
        return Response(
            '<?xml version="1.0"?><methodResponse><fault><value><string>Bad Request</string></value></fault></methodResponse>',
            status=403,
            mimetype="application/xml",
        )

    @app.route("/cpanel/", methods=["GET", "POST"])
    @app.route("/phpmyadmin/", methods=["GET", "POST"])
    @app.route("/admin/", methods=["GET", "POST"])
    def generic_decoy() -> Response:
        title = {"/cpanel/": "cPanel", "/phpmyadmin/": "phpMyAdmin", "/admin/": "Admin Portal"}.get(
            request.path, "Admin Portal"
        )
        _log_request(
            "decoy_login_attempt" if request.method == "POST" else "decoy_page_probe", decoy=title
        )
        return Response(_decoy_page(title, request.path), mimetype="text/html")

    @app.route("/favicon.ico", methods=["GET", "HEAD"])
    def favicon() -> Response:
        _log_request("favicon_requested")
        return Response(status=204)

    @app.get("/dashboard")
    def dashboard() -> Response:
        if not _dashboard_allowed():
            return jsonify(error="not found"), 404
        events = _read_events(MAX_EVENT_READ)
        summary = _summary(events)
        response = Response(
            render_template(
                "dashboard.html",
                summary=summary,
                event_data=_query_events(page=1, page_size=25),
                actors=_actors(events),
            ),
            mimetype="text/html",
        )
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/events")
    def events() -> Response:
        if not _dashboard_allowed():
            return jsonify(error="not found"), 404
        try:
            page = int(request.args.get("page", "1"))
            page_size = min(max(int(request.args.get("page_size", "25")), 10), 100)
        except ValueError:
            return jsonify(error="invalid pagination"), 400
        response = jsonify(_query_events(page=page, page_size=page_size, **_request_params()))
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/events/<request_id>")
    def event_detail(request_id: str) -> Response:
        if not _dashboard_allowed():
            return jsonify(error="not found"), 404
        event = _find_event(request_id)
        if not event:
            return jsonify(error="event not found"), 404
        response = jsonify(event=event)
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/timeline")
    def timeline() -> Response:
        if not _dashboard_allowed():
            return jsonify(error="not found"), 404
        ip = request.args.get("ip", "")[:64]
        fingerprint = request.args.get("fingerprint", "")[:64]
        events = [
            event
            for event in _read_events(MAX_EVENT_READ)
            if (not ip or event.get("observed_ip") == ip)
            and (not fingerprint or event.get("header_fingerprint") == fingerprint)
        ]
        response = jsonify(
            observed_ip=ip,
            header_fingerprint=fingerprint,
            total=len(events),
            events=sorted(events, key=lambda event: event.get("timestamp", "")),
        )
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/export/events")
    def export_events() -> Response:
        if not _dashboard_allowed():
            return jsonify(error="not found"), 404
        events = _filtered_events(**_request_params())
        export_format = request.args.get("format", "json").lower()
        if export_format == "csv":
            output = io.StringIO()
            fields = (
                "timestamp",
                "request_id",
                "observed_ip",
                "event",
                "method",
                "path",
                "risk_score",
                "attack_types",
                "signals",
                "user_agent",
                "header_fingerprint",
                "body_size",
                "body_sha256",
            )
            writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for event in events:
                row = dict(event)
                row["attack_types"] = ",".join(event.get("attack_types", []))
                row["signals"] = ",".join(event.get("signals", []))
                writer.writerow(row)
            response = Response(output.getvalue(), mimetype="text/csv")
            response.headers["Content-Disposition"] = "attachment; filename=honeypot-events.csv"
        else:
            response = Response(
                json.dumps({"total": len(events), "events": events}, ensure_ascii=False),
                mimetype="application/json",
            )
            response.headers["Content-Disposition"] = "attachment; filename=honeypot-events.json"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/actors")
    def actors() -> Response:
        if not _dashboard_allowed():
            return jsonify(error="not found"), 404
        response = jsonify(actors=_actors(_read_events(MAX_EVENT_READ)))
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/summary")
    def summary() -> Response:
        if not _dashboard_allowed():
            return jsonify(error="not found"), 404
        response = jsonify(_summary(_read_events(MAX_EVENT_READ)))
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.route(
        "/",
        defaults={"path": ""},
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    )
    @app.route("/<path:path>", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
    def catch_all(path: str) -> Response:
        _log_request("http_request")
        return jsonify(error="Not found"), 404

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "8080")))
