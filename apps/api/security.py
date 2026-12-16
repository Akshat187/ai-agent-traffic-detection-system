"""
Security Helpers for Origin Policy Validation, Webhook SSRF Prevention, and Runtime Config.

Centralizes:
- Non-wildcard site origin validation (rejects bare '*', empty origins, invalid schemes)
- Webhook URL validation and SSRF protection (HTTPS required by default, blocks loopback/
  private/link-local/multicast/reserved/CGNAT/IPv4-mapped IPv6 targets, disables redirects
  and proxy env smuggling, pins DNS-resolved IP with TLS SNI, and redacts query secrets in logs)
- Dynamic env/settings resolution for production-safe defaults (ENABLE_DEMO_SEED, DEMO_MODE)
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import socket
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("websense.security")

# Short-TTL cache of active-site allowed_origins policies for the ingest
# middleware (avoids a DB session + full site scan per ingest request).
# Site mutations clear it immediately; TTL bounds cross-worker staleness.
INGEST_ORIGIN_CACHE_TTL_SEC = 5.0
_ingest_origin_cache = {"expires_at": 0.0, "policies": None}
_ingest_origin_cache_lock = threading.Lock()


def clear_ingest_origin_cache() -> None:
    with _ingest_origin_cache_lock:
        _ingest_origin_cache["policies"] = None
        _ingest_origin_cache["expires_at"] = 0.0


def cached_site_origin_policies(loader):
    """Return cached policies, calling loader() on miss/expiry.

    Loader exceptions propagate (caller fails closed) and are not cached.
    """
    now = time.monotonic()
    with _ingest_origin_cache_lock:
        if (_ingest_origin_cache["policies"] is not None
                and now < _ingest_origin_cache["expires_at"]):
            return _ingest_origin_cache["policies"]
    policies = loader()
    with _ingest_origin_cache_lock:
        _ingest_origin_cache["policies"] = policies
        _ingest_origin_cache["expires_at"] = (
            time.monotonic() + INGEST_ORIGIN_CACHE_TTL_SEC)
    return policies

_ALLOWED_ORIGIN_SCHEMES = frozenset({"http", "https", "chrome-extension"})
_BLOCKED_INTERNAL_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
)


class WebhookValidationError(ValueError):
    """Raised when a configured webhook URL fails scheme, hostname, or SSRF IP checks."""


@dataclass(frozen=True)
class ValidatedWebhookTarget:
    normalized_url: str
    redacted_url: str
    scheme: str
    hostname: str
    port: int
    path_and_query: str
    host_header: str
    resolved_ips: Tuple[str, ...]


def resolve_bool_setting(env_name: str, fallback_val: bool = False) -> bool:
    """Reads an overrideable boolean flag from os.environ first, falling back to Settings."""
    raw = os.getenv(env_name)
    if raw is not None:
        return raw.strip().lower() in ("true", "1", "yes", "on")
    return bool(fallback_val)


def resolve_default_site_allowed_origins(configured_origins: str = "", public_base_url: str = "") -> str:
    """
    Resolves allowed_origins for DEFAULT_SITE_ID without defaulting to wildcard '*'.
    Precedence: explicit DEFAULT_SITE_ALLOWED_ORIGINS env -> explicit PUBLIC_BASE_URL env ->
    configured non-default origins -> settings PUBLIC_BASE_URL -> local development origin list.
    """
    env_origins = os.getenv("DEFAULT_SITE_ALLOWED_ORIGINS", "").strip()
    if env_origins:
        return env_origins
    env_pub = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if env_pub:
        return env_pub
    if configured_origins and configured_origins.strip() and configured_origins.strip() != "*":
        return configured_origins.strip()
    if public_base_url and public_base_url.strip():
        return public_base_url.strip().rstrip("/")
    return "http://localhost:8000,http://127.0.0.1:8000"


def validate_allowed_origins(raw: Optional[str], *, allow_wildcard: bool = False) -> str:
    """
    Validates comma-separated allowed_origins policies for customer sites.
    Rejects empty policies and bare '*' wildcards unless allow_wildcard=True.
    Permits explicit http(s)://host[:port], chrome-extension://<id>, or '*.domain.tld'.
    """
    if raw is None:
        raise ValueError("allowed_origins is required; specify explicit origins like https://example.com.")

    tokens = [tok.strip().rstrip("/") for tok in raw.split(",") if tok.strip()]
    if not tokens:
        raise ValueError("allowed_origins cannot be empty; specify explicit origins like https://example.com.")

    normalized: List[str] = []
    for tok in tokens:
        if any(ch.isspace() for ch in tok):
            raise ValueError(f"Invalid whitespace inside allowed origin: {tok!r}")
        if tok == "*":
            if not allow_wildcard:
                raise ValueError(
                    "Wildcard '*' is not allowed for allowed_origins. "
                    "Specify explicit origins such as https://example.com or *.example.com."
                )
            normalized.append("*")
            continue

        if tok.startswith("*."):
            domain_part = tok[2:]
            if not domain_part or "*" in domain_part or "/" in domain_part or "." not in domain_part:
                raise ValueError(f"Invalid wildcard subdomain origin pattern: {tok!r}")
            normalized.append(tok.lower())
            continue

        parsed = urlparse(tok)
        scheme = (parsed.scheme or "").lower()
        if scheme not in _ALLOWED_ORIGIN_SCHEMES:
            raise ValueError(
                f"Unsupported scheme in allowed origin {tok!r}. Use https://, http://, or chrome-extension://."
            )
        if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
            raise ValueError(
                f"Allowed origin must contain only scheme, host, and optional port (got {tok!r})."
            )
        if not parsed.netloc:
            raise ValueError(f"Missing host in allowed origin: {tok!r}")

        if scheme == "chrome-extension":
            if parsed.netloc.lower() == "*":
                raise ValueError(
                    "Wildcard chrome-extension origins are not allowed; "
                    "specify the exact extension ID."
                )
            normalized.append(f"chrome-extension://{parsed.netloc.lower()}")
        else:
            normalized.append(f"{scheme}://{parsed.netloc.lower()}")

    return ",".join(dict.fromkeys(normalized))


def origin_matches_policy(origin: Optional[str], allowed_origins: Optional[str]) -> bool:
    """Checks whether an Origin/Referer URL matches a site's allowed_origins policy."""
    if not allowed_origins or not allowed_origins.strip():
        return False
    if not origin:
        return False

    parsed_origin = urlparse(origin.strip())
    scheme = (parsed_origin.scheme or "").lower()
    netloc = (parsed_origin.netloc or "").lower()
    if not scheme or not netloc:
        return False

    origin_host = f"{scheme}://{netloc}".rstrip("/")
    hostname = (parsed_origin.hostname or "").lower()

    for raw_allowed in allowed_origins.split(","):
        allowed = raw_allowed.strip().rstrip("/").lower()
        if not allowed:
            continue
        # Legacy bare/extension wildcards fail closed. Startup retires
        # them; they must never match a live origin again.
        if allowed in _WILDCARD_ORIGIN_TOKENS:
            continue
        if allowed == origin_host:
            return True
        if allowed.startswith("*."):
            # Scheme-bound: wildcard subdomains match https origins only,
            # never http or chrome-extension with a matching hostname.
            suffix = allowed[1:]  # e.g. ".example.com"
            if scheme == "https" and hostname and hostname.endswith(suffix) and len(hostname) > len(suffix):
                return True
    return False


_WILDCARD_ORIGIN_TOKENS = frozenset({"*", "chrome-extension://*"})


def origin_policy_tokens(raw: Optional[str]) -> List[str]:
    """Normalised (stripped, lower-cased) tokens of a comma origin policy."""
    if not raw:
        return []
    return [
        tok.strip().rstrip("/").lower()
        for tok in raw.split(",")
        if tok.strip().rstrip("/")
    ]


def has_wildcard_origin_token(raw: Optional[str]) -> bool:
    """True if any token, in any case/position, is a bare/extension wildcard.

    The matcher above lower-cases tokens, so retirement checks must too:
    ``CHROME-EXTENSION://*`` and ``chrome-extension://*,https://x`` are live
    wildcards even though neither equals the old exact default string.
    """
    return any(tok in _WILDCARD_ORIGIN_TOKENS for tok in origin_policy_tokens(raw))


def strip_wildcard_origin_tokens(raw: Optional[str]) -> str:
    """Origin policy with bare/extension wildcard tokens removed."""
    kept = [
        tok for tok in origin_policy_tokens(raw)
        if tok not in _WILDCARD_ORIGIN_TOKENS
    ]
    return ",".join(dict.fromkeys(kept))


def ownership_dns_name(website_origin: Optional[str]) -> Optional[str]:
    """DNS TXT name used to prove control of a website origin's host."""
    if not website_origin:
        return None
    host = (urlparse(website_origin).hostname or "").strip().lower().rstrip(".")
    if not host or host in {"localhost", "127.0.0.1", "::1"}:
        return None
    return f"_sentineltrace.{host}"


def ownership_txt_value(raw_token: str) -> str:
    return f"sentineltrace-site-verification={raw_token}"


def lookup_dns_txt_records(name: str, *, timeout: float = 5.0) -> List[str]:
    """TXT records via a fixed DNS-over-HTTPS resolver.

    The destination is fixed (Cloudflare DoH); only the validated record
    name varies, so this cannot be aimed at internal services. Any error
    returns no records and verification fails closed.
    """
    if not re.fullmatch(r"[a-z0-9_.-]{1,253}", name or ""):
        return []
    try:
        with httpx.Client(follow_redirects=False, timeout=timeout, trust_env=False) as client:
            resp = client.get(
                "https://cloudflare-dns.com/dns-query",
                params={"name": name, "type": "TXT"},
                headers={"Accept": "application/dns-json"},
            )
        if resp.status_code != 200:
            return []
        payload = resp.json()
    except Exception:
        return []
    records: List[str] = []
    for answer in payload.get("Answer") or []:
        if int(answer.get("type") or 0) != 16:
            continue
        data = str(answer.get("data") or "").strip()
        # DoH returns quoted, possibly chunked, TXT strings.
        chunks = re.findall(r'"([^"]*)"', data)
        records.append("".join(chunks) if chunks else data.strip('"'))
    return records


def verify_site_ownership_dns(
    website_origin: Optional[str], token_hash: Optional[str]
) -> bool:
    """True only if the site's DNS TXT record carries the issued token."""
    if not token_hash:
        return False
    name = ownership_dns_name(website_origin)
    if not name:
        return False
    prefix = "sentineltrace-site-verification="
    for record in lookup_dns_txt_records(name):
        value = record.strip()
        if not value.startswith(prefix):
            continue
        candidate = value[len(prefix):].strip()
        candidate_hash = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
        if hmac.compare_digest(candidate_hash, token_hash):
            return True
    return False



OWNERSHIP_FILE_PATH = "/.well-known/sentineltrace-verification.txt"
OWNERSHIP_META_NAME = "sentineltrace-site-verification"


def ownership_file_url(website_origin):
    """HTTPS file-proof URL, for subdomain sites without DNS control."""
    if not website_origin:
        return None
    parsed = urlparse(website_origin)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if parsed.scheme != "https" or not host or host in {"localhost", "127.0.0.1", "::1"}:
        return None
    return f"https://{host}{OWNERSHIP_FILE_PATH}"


def ownership_meta_tag(raw_token):
    return f'<meta name="{OWNERSHIP_META_NAME}" content="{raw_token}">'


def _public_ips_via_doh(host, *, timeout=5.0):
    """Global A/AAAA addresses for host from a fixed DoH resolver.

    Platform-internal resolvers (e.g. Railway) can answer a public
    *.up.railway.app host with a private/CGNAT address, which made the
    SSRF guard reject every Railway-to-Railway ownership check. The
    public DNS answer is authoritative for reachability; callers pin
    the connection to one of these IPs, so a rebinding local answer
    cannot redirect the fetch to an internal service.
    """
    if not re.fullmatch(r"[a-z0-9_.-]{1,253}", host or ""):
        return []
    ips = []
    # Two fixed resolvers: some networks block one DoH endpoint, and one
    # failed query must not discard answers already collected.
    for resolver in ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"):
        for qtype, rtype in (("A", 1), ("AAAA", 28)):
            try:
                with httpx.Client(follow_redirects=False, timeout=timeout, trust_env=False) as client:
                    resp = client.get(
                        resolver,
                        params={"name": host, "type": qtype},
                        headers={"Accept": "application/dns-json"},
                    )
                if resp.status_code != 200:
                    continue
                answers = resp.json().get("Answer") or []
            except Exception as exc:
                logger.warning(
                    "ownership_https_doh_failed host=%s resolver=%s err=%s",
                    host, urlparse(resolver).hostname, type(exc).__name__)
                continue
            for answer in answers:
                if int(answer.get("type") or 0) != rtype:
                    continue
                try:
                    ip = ipaddress.ip_address(str(answer.get("data") or "").strip())
                except ValueError:
                    continue
                if ip.is_global and str(ip) not in ips:
                    ips.append(str(ip))
        if ips:
            break
    return ips


def _public_ips_local(host):
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except Exception:
        return []
    ips = []
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except Exception:
            return []
        if not ip.is_global:
            return []
        if str(ip) not in ips:
            ips.append(str(ip))
    return ips


def _stream_ownership_text(fetch_url, host, *, timeout, max_bytes, pinned):
    headers = {"User-Agent": "SentinelTrace-Ownership-Check"}
    extensions = {}
    if pinned:
        headers["Host"] = host
        extensions = {"sni_hostname": host}
    # verify=True (httpx default): the peer must present a CA-valid
    # certificate for `host` (via SNI when pinned, via the URL host
    # otherwise) before any HTTP request is sent.
    with httpx.Client(follow_redirects=False, timeout=timeout, trust_env=False) as client:
        with client.stream("GET", fetch_url, headers=headers, extensions=extensions) as resp:
            if resp.status_code != 200:
                logger.warning(
                    "ownership_https_http host=%s status=%d pinned=%s",
                    host, resp.status_code, pinned)
                return None
            chunks, total = [], 0
            for chunk in resp.iter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    logger.warning("ownership_https_oversize host=%s", host)
                    return None
                chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", "ignore")


def _fetch_ownership_text(url, *, timeout=5.0, max_bytes=65536):
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not host:
        return None
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    # Strategy 1: pin to a publicly-resolved IP (DoH first, local
    # resolver as fallback); never connect to a private/CGNAT answer.
    ips = _public_ips_via_doh(host, timeout=timeout) or _public_ips_local(host)
    if not ips:
        logger.warning("ownership_https_no_public_ip host=%s", host)
    for ip in ips:
        formatted = f"[{ip}]" if ":" in ip else ip
        try:
            text = _stream_ownership_text(
                f"https://{formatted}{path}", host,
                timeout=timeout, max_bytes=max_bytes, pinned=True)
        except Exception as exc:
            logger.warning(
                "ownership_https_fetch_failed host=%s pinned=True err=%s",
                host, type(exc).__name__)
            continue
        if text is not None:
            return text
    # Strategy 2: plain hostname fetch through the platform resolver.
    # Railway-to-Railway traffic can fail when pinned to the public edge
    # IP (hairpin) or when DoH endpoints are blocked, while ordinary
    # hostname egress works. This stays safe against SSRF/rebinding: the
    # host must be a public FQDN (never an IP literal), redirects are
    # off, the body is capped, and TLS certificate verification for
    # `host` must pass before the GET is sent, so an internal service
    # cannot answer in its place. The token match remains the proof.
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    if "." not in host or host in {"localhost"} or host.endswith((".local", ".internal")):
        return None
    try:
        return _stream_ownership_text(
            f"https://{host}{path}", host,
            timeout=timeout, max_bytes=max_bytes, pinned=False)
    except Exception as exc:
        logger.warning(
            "ownership_https_fetch_failed host=%s pinned=False err=%s",
            host, type(exc).__name__)
        return None


def _token_matches(candidate, token_hash):
    candidate = (candidate or "").strip().strip('"').strip("'")
    if not candidate:
        return False
    digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
    return hmac.compare_digest(digest, token_hash)


def verify_site_ownership_https_detailed(website_origin, token_hash):
    """(verified, reason) for file/meta proof; reason never carries the token.

    Reasons: verified_file, verified_meta, token_mismatch (proof was
    fetched but did not match — e.g. the token was rotated after the
    file/meta was published), proof_unreachable (neither proof could be
    fetched), invalid_origin.
    """
    if not token_hash:
        return False, "invalid_origin"
    file_url = ownership_file_url(website_origin)
    if not file_url:
        return False, "invalid_origin"
    prefix = "sentineltrace-site-verification="
    fetched = False
    text = _fetch_ownership_text(file_url)
    if text is not None:
        fetched = True
        for line in text.splitlines():
            value = line.strip()
            if value.startswith(prefix):
                value = value[len(prefix):]
            if _token_matches(value, token_hash):
                return True, "verified_file"
    host = urlparse(website_origin).hostname
    home = _fetch_ownership_text(f"https://{host}/")
    if home is not None:
        fetched = True
        for tag in re.findall(r"<meta\b[^>]*>", home, flags=re.I):
            if OWNERSHIP_META_NAME not in tag:
                continue
            m = re.search(r'content\s*=\s*"([^"]+)"', tag, flags=re.I) or re.search(
                r"content\s*=\s*'([^']+)'", tag, flags=re.I)
            if m and _token_matches(m.group(1), token_hash):
                return True, "verified_meta"
    return False, "token_mismatch" if fetched else "proof_unreachable"


def verify_site_ownership_https(website_origin, token_hash):
    """File or meta-tag proof over HTTPS (subdomain-friendly).

    Accepts `sentineltrace-site-verification=<token>` (or bare token) in
    /.well-known/sentineltrace-verification.txt, or a homepage meta tag
    named sentineltrace-site-verification with the token as content.
    Fails closed on non-HTTPS, non-public hosts, redirects, oversize.
    """
    return verify_site_ownership_https_detailed(website_origin, token_hash)[0]


def sanitize_extension_origin_policy(raw: Optional[str]) -> str:
    """Extension policy with wildcard tokens removed (exact IDs preserved)."""
    kept = [
        tok for tok in origin_policy_tokens(raw)
        if tok not in _WILDCARD_ORIGIN_TOKENS
    ]
    return ",".join(dict.fromkeys(kept))


_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
_BRACKETED_IPV6_RE = re.compile(r"^\[([0-9a-fA-F:]+)\](?::([0-9]+))?$")
_LOCAL_LINK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "testserver"})


def _validate_port(raw_port: Optional[str]) -> Optional[str]:
    if raw_port is None:
        return ""
    if not raw_port.isdigit() or (len(raw_port) > 1 and raw_port[0] == "0"):
        return None
    port = int(raw_port)
    if not 1 <= port <= 65535:
        return None
    return f":{port}"


def validate_host_header_value(raw: Optional[str]) -> Optional[str]:
    """Strict ``host[:port]`` validation for link-building.

    Rejects userinfo (``@``), path/query/fragment, whitespace/controls,
    percent-encoding, wildcards, underscores, empty/oversized labels,
    leading/trailing dots or hyphens, malformed IPv4, unbracketed IPv6,
    and port anomalies (empty, signed, non-numeric, 0, >65535, repeated).
    Returns the normalised (lower-cased) host[:port] or ``None``.
    """
    if not raw or raw != raw.strip():
        return None
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return None
    if any(ch in raw for ch in "/\\?#@%*_!~'\"<>(){}|&;=+$`^,"):
        return None
    if not raw.isascii():
        return None

    if raw.startswith("["):
        match = _BRACKETED_IPV6_RE.match(raw)
        if not match:
            return None
        try:
            addr = ipaddress.IPv6Address(match.group(1))
        except ValueError:
            return None
        port = _validate_port(match.group(2))
        if port is None:
            return None
        return f"[{addr.compressed}]{port}"
    if "[" in raw or "]" in raw:
        return None

    parts = raw.split(":")
    if len(parts) > 2:
        return None
    host = parts[0].lower()
    port = _validate_port(parts[1] if len(parts) == 2 else None)
    if port is None or not host or len(host) > 253 or host.endswith("."):
        return None
    labels = host.split(".")
    if any(not 1 <= len(label) <= 63 or not _HOST_LABEL_RE.match(label)
           for label in labels):
        return None
    if all(label.isdigit() for label in labels):
        # Numeric hosts must be a well-formed dotted quad (rejects 127.1,
        # 999.1.1.1 and leading-zero forms browsers may parse differently).
        if len(labels) != 4 or any(
            int(label) > 255 or (len(label) > 1 and label[0] == "0")
            for label in labels
        ):
            return None
    return f"{host}{port}"


def _rightmost_header_token(raw: Optional[str]) -> Optional[str]:
    """Rightmost comma entry: the one appended by the nearest trusted proxy.

    Client-supplied entries sit to the left when a proxy appends, so the
    leftmost entry is attacker-controlled (same model as the XFF fix).
    """
    if raw is None:
        return None
    return raw.split(",")[-1].strip()


def resolve_public_origin(
    request: Any,
    *,
    public_base_url: str = "",
    trust_proxy_headers: bool = False,
) -> Optional[str]:
    """Canonical origin for reset/invite/embed links, or ``None`` if unsafe.

    Precedence: ``PUBLIC_BASE_URL`` (operator-configured, always wins) ->
    validated rightmost ``X-Forwarded-Host``/``Proto`` (only under
    ``TRUST_PROXY_HEADERS``) -> local/test Host only. Any forwarded-host or
    proto anomaly returns ``None`` rather than falling back, so callers
    fail closed instead of minting an attacker-host link.

    Proxy assumption: enabling ``TRUST_PROXY_HEADERS`` requires a proxy
    that overwrites or appends to ``X-Forwarded-*`` (so the rightmost
    entry is the proxy's own) and an app port not directly reachable by
    clients. A pass-through proxy that forwards client-supplied headers
    unchanged does not satisfy this; set ``PUBLIC_BASE_URL`` instead.
    """
    if public_base_url and public_base_url.strip():
        return public_base_url.strip().rstrip("/")
    if request is None:
        return None

    if trust_proxy_headers:
        fwd_host_raw = request.headers.get("x-forwarded-host")
        if fwd_host_raw and fwd_host_raw.strip():
            host = validate_host_header_value(
                _rightmost_header_token(fwd_host_raw))
            if host is None:
                return None
            fwd_proto_raw = request.headers.get("x-forwarded-proto")
            if fwd_proto_raw and fwd_proto_raw.strip():
                proto = (_rightmost_header_token(fwd_proto_raw) or "").lower()
            else:
                proto = (request.url.scheme or "https").lower()
            if proto not in ("http", "https"):
                return None
            return f"{proto}://{host}"

    # No canonical origin and no trusted forwarded host: only local/test
    # Hosts may mint links; anything else is Host-header poisoning.
    host = validate_host_header_value(
        (request.headers.get("host") or "").strip()
        or (request.url.netloc or "")
    )
    scheme = (request.url.scheme or "").lower()
    if host is None or scheme not in ("http", "https"):
        return None
    hostname = host.rsplit(":", 1)[0].strip("[]") if not host.startswith("[") \
        else host[1:].split("]", 1)[0]
    if hostname not in _LOCAL_LINK_HOSTS:
        return None
    return f"{scheme}://{host}"


def redact_url_for_log(raw_url: str) -> str:
    """Returns scheme://host[:port]/path with credentials, query strings, and fragments stripped."""
    try:
        parsed = urlparse(raw_url)
        host = parsed.hostname or "<invalid>"
        if ":" in host:
            host = f"[{host}]"
        port = f":{parsed.port}" if parsed.port else ""
        path = parsed.path or "/"
        suffix = "?<redacted>" if parsed.query else ""
        return f"{parsed.scheme or 'unknown'}://{host}{port}{path}{suffix}"
    except Exception:
        return "<invalid-url>"


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Returns True if IP falls in loopback, private, link-local, metadata, multicast, reserved, or CGNAT space."""
    candidates = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        candidates.append(ip_obj.ipv4_mapped)
    for ip in candidates:
        if (
            ip.is_loopback
            or ip.is_private
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
            or not ip.is_global
        ):
            return True
    return False


def validate_webhook_url(
    raw_url: str,
    *,
    allow_http: bool = False,
    allow_private: bool = False,
    resolve_dns: bool = True,
    require_dns_resolution: bool = True,
) -> ValidatedWebhookTarget:
    """
    Validates a webhook destination URL against SSRF rules.
    Enforces HTTPS (unless allow_http=True), rejects credentials/localhost/internal names,
    and optionally resolves DNS to guarantee all target IPs are globally routable public IPs.
    """
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise WebhookValidationError("Webhook URL cannot be empty.")

    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if scheme not in allowed_schemes:
        req = "HTTPS (or HTTP if explicitly permitted)" if allow_http else "HTTPS"
        raise WebhookValidationError(f"Webhook URL must use {req}.")

    if parsed.username or parsed.password:
        raise WebhookValidationError("Webhook URL must not include embedded credentials.")
    if parsed.fragment:
        raise WebhookValidationError("Webhook URL must not contain a URL fragment.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise WebhookValidationError("Webhook URL is missing a valid hostname.")

    port = parsed.port or (443 if scheme == "https" else 80)

    if not allow_private:
        if (
            hostname in _BLOCKED_INTERNAL_HOSTNAMES
            or hostname.endswith((".localhost", ".local", ".internal", ".arpa"))
        ):
            raise WebhookValidationError("Webhook host cannot target localhost or internal network domains.")

        # Direct IP literal check before DNS lookup
        try:
            literal_ip = ipaddress.ip_address(hostname)
        except ValueError:
            if "." not in hostname:
                raise WebhookValidationError("Webhook host must be a fully qualified public domain name.")
            resolved_ips = ()
        else:
            if _is_disallowed_ip(literal_ip):
                raise WebhookValidationError(
                    f"Webhook destination IP {literal_ip} is in a restricted/private range."
                )
            resolved_ips = (str(literal_ip),)
    else:
        resolved_ips = ()

    if resolve_dns and not resolved_ips:
        try:
            infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            if require_dns_resolution:
                raise WebhookValidationError(f"Could not resolve webhook host '{hostname}': {exc}") from exc
            infos = []

        ips: List[str] = []
        for _family, _socktype, _proto, _canon, sockaddr in infos:
            addr_str = sockaddr[0]
            try:
                ip_obj = ipaddress.ip_address(addr_str)
            except ValueError as exc:
                raise WebhookValidationError(f"Invalid resolved address for webhook host '{hostname}'.") from exc
            if not allow_private and _is_disallowed_ip(ip_obj):
                raise WebhookValidationError(
                    f"Webhook host '{hostname}' resolves to a restricted/private IP address."
                )
            if addr_str not in ips:
                ips.append(addr_str)

        if require_dns_resolution and not ips:
            raise WebhookValidationError(f"Webhook host '{hostname}' resolved to no usable IP addresses.")
        resolved_ips = tuple(ips)

    path = parsed.path or "/"
    path_and_query = f"{path}?{parsed.query}" if parsed.query else path
    default_port = 443 if scheme == "https" else 80
    host_header = hostname if port == default_port else f"{hostname}:{port}"
    return ValidatedWebhookTarget(
        normalized_url=cleaned,
        redacted_url=redact_url_for_log(cleaned),
        scheme=scheme,
        hostname=hostname,
        port=port,
        path_and_query=path_and_query,
        host_header=host_header,
        resolved_ips=resolved_ips,
    )


@dataclass(frozen=True)
class WebhookAttemptResult:
    success: bool
    status_code: Optional[int] = None
    retryable: bool = True
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    response_snippet: Optional[str] = None


def deliver_safe_webhook(
    webhook_url: str,
    secret_key: str,
    payload: Dict[str, Any],
    *,
    allow_private: bool = False,
    timeout: float = 3.0,
    event_id: Optional[str] = None,
    delivery_id: Optional[int] = None,
    attempt: int = 1,
) -> WebhookAttemptResult:
    """
    Re-validates and dispatches an HMAC-SHA256 signed webhook POST without following redirects,
    using the freshly resolved public IP (anti-DNS-rebinding) and TLS SNI verification.
    Returns structured delivery outcome for durable queue retry & history tracking.
    """
    allow_insecure = allow_private or resolve_bool_setting("ALLOW_INSECURE_WEBHOOKS", False)
    allow_priv = allow_private or resolve_bool_setting("ALLOW_PRIVATE_WEBHOOKS", False)
    try:
        target = validate_webhook_url(
            webhook_url,
            allow_http=allow_insecure,
            allow_private=allow_priv,
            resolve_dns=True,
        )
    except WebhookValidationError as exc:
        logger.warning(
            "webhook_blocked_ssrf url=%s reason=%s",
            redact_url_for_log(webhook_url),
            exc,
        )
        return WebhookAttemptResult(
            success=False,
            retryable=False,
            error_code="ssrf_blocked",
            error_message=str(exc)[:300],
        )

    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = hmac.new(secret_key.encode("utf-8"), body, hashlib.sha256).hexdigest()

    connect_ip = target.resolved_ips[0] if target.resolved_ips else target.hostname
    formatted_ip = f"[{connect_ip}]" if ":" in connect_ip else connect_ip
    default_port = 443 if target.scheme == "https" else 80
    port_suffix = "" if target.port == default_port else f":{target.port}"
    pinned_url = f"{target.scheme}://{formatted_ip}{port_suffix}{target.path_and_query}"

    headers = {
        "Content-Type": "application/json",
        "Host": target.host_header,
        "X-SentinelTrace-Signature": f"sha256={sig}",
        "X-SentinelTrace-Attempt": str(max(1, int(attempt))),
    }
    if event_id:
        headers["X-SentinelTrace-Event-Id"] = str(event_id)
    if delivery_id is not None:
        headers["X-SentinelTrace-Delivery-Id"] = str(delivery_id)

    extensions = {"sni_hostname": target.hostname} if target.scheme == "https" else {}

    try:
        with httpx.Client(follow_redirects=False, timeout=timeout, trust_env=False) as client:
            resp = client.post(
                pinned_url,
                content=body,
                headers=headers,
                extensions=extensions,
            )
        raw_text = getattr(resp, "text", "") or ""
        snippet = re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", str(raw_text))[:240].strip() or None
        if 300 <= resp.status_code < 400:
            logger.warning(
                "webhook_redirect_blocked url=%s status=%d",
                target.redacted_url,
                resp.status_code,
            )
            return WebhookAttemptResult(
                success=False,
                status_code=resp.status_code,
                retryable=False,
                error_code="redirect_blocked",
                error_message=f"Redirect HTTP {resp.status_code} rejected by SSRF policy.",
                response_snippet=snippet,
            )
        if resp.status_code >= 400:
            logger.warning(
                "webhook_delivery_http_error url=%s status=%d",
                target.redacted_url,
                resp.status_code,
            )
            return WebhookAttemptResult(
                success=False,
                status_code=resp.status_code,
                retryable=(resp.status_code != 410),
                error_code="http_error",
                error_message=f"Webhook endpoint returned HTTP {resp.status_code}.",
                response_snippet=snippet,
            )
        return WebhookAttemptResult(
            success=True,
            status_code=resp.status_code,
            retryable=False,
            response_snippet=snippet,
        )
    except Exception as exc:
        err_name = type(exc).__name__
        logger.warning("webhook_delivery_failed url=%s err=%s", target.redacted_url, err_name)
        return WebhookAttemptResult(
            success=False,
            retryable=True,
            error_code=err_name,
            error_message=f"{err_name}: {exc}"[:300],
        )


def send_safe_webhook(
    webhook_url: str,
    secret_key: str,
    payload: Dict[str, Any],
    *,
    allow_private: bool = False,
    timeout: float = 3.0,
) -> bool:
    """Boolean wrapper around ``deliver_safe_webhook`` preserved for compatibility."""
    return deliver_safe_webhook(
        webhook_url,
        secret_key,
        payload,
        allow_private=allow_private,
        timeout=timeout,
    ).success
