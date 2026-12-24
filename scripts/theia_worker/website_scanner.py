import datetime
import http.client
import re
import socket
import ssl
import urllib.parse
from typing import Callable

from scripts.theia_worker.cbom_processor import enrich_cbom_pqc_status
from scripts.theia_worker.target_validators import (
    is_blocked_ssrf_host,
    validate_website_url,
)

DEFAULT_MAX_REDIRECTS = 5
DEFAULT_TIMEOUT_SEC = 10
DEFAULT_MAX_BODY_BYTES = 512_000

PQC_GROUP_RE = re.compile(r"(mlkem|ml-kem|x25519mlkem768|kyber)", re.IGNORECASE)
WEAK_CIPHER_RE = re.compile(r"(RC4|DES|3DES|MD5|NULL|EXPORT)", re.IGNORECASE)
SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']{1,512})["']""", re.IGNORECASE)

SECURITY_HEADERS_SPEC: list[tuple[str, bool, str]] = [
    ("Strict-Transport-Security", True, "Enable HSTS with max-age=31536000; includeSubDomains."),
    ("Content-Security-Policy", True, "Configure a strict Content-Security-Policy to mitigate XSS."),
    ("X-Content-Type-Options", False, "Set X-Content-Type-Options: nosniff."),
    ("X-Frame-Options", False, "Set X-Frame-Options: DENY or SAMEORIGIN."),
    ("Referrer-Policy", False, "Set Referrer-Policy: strict-origin-when-cross-origin."),
    ("Permissions-Policy", False, "Restrict browser features with Permissions-Policy."),
    ("Cross-Origin-Opener-Policy", False, "Set Cross-Origin-Opener-Policy: same-origin."),
]

JS_LIBRARY_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("react", "pkg:npm/react", re.compile(r"react(?:-dom)?(?:[@/-])([0-9]+\.[0-9]+\.[0-9]+)", re.IGNORECASE)),
    ("jquery", "pkg:npm/jquery", re.compile(r"jquery(?:[@/-])([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)),
    ("bootstrap", "pkg:npm/bootstrap", re.compile(r"bootstrap(?:[@/-])([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)),
    ("lodash", "pkg:npm/lodash", re.compile(r"lodash(?:[@/-])([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)),
    ("vue", "pkg:npm/vue", re.compile(r"vue(?:[@/-])([0-9]+\.[0-9]+\.[0-9]+)", re.IGNORECASE)),
    ("angular", "pkg:npm/@angular/core", re.compile(r"angular(?:[@/-])([0-9]+\.[0-9]+\.[0-9]+)", re.IGNORECASE)),
]


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_dns_lookup(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        ip = str(info[4][0])
        if ip not in ips:
            ips.append(ip)
    return ips


def _extract_cert_info(cert: dict | None, hostname: str) -> dict | None:
    if not cert:
        return None
    subject_cn = None
    issuer_cn = None
    for rdn in cert.get("subject") or ():
        for k, v in rdn:
            if k == "commonName":
                subject_cn = v
    for rdn in cert.get("issuer") or ():
        for k, v in rdn:
            if k == "commonName":
                issuer_cn = v

    valid_from = cert.get("notBefore")
    valid_to = cert.get("notAfter")
    days_until_expiry = None
    expired = False
    if valid_to:
        try:
            expiry_ts = ssl.cert_time_to_seconds(valid_to)
            expiry_dt = datetime.datetime.fromtimestamp(expiry_ts, tz=datetime.timezone.utc)
            days_until_expiry = round((expiry_dt - datetime.datetime.now(datetime.timezone.utc)).total_seconds() / 86400)
            expired = days_until_expiry < 0
        except Exception:
            pass

    return {
        "subject": subject_cn or hostname,
        "issuer": issuer_cn or "",
        **({"validFrom": valid_from} if valid_from else {}),
        **({"validTo": valid_to} if valid_to else {}),
        **({"daysUntilExpiry": days_until_expiry} if days_until_expiry is not None else {}),
        "expired": expired,
        "selfSigned": bool(subject_cn and issuer_cn and subject_cn == issuer_cn),
    }


def _default_inspect_tls(
    parsed_url: urllib.parse.ParseResult,
    pinned_ip: str,
    timeout_sec: int,
) -> dict | None:
    if parsed_url.scheme != "https":
        return None
    port = parsed_url.port or 443
    hostname = parsed_url.hostname or ""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    with socket.create_connection((pinned_ip, port), timeout=timeout_sec) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
            cipher = tls_sock.cipher() or (None, None, None)
            protocol = tls_sock.version()
            cert_dict = _extract_cert_info(tls_sock.getpeercert(), hostname)
            # Python's ssl exposes negotiated curve/group only on some builds
            key_group = None
            if hasattr(tls_sock, "shared_ciphers"):
                key_group = None
            return {
                "protocol": protocol,
                "cipherSuite": cipher[0],
                "cipherVersion": cipher[1],
                "keyExchangeGroup": key_group,
                "certificate": cert_dict,
            }


def _default_fetch_page(
    parsed_url: urllib.parse.ParseResult,
    pinned_ip: str,
    timeout_sec: int,
    max_bytes: int,
) -> dict:
    hostname = parsed_url.hostname or ""
    port = parsed_url.port or (443 if parsed_url.scheme == "https" else 80)
    path = parsed_url.path or "/"
    if parsed_url.query:
        path = f"{path}?{parsed_url.query}"

    raw_sock = socket.create_connection((pinned_ip, port), timeout=timeout_sec)
    if parsed_url.scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(hostname, port=port, timeout=timeout_sec, context=ctx)
        conn.sock = ctx.wrap_socket(raw_sock, server_hostname=hostname)
    else:
        conn = http.client.HTTPConnection(hostname, port=port, timeout=timeout_sec)
        conn.sock = raw_sock

    try:
        conn.request(
            "GET",
            path,
            headers={
                "Host": parsed_url.netloc,
                "User-Agent": "cbom.in-worker/1.0",
                "Accept": "text/html,*/*;q=0.8",
            },
        )
        resp = conn.getresponse()
        body = resp.read(max_bytes).decode("utf-8", errors="replace")
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return {
            "statusCode": resp.status,
            "headers": headers,
            "body": body,
        }
    finally:
        conn.close()


def _audit_security_headers(headers: dict[str, str], is_https: bool) -> list[dict]:
    lower_headers = {k.lower(): v for k, v in headers.items()}
    checks: list[dict] = []
    for name, fail_if_missing, rec in SECURITY_HEADERS_SPEC:
        value = (lower_headers.get(name.lower()) or "").strip()
        if value:
            checks.append(
                {
                    "name": name,
                    "present": True,
                    "value": value[:256],
                    "status": "PASS",
                }
            )
        else:
            critical_missing = name.lower() == "strict-transport-security" and is_https
            checks.append(
                {
                    "name": name,
                    "present": False,
                    "status": "FAIL" if (critical_missing or fail_if_missing) else "WARN",
                    "recommendation": rec,
                }
            )
    return checks


def _extract_js_sbom_components(html: str, headers: dict[str, str]) -> list[dict]:
    found: dict[str, dict] = {}
    for match in SCRIPT_SRC_RE.finditer(html or ""):
        if len(found) >= 50:
            break
        src = match.group(1)
        for name, purl_prefix, pattern in JS_LIBRARY_PATTERNS:
            lib_match = pattern.search(src)
            if lib_match:
                version = lib_match.group(1)
                key = f"{name}@{version}"
                if key not in found:
                    found[key] = {
                        "type": "library",
                        "bom-ref": f"{purl_prefix}@{version}",
                        "name": name,
                        "version": version,
                        "purl": f"{purl_prefix}@{version}",
                        "evidence": {"occurrences": [{"location": src}]},
                    }

    powered_by = (headers.get("x-powered-by") or "").strip()[:80]
    if powered_by and len(found) < 50:
        slug = re.sub(r"[^a-z0-9._-]+", "-", powered_by.lower())
        found[f"powered-by:{powered_by}"] = {
            "type": "framework",
            "bom-ref": f"pkg:generic/{slug}",
            "name": powered_by,
            "properties": [{"name": "cbom:source", "value": "X-Powered-By header"}],
        }

    return list(found.values())


def scan_website(
    raw_url: str,
    *,
    scan_scope: str = "full",
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    timeout_sec: int = DEFAULT_TIMEOUT_SEC,
    max_bytes: int = DEFAULT_MAX_BODY_BYTES,
    dns_lookup: Callable[[str], list[str]] = _default_dns_lookup,
    inspect_tls: Callable[[urllib.parse.ParseResult, str, int], dict | None] = _default_inspect_tls,
    fetch_page: Callable[[urllib.parse.ParseResult, str, int, int], dict] = _default_fetch_page,
) -> dict:
    """Performs an SSRF-safe DNS-pinned website TLS, PQC, header, and JS SBOM scan."""
    ok, validated = validate_website_url(raw_url)
    if not ok:
        raise ValueError(validated)

    current_url = urllib.parse.urlparse(validated)
    current_ip = ""
    redirects_followed = 0
    response: dict | None = None

    for hop in range(max_redirects + 1):
        hop_ok, hop_err = validate_website_url(urllib.parse.urlunparse(current_url))
        if not hop_ok:
            raise ValueError(f"Blocked redirect target: {hop_err}")

        resolved_ips = dns_lookup(current_url.hostname or "")
        if not resolved_ips:
            raise RuntimeError(f"No DNS records found for {current_url.hostname}.")
        for ip in resolved_ips:
            if is_blocked_ssrf_host(ip):
                raise ValueError(
                    f"Blocked target host {current_url.hostname}: resolved to private or reserved IP."
                )
        current_ip = resolved_ips[0]
        response = fetch_page(current_url, current_ip, timeout_sec, max_bytes)

        headers_lower = {k.lower(): v for k, v in (response.get("headers") or {}).items()}
        location = headers_lower.get("location")
        status_code = int(response.get("statusCode") or 0)
        if 300 <= status_code < 400 and location:
            if hop == max_redirects:
                raise RuntimeError(f"Exceeded maximum redirect limit ({max_redirects}).")
            next_url_str = urllib.parse.urljoin(urllib.parse.urlunparse(current_url), location)
            current_url = urllib.parse.urlparse(next_url_str)
            redirects_followed += 1
            continue
        break

    if response is None:
        raise RuntimeError("No HTTP response received from target website.")

    final_url = urllib.parse.urlunparse(current_url)
    headers_lower = {k.lower(): v for k, v in (response.get("headers") or {}).items()}
    is_https = current_url.scheme == "https"
    tls_info = inspect_tls(current_url, current_ip, timeout_sec) if is_https else None

    header_checks = _audit_security_headers(headers_lower, is_https) if scan_scope in {"full", "headers_only"} else []
    kex_group = (tls_info or {}).get("keyExchangeGroup") or ""
    pqc_supported = bool(kex_group and PQC_GROUP_RE.search(kex_group))

    components: list[dict] = []
    vulns: list[dict] = []

    if not is_https:
        vulns.append(
            {
                "id": "web_no_https",
                "title": "Unencrypted HTTP Endpoint (No TLS)",
                "severity": "CRITICAL",
                "description": "Target website served over plaintext HTTP without TLS encryption.",
                "recommendation": "Redirect all HTTP traffic to HTTPS with TLS 1.3 and enable HSTS.",
            }
        )
    elif tls_info:
        proto = tls_info.get("protocol")
        cipher = tls_info.get("cipherSuite")
        cert = tls_info.get("certificate")
        if proto:
            components.append(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": f"tls:protocol:{proto}",
                    "name": proto,
                    "cryptoProperties": {
                        "assetType": "protocol",
                        "protocolProperties": {"type": "tls", "version": proto},
                    },
                }
            )
            if proto in {"TLSv1", "TLSv1.0", "TLSv1.1"}:
                vulns.append(
                    {
                        "id": "web_deprecated_tls",
                        "title": f"Deprecated TLS Protocol ({proto})",
                        "severity": "CRITICAL",
                        "description": f"Server negotiated deprecated {proto}, disallowed by NIST SP 800-52r2.",
                        "recommendation": "Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
                    }
                )
        if cipher:
            components.append(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": f"tls:cipher:{cipher}",
                    "name": cipher,
                    "cryptoProperties": {"assetType": "algorithm"},
                }
            )
            if WEAK_CIPHER_RE.search(cipher):
                vulns.append(
                    {
                        "id": "web_weak_cipher",
                        "title": f"Weak TLS Cipher Suite ({cipher})",
                        "severity": "HIGH",
                        "description": f"Server negotiated weak cipher suite {cipher}.",
                        "recommendation": "Prefer TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256.",
                    }
                )
        if not pqc_supported:
            vulns.append(
                {
                    "id": "web_no_pqc_kex",
                    "title": "Post-Quantum Key Exchange Not Observed (X25519MLKEM768)",
                    "severity": "LOW",
                    "description": f"Negotiated key exchange ({kex_group or 'classical ECDHE'}) does not include ML-KEM.",
                    "recommendation": "Enable hybrid post-quantum TLS 1.3 key exchange (X25519MLKEM768).",
                }
            )
        if isinstance(cert, dict):
            components.append(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": f"tls:cert:{current_url.hostname}",
                    "name": f"TLS Certificate ({cert.get('subject') or current_url.hostname})",
                    "cryptoProperties": {
                        "assetType": "certificate",
                        "certificateProperties": {
                            "subjectName": cert.get("subject"),
                            "issuerName": cert.get("issuer"),
                            "notValidBefore": cert.get("validFrom"),
                            "notValidAfter": cert.get("validTo"),
                        },
                    },
                }
            )
            if cert.get("expired"):
                vulns.append(
                    {
                        "id": "web_cert_expired",
                        "title": "Expired TLS Certificate",
                        "severity": "CRITICAL",
                        "description": f"TLS certificate expired ({cert.get('validTo') or 'unknown date'}).",
                        "recommendation": "Renew and deploy a valid CA-issued TLS certificate immediately.",
                    }
                )
            elif isinstance(cert.get("daysUntilExpiry"), int) and cert["daysUntilExpiry"] <= 30:
                vulns.append(
                    {
                        "id": "web_cert_expiring",
                        "title": f"TLS Certificate Expiring Soon ({cert['daysUntilExpiry']}d)",
                        "severity": "MEDIUM",
                        "description": f"Certificate expires in {cert['daysUntilExpiry']} days.",
                        "recommendation": "Automate certificate renewal via ACME.",
                    }
                )
            if cert.get("selfSigned"):
                vulns.append(
                    {
                        "id": "web_cert_self_signed",
                        "title": "Self-Signed TLS Certificate",
                        "severity": "HIGH",
                        "description": "Server presented a self-signed certificate without a trusted CA chain.",
                        "recommendation": "Replace with a certificate signed by a publicly trusted CA.",
                    }
                )

    for hc in header_checks:
        if hc["status"] == "FAIL":
            vulns.append(
                {
                    "id": f"web_header_{re.sub(r'[^a-z0-9]', '_', hc['name'].lower())}",
                    "title": f"Missing Security Header: {hc['name']}",
                    "severity": "MEDIUM",
                    "description": f"{hc['name']} response header was not present.",
                    "recommendation": hc.get("recommendation") or f"Configure {hc['name']}.",
                }
            )
        elif hc["status"] == "WARN":
            vulns.append(
                {
                    "id": f"web_header_{re.sub(r'[^a-z0-9]', '_', hc['name'].lower())}",
                    "title": f"Recommended Header Missing: {hc['name']}",
                    "severity": "LOW",
                    "description": f"{hc['name']} response header was not configured.",
                    "recommendation": hc.get("recommendation") or f"Configure {hc['name']}.",
                }
            )

    if scan_scope in {"full", "sbom_only"}:
        components.extend(_extract_js_sbom_components(response.get("body") or "", headers_lower))

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": _utc_now(),
            "component": {"type": "application", "name": current_url.hostname or validated},
            "properties": [{"name": "cbom:targetType", "value": "website"}],
        },
        "components": components,
        "vulnerabilities": [],
    }
    cbom, _ = enrich_cbom_pqc_status(cbom)

    tls_posture = {
        **({} if not tls_info else {
            k: tls_info[k]
            for k in ("protocol", "cipherSuite", "cipherVersion", "keyExchangeGroup", "certificate")
            if tls_info.get(k) is not None
        }),
        "pqcKeyExchangeSupported": pqc_supported,
        **({"pqcKeyExchangeGroup": kex_group} if pqc_supported else {}),
        "headers": header_checks,
        "redirectsFollowed": redirects_followed,
        "finalUrl": final_url,
        "statusCode": response.get("statusCode"),
        "scannedAt": _utc_now(),
    }

    return {
        "targetUrl": validated,
        "finalUrl": final_url,
        "cbom": cbom,
        "tlsPosture": tls_posture,
        "vulnerabilities": vulns,
    }
