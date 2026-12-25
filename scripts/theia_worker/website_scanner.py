import datetime
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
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
LINK_HREF_RE = re.compile(r"""<link[^>]+href=["']([^"']{1,512})["']""", re.IGNORECASE)
META_GENERATOR_RE = re.compile(
    r"""<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{1,160})["']|<meta[^>]+content=["']([^"']{1,160})["'][^>]+name=["']generator["']""",
    re.IGNORECASE,
)
SERVER_TOKEN_RE = re.compile(r"""([A-Za-z][A-Za-z0-9._-]{1,40})(?:/([0-9]+(?:\.[0-9]+){0,3}))?""")

MAX_TECH_PER_CATEGORY = 25

# (name, category, version_regex_or_None)
SERVER_SIGNATURES: list[tuple[str, str, re.Pattern[str]]] = [
    ("Nginx", "web-server", re.compile(r"\bnginx(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.IGNORECASE)),
    ("OpenResty", "web-server", re.compile(r"\bopenresty(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.IGNORECASE)),
    ("Apache HTTP Server", "web-server", re.compile(r"\bapache(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.IGNORECASE)),
    ("Cloudflare", "cloud", re.compile(r"\bcloudflare\b", re.IGNORECASE)),
    ("Microsoft IIS", "web-server", re.compile(r"\bmicrosoft-iis(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.IGNORECASE)),
    ("Caddy", "web-server", re.compile(r"\bcaddy(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.IGNORECASE)),
    ("LiteSpeed", "web-server", re.compile(r"\blitespeed(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.IGNORECASE)),
    ("Envoy", "web-server", re.compile(r"\benvoy(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.IGNORECASE)),
    ("Varnish", "cdn-waf", re.compile(r"\bvarnish(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.IGNORECASE)),
    ("HAProxy", "web-server", re.compile(r"\bhaproxy(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.IGNORECASE)),
    ("Gunicorn", "web-server", re.compile(r"\bgunicorn(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.IGNORECASE)),
    ("Uvicorn", "web-server", re.compile(r"\buvicorn(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.IGNORECASE)),
    ("Werkzeug", "web-server", re.compile(r"\bwerkzeug(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.IGNORECASE)),
    ("Tomcat", "web-server", re.compile(r"\btomcat(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.IGNORECASE)),
    ("Jetty", "web-server", re.compile(r"\bjetty(?:\(([0-9]+(?:\.[0-9]+){0,3})\)|/([0-9]+(?:\.[0-9]+){0,3}))?", re.IGNORECASE)),
    ("Kestrel", "web-server", re.compile(r"\bkestrel\b", re.IGNORECASE)),
    ("Vercel", "cloud", re.compile(r"\bvercel\b", re.IGNORECASE)),
    ("Netlify", "cloud", re.compile(r"\bnetlify\b", re.IGNORECASE)),
    ("Amazon S3", "cloud", re.compile(r"\bamazons3\b", re.IGNORECASE)),
    ("AWS ELB", "cloud", re.compile(r"\bawselb(?:/([0-9]+(?:\.[0-9]+){0,2}))?", re.IGNORECASE)),
    ("Google Frontend", "cloud", re.compile(r"\b(?:gws|gse|google frontend)\b", re.IGNORECASE)),
    ("GitHub Pages", "cloud", re.compile(r"\bgithub\.com\b", re.IGNORECASE)),
    ("Fly.io", "cloud", re.compile(r"\bfly/", re.IGNORECASE)),
]

# (header_name_lower, value_regex_or_None, name, bucket, category)
HEADER_TECH_RULES: list[tuple[str, re.Pattern[str] | None, str, str, str]] = [
    # Cloud providers & CDNs
    ("cf-ray", None, "Cloudflare", "cloudProviders", "cloud"),
    ("cf-cache-status", None, "Cloudflare", "cloudProviders", "cloud"),
    ("cf-mitigated", None, "Cloudflare WAF", "systemComponents", "cdn-waf"),
    ("x-amz-cf-id", None, "AWS CloudFront", "cloudProviders", "cloud"),
    ("x-amz-request-id", None, "AWS", "cloudProviders", "cloud"),
    ("x-amz-apigw-id", None, "AWS API Gateway", "cloudProviders", "cloud"),
    ("x-amzn-requestid", None, "AWS", "cloudProviders", "cloud"),
    ("x-amzn-trace-id", None, "AWS", "cloudProviders", "cloud"),
    ("x-cloud-trace-context", None, "Google Cloud", "cloudProviders", "cloud"),
    ("x-goog-generation", None, "Google Cloud Storage", "cloudProviders", "cloud"),
    ("x-azure-ref", None, "Microsoft Azure", "cloudProviders", "cloud"),
    ("x-ms-request-id", None, "Microsoft Azure", "cloudProviders", "cloud"),
    ("x-arr-log-id", None, "Azure App Service", "cloudProviders", "cloud"),
    ("x-vercel-id", None, "Vercel", "cloudProviders", "cloud"),
    ("x-vercel-cache", None, "Vercel", "cloudProviders", "cloud"),
    ("x-nf-request-id", None, "Netlify", "cloudProviders", "cloud"),
    ("x-fastly-request-id", None, "Fastly", "cloudProviders", "cloud"),
    ("x-akamai-transformed", None, "Akamai", "cloudProviders", "cloud"),
    ("akamai-grn", None, "Akamai", "cloudProviders", "cloud"),
    ("fly-request-id", None, "Fly.io", "cloudProviders", "cloud"),
    ("x-render-origin-server", None, "Render", "cloudProviders", "cloud"),
    ("x-github-request-id", None, "GitHub Pages", "cloudProviders", "cloud"),
    ("x-railway-request-id", None, "Railway", "cloudProviders", "cloud"),
    ("via", re.compile(r"vegur", re.IGNORECASE), "Heroku", "cloudProviders", "cloud"),
    ("via", re.compile(r"cloudfront", re.IGNORECASE), "AWS CloudFront", "cloudProviders", "cloud"),
    ("via", re.compile(r"google", re.IGNORECASE), "Google Cloud", "cloudProviders", "cloud"),
    ("via", re.compile(r"varnish", re.IGNORECASE), "Varnish", "webServers", "cdn-waf"),
    ("x-varnish", None, "Varnish", "webServers", "cdn-waf"),
    ("x-envoy-upstream-service-time", None, "Envoy", "webServers", "web-server"),
    ("x-kong-proxy-latency", None, "Kong API Gateway", "systemComponents", "other"),
    ("x-sucuri-id", None, "Sucuri WAF", "systemComponents", "cdn-waf"),
    ("x-iinfo", None, "Imperva WAF", "systemComponents", "cdn-waf"),
    # Languages & frameworks
    ("x-aspnet-version", None, "ASP.NET", "frameworks", "framework"),
    ("x-aspnetmvc-version", None, "ASP.NET MVC", "frameworks", "framework"),
    ("x-nextjs-cache", None, "Next.js", "frameworks", "framework"),
    ("x-remix-response", None, "Remix", "frameworks", "framework"),
    ("x-drupal-cache", None, "Drupal", "frameworks", "framework"),
    ("x-shopify-stage", None, "Shopify", "frameworks", "framework"),
    ("x-wix-request-id", None, "Wix", "frameworks", "framework"),
    ("x-ghost-cache-status", None, "Ghost", "frameworks", "framework"),
    ("x-magento-cache-debug", None, "Magento", "frameworks", "framework"),
    ("x-pingback", re.compile(r"xmlrpc\.php", re.IGNORECASE), "WordPress", "frameworks", "framework"),
]

# (cookie_name_regex, name, bucket, category)
COOKIE_TECH_RULES: list[tuple[re.Pattern[str], str, str, str]] = [
    (re.compile(r"^phpsessid$", re.IGNORECASE), "PHP", "languages", "language"),
    (re.compile(r"^jsessionid$", re.IGNORECASE), "Java", "languages", "language"),
    (re.compile(r"^asp\.net_sessionid$", re.IGNORECASE), "C# / .NET", "languages", "language"),
    (re.compile(r"^\.aspnetcore\.", re.IGNORECASE), "ASP.NET Core", "frameworks", "framework"),
    (re.compile(r"^connect\.sid$", re.IGNORECASE), "Node.js / Express", "languages", "language"),
    (re.compile(r"^laravel_session$", re.IGNORECASE), "Laravel", "frameworks", "framework"),
    (re.compile(r"^_rails_session$", re.IGNORECASE), "Ruby on Rails", "frameworks", "framework"),
    (re.compile(r"^awsalb(?:cors)?$", re.IGNORECASE), "AWS ELB", "cloudProviders", "cloud"),
    (re.compile(r"^arraffinity(?:samesite)?$", re.IGNORECASE), "Microsoft Azure", "cloudProviders", "cloud"),
    (re.compile(r"^__cf_bm$", re.IGNORECASE), "Cloudflare", "cloudProviders", "cloud"),
    (re.compile(r"^incap_ses_", re.IGNORECASE), "Imperva WAF", "systemComponents", "cdn-waf"),
]

# (body/url regex, name, bucket, category, evidence)
HTML_TECH_RULES: list[tuple[re.Pattern[str], str, str, str, str]] = [
    # Frameworks & CMS
    (re.compile(r"__NEXT_DATA__|/_next/static/", re.IGNORECASE), "Next.js", "frameworks", "framework", "HTML marker"),
    (re.compile(r"__NUXT__|/_nuxt/", re.IGNORECASE), "Nuxt.js", "frameworks", "framework", "HTML marker"),
    (re.compile(r"data-reactroot|data-reactid|__REACT_DEVTOOLS", re.IGNORECASE), "React", "frameworks", "framework", "HTML marker"),
    (re.compile(r"\bng-version=|<\s*app-root\b", re.IGNORECASE), "Angular", "frameworks", "framework", "HTML marker"),
    (re.compile(r"data-v-[0-9a-f]{6,8}|__VUE__", re.IGNORECASE), "Vue.js", "frameworks", "framework", "HTML marker"),
    (re.compile(r"__sveltekit|data-sveltekit", re.IGNORECASE), "SvelteKit", "frameworks", "framework", "HTML marker"),
    (re.compile(r"<astro-island\b", re.IGNORECASE), "Astro", "frameworks", "framework", "HTML marker"),
    (re.compile(r"__remixContext", re.IGNORECASE), "Remix", "frameworks", "framework", "HTML marker"),
    (re.compile(r'id=["\']___gatsby["\']', re.IGNORECASE), "Gatsby", "frameworks", "framework", "HTML marker"),
    (re.compile(r"/wp-content/|/wp-includes/", re.IGNORECASE), "WordPress", "frameworks", "framework", "HTML asset path"),
    (re.compile(r"cdn\.shopify\.com", re.IGNORECASE), "Shopify", "frameworks", "framework", "Asset URL"),
    (re.compile(r"static\.parastorage\.com", re.IGNORECASE), "Wix", "frameworks", "framework", "Asset URL"),
    (re.compile(r"static1\.squarespace\.com", re.IGNORECASE), "Squarespace", "frameworks", "framework", "Asset URL"),
    (re.compile(r"data-wf-site=|website-files\.com", re.IGNORECASE), "Webflow", "frameworks", "framework", "HTML marker"),
    (re.compile(r"csrfmiddlewaretoken", re.IGNORECASE), "Django", "frameworks", "framework", "HTML form token"),
    (re.compile(r"tailwindcss|cdn\.tailwindcss\.com", re.IGNORECASE), "Tailwind CSS", "frameworks", "framework", "HTML asset"),
    # Cloud assets
    (re.compile(r"cloudfront\.net", re.IGNORECASE), "AWS CloudFront", "cloudProviders", "cloud", "Asset URL"),
    (re.compile(r"amazonaws\.com", re.IGNORECASE), "AWS", "cloudProviders", "cloud", "Asset URL"),
    (re.compile(r"storage\.googleapis\.com", re.IGNORECASE), "Google Cloud Storage", "cloudProviders", "cloud", "Asset URL"),
    (re.compile(r"blob\.core\.windows\.net|azureedge\.net", re.IGNORECASE), "Microsoft Azure", "cloudProviders", "cloud", "Asset URL"),
    (re.compile(r"cloudflareinsights\.com", re.IGNORECASE), "Cloudflare", "cloudProviders", "cloud", "Script URL"),
    # Other system components
    (re.compile(r"googletagmanager\.com", re.IGNORECASE), "Google Tag Manager", "systemComponents", "analytics", "Script URL"),
    (re.compile(r"google-analytics\.com|gtag\(", re.IGNORECASE), "Google Analytics", "systemComponents", "analytics", "Script/HTML"),
    (re.compile(r"plausible\.io", re.IGNORECASE), "Plausible Analytics", "systemComponents", "analytics", "Script URL"),
    (re.compile(r"posthog\.com", re.IGNORECASE), "PostHog", "systemComponents", "analytics", "Script URL"),
    (re.compile(r"cdn\.segment\.com", re.IGNORECASE), "Segment", "systemComponents", "analytics", "Script URL"),
    (re.compile(r"mixpanel\.com", re.IGNORECASE), "Mixpanel", "systemComponents", "analytics", "Script URL"),
    (re.compile(r"hotjar\.com", re.IGNORECASE), "Hotjar", "systemComponents", "analytics", "Script URL"),
    (re.compile(r"clarity\.ms", re.IGNORECASE), "Microsoft Clarity", "systemComponents", "analytics", "Script URL"),
    (re.compile(r"sentry\.io|browser\.sentry-cdn\.com", re.IGNORECASE), "Sentry", "systemComponents", "analytics", "Script URL"),
    (re.compile(r"datadoghq-browser-agent", re.IGNORECASE), "Datadog RUM", "systemComponents", "analytics", "Script URL"),
    (re.compile(r"js\.stripe\.com", re.IGNORECASE), "Stripe", "systemComponents", "payment", "Script URL"),
    (re.compile(r"paypal\.com/sdk", re.IGNORECASE), "PayPal", "systemComponents", "payment", "Script URL"),
    (re.compile(r"checkout\.razorpay\.com", re.IGNORECASE), "Razorpay", "systemComponents", "payment", "Script URL"),
    (re.compile(r"google\.com/recaptcha", re.IGNORECASE), "reCAPTCHA", "systemComponents", "cdn-waf", "Script URL"),
    (re.compile(r"hcaptcha\.com", re.IGNORECASE), "hCaptcha", "systemComponents", "cdn-waf", "Script URL"),
    (re.compile(r"challenges\.cloudflare\.com/turnstile", re.IGNORECASE), "Cloudflare Turnstile", "systemComponents", "cdn-waf", "Script URL"),
    (re.compile(r"auth0\.com", re.IGNORECASE), "Auth0", "systemComponents", "auth", "HTML/Script URL"),
    (re.compile(r"clerk\.accounts\.dev|clerk\.com", re.IGNORECASE), "Clerk", "systemComponents", "auth", "Script URL"),
    (re.compile(r"supabase\.co", re.IGNORECASE), "Supabase", "systemComponents", "auth", "HTML/Script URL"),
    (re.compile(r"widget\.intercom\.io", re.IGNORECASE), "Intercom", "systemComponents", "other", "Script URL"),
    (re.compile(r"zdassets\.com", re.IGNORECASE), "Zendesk", "systemComponents", "other", "Script URL"),
    (re.compile(r"fonts\.googleapis\.com", re.IGNORECASE), "Google Fonts", "systemComponents", "other", "Stylesheet URL"),
]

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
    ("vue", "pkg:npm/vue", re.compile(r"vue(?:[@/-])([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)),
    ("angular", "pkg:npm/@angular/core", re.compile(r"angular(?:[@/-])([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)),
    ("axios", "pkg:npm/axios", re.compile(r"axios(?:[@/-])([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)),
    ("d3", "pkg:npm/d3", re.compile(r"\bd3(?:[@/-])([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)),
    ("moment", "pkg:npm/moment", re.compile(r"moment(?:[@/-])([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)),
    ("chart.js", "pkg:npm/chart.js", re.compile(r"chart\.js(?:[@/-])([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)),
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

    # Try verified TLS handshake first so Python populates getpeercert()
    try:
        verified_ctx = ssl.create_default_context()
        verified_ctx.check_hostname = True
        verified_ctx.verify_mode = ssl.CERT_REQUIRED
        with socket.create_connection((pinned_ip, port), timeout=timeout_sec) as raw_sock:
            with verified_ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                cipher = tls_sock.cipher() or (None, None, None)
                protocol = tls_sock.version()
                cert_dict = _extract_cert_info(tls_sock.getpeercert(), hostname)
                return {
                    "protocol": protocol,
                    "cipherSuite": cipher[0],
                    "cipherVersion": cipher[1],
                    "keyExchangeGroup": None,
                    "certificate": cert_dict,
                }
    except ssl.SSLCertVerificationError as verify_err:
        reason = str(verify_err).lower()
        fallback_expired = "expired" in reason
        fallback_self_signed = "self signed" in reason or "self-signed" in reason
    except Exception:
        fallback_expired = False
        fallback_self_signed = False

    # Fallback without verification so we still capture protocol/cipher details
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((pinned_ip, port), timeout=timeout_sec) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
            cipher = tls_sock.cipher() or (None, None, None)
            protocol = tls_sock.version()
            cert_dict = _extract_cert_info(tls_sock.getpeercert(), hostname)
            if cert_dict is None and (fallback_expired or fallback_self_signed):
                cert_dict = {
                    "subject": hostname,
                    "issuer": hostname if fallback_self_signed else "",
                    "expired": fallback_expired,
                    "selfSigned": fallback_self_signed,
                }
            return {
                "protocol": protocol,
                "cipherSuite": cipher[0],
                "cipherVersion": cipher[1],
                "keyExchangeGroup": None,
                "certificate": cert_dict,
            }


def probe_tls_with_testssl(
    parsed_url: urllib.parse.ParseResult,
    timeout_sec: int = 45,
    *,
    run_cmd=subprocess.run,
) -> dict | None:
    """Probes live TLS/PQC/cert posture using testssl.sh JSON output when installed."""
    if parsed_url.scheme != "https" or not shutil.which("testssl.sh"):
        return None
    hostname = parsed_url.hostname or ""
    port = parsed_url.port or 443
    if not hostname:
        return None

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        json_path = tf.name
    try:
        res = run_cmd(
            [
                "testssl.sh",
                "--quiet",
                "--fast",
                "--color",
                "0",
                "--jsonfile",
                json_path,
                f"{hostname}:{port}",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_sec,
        )
        if not os.path.exists(json_path) or os.path.getsize(json_path) == 0:
            return None
        with open(json_path, encoding="utf-8", errors="replace") as jf:
            findings = json.load(jf)
        if not isinstance(findings, list):
            return None
        if res.returncode not in (0, 1):
            return None

        protocol: str | None = None
        cipher_suite: str | None = None
        kex_group: str | None = None
        cert_subject = hostname
        cert_issuer = ""
        cert_valid_to: str | None = None
        cert_expired = False
        cert_self_signed = False
        days_left: int | None = None

        for entry in findings:
            if not isinstance(entry, dict):
                continue
            eid = str(entry.get("id") or "").lower()
            finding = str(entry.get("finding") or "").strip()
            severity = str(entry.get("severity") or "").upper()
            if not finding:
                continue

            if eid == "tls1_3" and "offered" in finding.lower() and "not offered" not in finding.lower():
                protocol = "TLSv1.3"
            elif eid == "tls1_2" and not protocol and "offered" in finding.lower() and "not offered" not in finding.lower():
                protocol = "TLSv1.2"
            elif eid == "tls1_1" and not protocol and "offered" in finding.lower() and "not offered" not in finding.lower():
                protocol = "TLSv1.1"
            elif eid == "tls1" and not protocol and "offered" in finding.lower() and "not offered" not in finding.lower():
                protocol = "TLSv1.0"
            elif eid == "cipher_negotiated" or eid.startswith("cipher-tls1_3"):
                if not cipher_suite:
                    cipher_suite = finding.split()[0][:64]
            elif "mlkem" in finding.lower() or "kyber" in finding.lower():
                m = re.search(r"(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|ML-?KEM[-0-9]+|Kyber[0-9]+)", finding, re.IGNORECASE)
                if m:
                    kex_group = m.group(1)
            elif eid == "fs_ecdhe_curves" and not kex_group:
                kex_group = finding[:64]
            elif eid == "cert_caissuers" and not cert_issuer:
                cert_issuer = finding[:120]
            elif eid == "cert_commonname":
                cert_subject = finding[:120]
            elif eid == "cert_notafter":
                cert_valid_to = finding[:64]
                if "expired" in finding.lower() or severity in {"CRITICAL", "HIGH"}:
                    cert_expired = True
                dm = re.search(r"(-?\d+)\s+day", finding, re.IGNORECASE)
                if dm:
                    days_left = int(dm.group(1))
                    if days_left < 0:
                        cert_expired = True
            elif eid == "cert_trust" and "self-signed" in finding.lower():
                cert_self_signed = True

        cert_dict = (
            {
                "subject": cert_subject,
                "issuer": cert_issuer,
                **({"validTo": cert_valid_to} if cert_valid_to else {}),
                **({"daysUntilExpiry": days_left} if days_left is not None else {}),
                "expired": cert_expired,
                "selfSigned": cert_self_signed,
            }
            if (cert_issuer or cert_valid_to or cert_expired or cert_self_signed)
            else None
        )
        return {
            "protocol": protocol,
            "cipherSuite": cipher_suite,
            "cipherVersion": protocol,
            "keyExchangeGroup": kex_group,
            "certificate": cert_dict,
            "scannerTool": "testssl.sh",
        }
    except Exception:
        return None
    finally:
        try:
            os.remove(json_path)
        except OSError:
            pass


def run_owasp_zap_baseline(
    target_url: str,
    timeout_sec: int = 90,
    *,
    run_cmd=subprocess.run,
) -> list[dict]:
    """Runs OWASP ZAP baseline scan when zap-baseline.py is installed and returns normalized findings."""
    if not shutil.which("zap-baseline.py"):
        return []
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        out_path = tf.name
    try:
        run_cmd(
            ["zap-baseline.py", "-t", target_url, "-J", out_path, "-I"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_sec,
        )
        if not os.path.exists(out_path) or os.path.getsize(out_path) == 0:
            return []
        with open(out_path, encoding="utf-8", errors="replace") as jf:
            doc = json.load(jf)
        vulns: list[dict] = []
        risk_to_sev = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "LOW"}
        for site in doc.get("site") or []:
            for alert in site.get("alerts") or []:
                if not isinstance(alert, dict):
                    continue
                plugin_id = str(alert.get("pluginid") or "zap")
                risk = str(alert.get("riskcode") or "1")
                vulns.append(
                    {
                        "id": f"zap_{plugin_id}",
                        "title": str(alert.get("name") or alert.get("alert") or "OWASP ZAP Finding")[:160],
                        "severity": risk_to_sev.get(risk, "LOW"),
                        "description": re.sub(r"<[^>]+>", "", str(alert.get("desc") or ""))[:400],
                        "recommendation": re.sub(r"<[^>]+>", "", str(alert.get("solution") or ""))[:300],
                    }
                )
                if len(vulns) >= 30:
                    return vulns
        return vulns
    except Exception:
        return []
    finally:
        try:
            os.remove(out_path)
        except OSError:
            pass


_WEBAPPANALYZER_CAT_MAP: dict[int, tuple[str, str]] = {
    1: ("frameworks", "framework"),   # CMS
    11: ("frameworks", "framework"),  # Blogs
    12: ("frameworks", "framework"),  # JavaScript frameworks
    18: ("frameworks", "framework"),  # Web frameworks
    22: ("webServers", "web-server"), # Web servers
    27: ("languages", "language"),    # Programming languages
    31: ("cloudProviders", "cloud"),  # CDN
    59: ("frameworks", "framework"),  # JavaScript libraries
    62: ("cloudProviders", "cloud"),  # PaaS
    64: ("webServers", "web-server"), # Reverse proxies
    65: ("cloudProviders", "cloud"),  # Load balancers
    66: ("frameworks", "framework"),  # UI frameworks
    88: ("cloudProviders", "cloud"),  # Hosting
    10: ("systemComponents", "analytics"),
    41: ("systemComponents", "payment"),
    69: ("systemComponents", "auth"),
}


def load_webappanalyzer_signatures(json_path: str | None = None) -> dict[str, dict]:
    """Loads an optional pinned enthec/webappanalyzer technologies JSON file."""
    path = json_path or os.environ.get("WEBAPPANALYZER_PATH") or ""
    if not path or not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("technologies"), dict):
            return data["technologies"]
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _match_webappanalyzer(
    buckets: dict[str, dict[str, dict]],
    html: str,
    lower_headers: dict[str, str],
    signatures: dict[str, dict],
) -> None:
    if not signatures:
        return
    html_sample = (html or "")[:200_000]
    for tech_name, spec in signatures.items():
        if not isinstance(spec, dict):
            continue
        cats = spec.get("cats") or []
        bucket, category = "systemComponents", "other"
        for cid in cats:
            if isinstance(cid, int) and cid in _WEBAPPANALYZER_CAT_MAP:
                bucket, category = _WEBAPPANALYZER_CAT_MAP[cid]
                break

        matched_evidence: str | None = None
        matched_version: str | None = None

        hdr_rules = spec.get("headers") if isinstance(spec.get("headers"), dict) else {}
        for h_name, pattern_raw in hdr_rules.items():
            h_val = lower_headers.get(h_name.lower())
            if not h_val:
                continue
            pat_str = str(pattern_raw).split(r"\;")[0]
            if not pat_str:
                matched_evidence = f"{h_name} header"
                break
            try:
                m = re.search(pat_str, h_val, re.IGNORECASE)
                if m:
                    matched_evidence = f"{h_name} header"
                    if m.groups():
                        matched_version = next((g for g in m.groups() if g), None)
                    break
            except re.error:
                continue

        if not matched_evidence and spec.get("html"):
            html_rules = spec["html"] if isinstance(spec["html"], list) else [spec["html"]]
            for raw_pat in html_rules[:10]:
                pat_str = str(raw_pat).split(r"\;")[0]
                if not pat_str:
                    continue
                try:
                    m = re.search(pat_str, html_sample, re.IGNORECASE)
                    if m:
                        matched_evidence = "webappanalyzer HTML"
                        if m.groups():
                            matched_version = next((g for g in m.groups() if g), None)
                        break
                except re.error:
                    continue

        if matched_evidence:
            _add_tech_item(buckets, bucket, tech_name, category, matched_evidence, matched_version)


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


def _add_tech_item(
    buckets: dict[str, dict[str, dict]],
    bucket: str,
    name: str,
    category: str,
    evidence: str,
    version: str | None = None,
) -> None:
    target = buckets[bucket]
    key = name.lower()
    if key in target:
        if version and not target[key].get("version"):
            target[key]["version"] = version[:32]
        return
    if len(target) >= MAX_TECH_PER_CATEGORY:
        return
    item: dict = {
        "name": name[:80],
        "category": category,
        "evidence": evidence[:80],
    }
    if version:
        item["version"] = version[:32]
    target[key] = item


def _detect_tech_stack(html: str, headers: dict[str, str], final_url: str = "") -> dict[str, list[dict]]:
    """Infers languages, frameworks, cloud providers, web servers, and other system components."""
    buckets: dict[str, dict[str, dict]] = {
        "languages": {},
        "frameworks": {},
        "cloudProviders": {},
        "webServers": {},
        "systemComponents": {},
    }
    lower_headers = {k.lower(): str(v) for k, v in (headers or {}).items()}

    # 1. Server header
    server_hdr = lower_headers.get("server", "").strip()
    if server_hdr:
        matched_server = False
        for name, category, pattern in SERVER_SIGNATURES:
            m = pattern.search(server_hdr)
            if m:
                matched_server = True
                version = next((g for g in m.groups() if g), None) if m.groups() else None
                bucket = "cloudProviders" if category == "cloud" else "webServers"
                _add_tech_item(buckets, bucket, name, category, "Server header", version)
        if not matched_server:
            tok = SERVER_TOKEN_RE.search(server_hdr)
            if tok:
                _add_tech_item(buckets, "webServers", tok.group(1), "web-server", "Server header", tok.group(2))
        if re.search(r"gunicorn|uvicorn|werkzeug", server_hdr, re.IGNORECASE):
            _add_tech_item(buckets, "languages", "Python", "language", "Server header")
        if re.search(r"puma|unicorn|webrick|phusion passenger", server_hdr, re.IGNORECASE):
            _add_tech_item(buckets, "languages", "Ruby", "language", "Server header")
        if re.search(r"tomcat|jetty|undertow|glassfish", server_hdr, re.IGNORECASE):
            _add_tech_item(buckets, "languages", "Java", "language", "Server header")
        if re.search(r"microsoft-iis|kestrel", server_hdr, re.IGNORECASE):
            _add_tech_item(buckets, "languages", "C# / .NET", "language", "Server header")

    # 2. X-Powered-By header
    powered_by = lower_headers.get("x-powered-by", "").strip()
    if powered_by:
        pb_lower = powered_by.lower()
        ver_m = re.search(r"([0-9]+(?:\.[0-9]+){0,3})", powered_by)
        ver = ver_m.group(1) if ver_m else None
        if "php" in pb_lower:
            _add_tech_item(buckets, "languages", "PHP", "language", "X-Powered-By header", ver)
        elif "express" in pb_lower:
            _add_tech_item(buckets, "frameworks", "Express", "framework", "X-Powered-By header", ver)
            _add_tech_item(buckets, "languages", "Node.js", "language", "X-Powered-By header")
        elif "next.js" in pb_lower:
            _add_tech_item(buckets, "frameworks", "Next.js", "framework", "X-Powered-By header", ver)
            _add_tech_item(buckets, "languages", "Node.js", "language", "X-Powered-By header")
        elif "asp.net" in pb_lower:
            _add_tech_item(buckets, "frameworks", "ASP.NET", "framework", "X-Powered-By header", ver)
            _add_tech_item(buckets, "languages", "C# / .NET", "language", "X-Powered-By header")
        elif "servlet" in pb_lower or "jsp" in pb_lower:
            _add_tech_item(buckets, "languages", "Java", "language", "X-Powered-By header", ver)
        elif "passenger" in pb_lower:
            _add_tech_item(buckets, "languages", "Ruby", "language", "X-Powered-By header", ver)
        elif "nuxt" in pb_lower:
            _add_tech_item(buckets, "frameworks", "Nuxt.js", "framework", "X-Powered-By header", ver)
            _add_tech_item(buckets, "languages", "Node.js", "language", "X-Powered-By header")
        elif "fastify" in pb_lower or "nestjs" in pb_lower or "koa" in pb_lower:
            _add_tech_item(buckets, "frameworks", powered_by[:60], "framework", "X-Powered-By header", ver)
            _add_tech_item(buckets, "languages", "Node.js", "language", "X-Powered-By header")
        else:
            _add_tech_item(buckets, "frameworks", powered_by[:60], "framework", "X-Powered-By header", ver)

    # 3. Other HTTP headers (cloud, CDN, WAF, framework hints)
    for hdr_name, val_re, name, bucket, category in HEADER_TECH_RULES:
        val = lower_headers.get(hdr_name)
        if not val:
            continue
        if val_re is None or val_re.search(val):
            _add_tech_item(buckets, bucket, name, category, f"{hdr_name} header")

    # 4. Set-Cookie names ONLY (never persist cookie values)
    set_cookie_raw = lower_headers.get("set-cookie", "")
    if set_cookie_raw:
        cookie_names = [m.group(1) for m in re.finditer(r"(?:^|[,\n]\s*)([A-Za-z0-9._-]+)=", set_cookie_raw)]
        for cname in cookie_names:
            for c_re, name, bucket, category in COOKIE_TECH_RULES:
                if c_re.search(cname):
                    _add_tech_item(buckets, bucket, name, category, "Set-Cookie name")

    # 5. HTML meta generator
    html_sample = (html or "")[:200_000]
    for m in META_GENERATOR_RE.finditer(html_sample):
        gen = (m.group(1) or m.group(2) or "").strip()
        if not gen:
            continue
        ver_m = re.search(r"([0-9]+(?:\.[0-9]+){0,3})", gen)
        ver = ver_m.group(1) if ver_m else None
        gen_name = re.split(r"\s+[0-9]", gen, maxsplit=1)[0].strip()[:60]
        if gen_name:
            _add_tech_item(buckets, "frameworks", gen_name, "framework", "meta generator", ver)

    # 6. HTML markers, script srcs, link hrefs, and final URL
    asset_urls = [final_url] if final_url else []
    for m in SCRIPT_SRC_RE.finditer(html_sample):
        asset_urls.append(m.group(1))
        if len(asset_urls) > 120:
            break
    for m in LINK_HREF_RE.finditer(html_sample):
        asset_urls.append(m.group(1))
        if len(asset_urls) > 200:
            break
    search_blob = "\n".join(asset_urls) + "\n" + html_sample
    for pattern, name, bucket, category, evidence in HTML_TECH_RULES:
        if pattern.search(search_blob):
            _add_tech_item(buckets, bucket, name, category, evidence)

    # 7. Enrich JS library versions into frameworks
    for m in SCRIPT_SRC_RE.finditer(html_sample):
        src = m.group(1)
        for name, _purl, pattern in JS_LIBRARY_PATTERNS:
            lm = pattern.search(src)
            if lm:
                _add_tech_item(buckets, "frameworks", name.capitalize() if name != "chart.js" else "Chart.js", "framework", "script src", lm.group(1))

    # 8. Optional pinned enthec/webappanalyzer JSON ruleset
    wa_sigs = load_webappanalyzer_signatures()
    if wa_sigs:
        _match_webappanalyzer(buckets, html_sample, lower_headers, wa_sigs)

    return {k: list(v.values()) for k, v in buckets.items()}


def _tech_stack_to_cbom_components(tech_stack: dict[str, list[dict]], existing_names: set[str]) -> list[dict]:
    comps: list[dict] = []
    for bucket, items in tech_stack.items():
        for item in items:
            name = item["name"]
            if name.lower() in existing_names:
                continue
            existing_names.add(name.lower())
            slug = re.sub(r"[^a-z0-9._-]+", "-", name.lower()).strip("-") or "component"
            comp_type = "framework" if bucket == "frameworks" else "application"
            comp: dict = {
                "type": comp_type,
                "bom-ref": f"tech:{item['category']}:{slug}",
                "name": name,
                "properties": [
                    {"name": "cbom:category", "value": item["category"]},
                    {"name": "cbom:source", "value": item["evidence"]},
                ],
            }
            if item.get("version"):
                comp["version"] = item["version"]
            comps.append(comp)
    return comps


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
    if is_https and inspect_tls is _default_inspect_tls:
        testssl_info = probe_tls_with_testssl(current_url)
        if testssl_info:
            if tls_info:
                tls_info = {
                    **tls_info,
                    **{k: v for k, v in testssl_info.items() if v is not None},
                    "certificate": testssl_info.get("certificate") or tls_info.get("certificate"),
                }
            else:
                tls_info = testssl_info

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

    tech_stack = _detect_tech_stack(response.get("body") or "", headers_lower, final_url)

    if scan_scope in {"full", "sbom_only"}:
        js_comps = _extract_js_sbom_components(response.get("body") or "", headers_lower)
        components.extend(js_comps)
        existing_names = {str(c.get("name") or "").lower() for c in js_comps}
        components.extend(_tech_stack_to_cbom_components(tech_stack, existing_names))

    if scan_scope == "full" and fetch_page is _default_fetch_page:
        zap_vulns = run_owasp_zap_baseline(final_url)
        if zap_vulns:
            existing_ids = {v.get("id") for v in vulns}
            vulns.extend(zv for zv in zap_vulns if zv.get("id") not in existing_ids)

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
        "techStack": tech_stack,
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
        "techStack": tech_stack,
        "vulnerabilities": vulns,
    }
