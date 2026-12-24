import ipaddress
import re
import urllib.parse

CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f\r\n]")
SHELL_META_RE = re.compile(r"[;|&$`<>(){}\[\]!'\"]|\\")
SHA256_DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$", re.IGNORECASE)
DOCKER_TAG_RE = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$")
DOCKER_PATH_SEG_RE = re.compile(r"^[a-z0-9]+(?:(?:[._-]|__)[a-z0-9]+)*$")
DOCKER_REGISTRY_RE = re.compile(r"^[a-zA-Z0-9.-]+(?::[0-9]{1,5})?$")
SINGLE_INT_IP_RE = re.compile(r"^(?:\d+|0x[0-9a-f]+)$", re.IGNORECASE)

VALID_TARGET_TYPES = frozenset({"repo", "docker_image", "website"})
VALID_SCAN_SCOPES = frozenset({"full", "tls_only", "headers_only", "sbom_only"})

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def _is_blocked_ip_obj(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return _is_blocked_ip_obj(addr.ipv4_mapped)
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET:
        return True
    return False


def _parse_dotted_ipv4_relaxed(host: str) -> ipaddress.IPv4Address | None:
    parts = host.split(".")
    if len(parts) != 4:
        return None
    octets: list[int] = []
    for part in parts:
        if not part:
            return None
        try:
            if part.lower().startswith("0x"):
                val = int(part, 16)
            elif part.startswith("0") and len(part) > 1 and all(c in "01234567" for c in part):
                val = int(part, 8)
            elif part.isdigit():
                val = int(part, 10)
            else:
                return None
        except ValueError:
            return None
        if val < 0 or val > 255:
            return None
        octets.append(val)
    return ipaddress.IPv4Address(".".join(str(o) for o in octets))


def is_blocked_ssrf_host(raw_host: str) -> bool:
    """Returns True if hostname or IP targets loopback, RFC1918, link-local, or internal namespaces."""
    host = str(raw_host or "").strip().lower().strip("[]").rstrip(".")
    if not host:
        return True

    if (
        host == "localhost"
        or host.endswith(".localhost")
        or host in {"metadata", "metadata.google.internal"}
        or host.endswith(".internal")
        or host.endswith(".local")
    ):
        return True

    if ":" in host:
        clean_v6 = host.split("%", 1)[0]
        try:
            return _is_blocked_ip_obj(ipaddress.IPv6Address(clean_v6))
        except ValueError:
            return True

    if SINGLE_INT_IP_RE.match(host):
        return True

    relaxed_v4 = _parse_dotted_ipv4_relaxed(host)
    if relaxed_v4 is not None:
        return _is_blocked_ip_obj(relaxed_v4)

    if "." not in host:
        return True

    return False


def validate_website_url(raw_url: str) -> tuple[bool, str]:
    """Validates a public http/https website URL for live TLS/header/SBOM scanning."""
    if not isinstance(raw_url, str):
        return False, "Website URL must be a string."
    trimmed = raw_url.strip()
    if not trimmed:
        return False, "Website URL is required."
    if len(trimmed) > 512:
        return False, "Website URL exceeds maximum length of 512 characters."
    if CONTROL_CHAR_RE.search(trimmed) or any(ch.isspace() for ch in trimmed):
        return False, "Website URL contains invalid whitespace or control characters."

    parsed = urllib.parse.urlparse(trimmed)
    if parsed.scheme not in {"http", "https"}:
        return False, "Website URL must use http:// or https://."
    if parsed.username or parsed.password:
        return False, "Website URL must not include embedded credentials."
    if not parsed.hostname:
        return False, "Website URL is missing a hostname."
    params_part = f";{parsed.params}" if parsed.params else ""
    if SHELL_META_RE.search((parsed.hostname or "") + (parsed.path or "") + params_part):
        return False, "Website URL contains disallowed characters."
    if is_blocked_ssrf_host(parsed.hostname):
        return False, "Website URL cannot target localhost, private networks, or internal hosts."
    try:
        port = parsed.port
    except ValueError:
        return False, "Website URL port is invalid."
    if port is not None and (port < 1 or port > 65535):
        return False, "Website URL port must be between 1 and 65535."

    return True, trimmed


def validate_docker_image_ref(raw_ref: str) -> tuple[bool, str]:
    """Validates a Docker/OCI image reference ([registry/][ns/]name[:tag][@sha256:digest])."""
    if not isinstance(raw_ref, str):
        return False, "Docker image reference must be a string."
    trimmed = raw_ref.strip()
    if not trimmed:
        return False, "Docker image reference is required."
    if len(trimmed) > 256:
        return False, "Docker image reference exceeds maximum length of 256 characters."
    if CONTROL_CHAR_RE.search(trimmed) or any(ch.isspace() for ch in trimmed):
        return False, "Docker image reference must not contain whitespace or control characters."
    if trimmed.startswith("-"):
        return False, "Docker image reference must not start with a hyphen."
    if SHELL_META_RE.search(trimmed):
        return False, "Docker image reference contains disallowed shell metacharacters."
    if "://" in trimmed:
        return False, "Docker image reference must not include a URL scheme."
    if ".." in trimmed:
        return False, "Docker image reference must not contain path traversal segments."

    at_parts = trimmed.split("@")
    if len(at_parts) > 2:
        return False, "Docker image reference contains multiple '@' digest separators."
    name_and_tag = at_parts[0]
    digest = at_parts[1] if len(at_parts) == 2 else None
    if digest is not None and not SHA256_DIGEST_RE.match(digest):
        return False, "Docker image digest must match sha256:<64 hex characters>."
    if not name_and_tag:
        return False, "Docker image repository name is required before '@sha256:'."

    last_slash = name_and_tag.rfind("/")
    last_colon = name_and_tag.rfind(":")
    name_part = name_and_tag
    if last_colon > last_slash:
        name_part = name_and_tag[:last_colon]
        tag = name_and_tag[last_colon + 1 :]
        if not tag or not DOCKER_TAG_RE.match(tag):
            return False, "Docker image tag is invalid."

    segments = name_part.split("/")
    if not segments or any(not s for s in segments) or len(segments) > 8:
        return False, "Docker image repository path is invalid."

    repo_segments = segments
    first = segments[0]
    if len(segments) > 1 and ("." in first or ":" in first or first.lower() == "localhost"):
        if not DOCKER_REGISTRY_RE.match(first):
            return False, "Docker registry hostname is invalid."
        reg_host = first.split(":", 1)[0]
        if is_blocked_ssrf_host(reg_host):
            return False, "Docker registry cannot target localhost or private network addresses."
        if ":" in first:
            port_num = int(first.split(":", 1)[1])
            if port_num < 1 or port_num > 65535:
                return False, "Docker registry port must be between 1 and 65535."
        repo_segments = segments[1:]

    if not repo_segments:
        return False, "Docker image repository name is required."
    for seg in repo_segments:
        if not DOCKER_PATH_SEG_RE.match(seg):
            return False, f"Docker image name segment '{seg}' is invalid."

    return True, trimmed
