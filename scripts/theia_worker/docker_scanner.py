import datetime
import json
import os
import re
import subprocess
from typing import Callable

from scripts.theia_worker.cbom_processor import (
    deduplicate_cbom_components,
    enrich_cbom_pqc_status,
    filter_cbom_report,
    validate_cyclonedx_bom,
)
from scripts.theia_worker.target_validators import validate_docker_image_ref

DEFAULT_MAX_DOCKER_IMAGE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB

CRYPTO_LIB_RE = re.compile(
    r"(openssl|libssl|libcrypto|boringssl|libressl|gnutls|nss|cryptography|bouncycastle|mbedtls|wolfssl|libsodium|certifi|ca-certificates)",
    re.IGNORECASE,
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_embedded_crypto_assets(components: list[dict], image_ref: str) -> list[dict]:
    extras: list[dict] = []
    seen: set[str] = set()
    for comp in components:
        if not isinstance(comp, dict) or comp.get("type") == "cryptographic-asset":
            continue
        name = str(comp.get("name") or "").strip()
        if not name or not CRYPTO_LIB_RE.search(name):
            continue
        version = str(comp.get("version") or "unknown").strip()
        bom_ref = f"crypto:{name.lower()}:{version}"
        if bom_ref in seen:
            continue
        seen.add(bom_ref)
        extras.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": bom_ref,
                "name": f"{name} (embedded crypto library)",
                **({"version": version} if version and version != "unknown" else {}),
                "cryptoProperties": {"assetType": "related-crypto-material"},
                "properties": [
                    {"name": "cbom:source", "value": "docker-image-sbom-hint"},
                    {"name": "cbom:imageRef", "value": image_ref},
                ],
            }
        )
    return extras


def build_unified_docker_cbom(
    image_ref: str,
    syft_doc: dict,
    trivy_doc: dict,
) -> tuple[dict, dict]:
    """Merges Syft CycloneDX SBOM and Trivy JSON vulnerabilities into a CycloneDX 1.6 CBOM."""
    components = list(syft_doc.get("components") or []) if isinstance(syft_doc, dict) else []
    components.extend(_extract_embedded_crypto_assets(components, image_ref))

    vulns: list[dict] = []
    for res in (trivy_doc.get("Results") or []) if isinstance(trivy_doc, dict) else []:
        for v in res.get("Vulnerabilities") or []:
            if not isinstance(v, dict):
                continue
            pkg_name = str(v.get("PkgName") or "unknown")
            fixed = v.get("FixedVersion")
            purl = (v.get("PkgIdentifier") or {}).get("PURL") if isinstance(v.get("PkgIdentifier"), dict) else None
            vulns.append(
                {
                    "id": str(v.get("VulnerabilityID") or "UNKNOWN"),
                    "source": {"name": "Trivy"},
                    "ratings": [
                        {
                            "severity": str(v.get("Severity") or "LOW").lower(),
                            "method": "CVSSv3",
                        }
                    ],
                    "description": str(v.get("Title") or v.get("Description") or v.get("VulnerabilityID") or "")[:500],
                    "recommendation": (
                        f"Upgrade {pkg_name} to {fixed}" if fixed else "Review package advisory"
                    ),
                    "affects": [{"ref": str(purl)}] if purl else [],
                }
            )

    syft_meta = syft_doc.get("metadata") if isinstance(syft_doc, dict) and isinstance(syft_doc.get("metadata"), dict) else {}
    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            **syft_meta,
            "timestamp": _utc_now(),
            "component": {"type": "container", "name": image_ref},
            "properties": [
                {"name": "cbom:targetType", "value": "docker_image"},
                {"name": "cbom:scannerTools", "value": "Syft,Trivy"},
            ],
        },
        "components": components,
        "vulnerabilities": vulns,
    }

    cbom, filtered = filter_cbom_report(cbom)
    cbom, merged = deduplicate_cbom_components(cbom)
    cbom, pqc_counts = enrich_cbom_pqc_status(cbom)

    stats = {
        "components": len(cbom.get("components") or []),
        "vulnerabilities": len(cbom.get("vulnerabilities") or []),
        "filtered": filtered,
        "deduped": merged,
        "pqc": pqc_counts,
    }
    return cbom, stats


def verify_docker_image_signature(
    image_ref: str,
    *,
    run_cmd=subprocess.run,
) -> tuple[bool, str]:
    """Verifies OCI image signature via CNCF Sigstore cosign when installed (best-effort)."""
    try:
        res = run_cmd(
            ["cosign", "verify", "--", image_ref],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=45,
        )
    except FileNotFoundError:
        return False, "cosign=skipped (not installed)"
    except Exception as exc:
        return False, f"cosign=error ({str(exc)[:60]})"

    if res.returncode == 0:
        return True, "cosign=verified"
    return False, "cosign=unverified"


def scan_docker_image(
    target_ref: str,
    work_dir: str,
    *,
    max_image_bytes: int | None = None,
    run_cmd: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> tuple[dict, dict]:
    """Pulls and scans a public OCI/Docker image using Syft + Trivy into CycloneDX 1.6."""
    ok, validated = validate_docker_image_ref(target_ref)
    if not ok:
        raise ValueError(validated)

    limit_bytes = (
        max_image_bytes
        if max_image_bytes is not None
        else int(os.environ.get("MAX_DOCKER_IMAGE_BYTES", str(DEFAULT_MAX_DOCKER_IMAGE_BYTES)))
    )

    sbom_path = os.path.join(work_dir, "docker-sbom.cdx.json")
    trivy_path = os.path.join(work_dir, "docker-trivy.json")

    pull_res = run_cmd(
        ["docker", "pull", "--", validated],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=120,
    )
    if pull_res.returncode != 0:
        err = (pull_res.stderr or pull_res.stdout or "docker pull failed").strip()[:300]
        raise RuntimeError(f"Docker pull failed: {err}")

    try:
        size_res = run_cmd(
            ["docker", "image", "inspect", "--format={{.Size}}", "--", validated],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
        if size_res.returncode != 0:
            raise RuntimeError("Docker image inspect failed.")
        raw_size = (size_res.stdout or "0").strip()
        image_size = int(raw_size) if raw_size.isdigit() else 0
        if image_size > limit_bytes:
            raise ValueError(
                f"Docker image size ({image_size} bytes) exceeds maximum limit ({limit_bytes} bytes)."
            )

        syft_res = run_cmd(
            ["syft", f"docker:{validated}", "-o", f"cyclonedx-json={sbom_path}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180,
        )
        if syft_res.returncode != 0:
            err = (syft_res.stderr or syft_res.stdout or "syft failed").strip()[:300]
            raise RuntimeError(f"Syft scan failed: {err}")

        trivy_res = run_cmd(
            ["trivy", "image", "--format", "json", "--quiet", "--output", trivy_path, "--", validated],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180,
        )
        if trivy_res.returncode != 0:
            err = (trivy_res.stderr or trivy_res.stdout or "trivy failed").strip()[:300]
            raise RuntimeError(f"Trivy scan failed: {err}")

        with open(sbom_path, encoding="utf-8") as sf:
            syft_doc = json.load(sf)
        with open(trivy_path, encoding="utf-8") as tf:
            trivy_doc = json.load(tf)

        cbom, stats = build_unified_docker_cbom(validated, syft_doc, trivy_doc)
        sig_verified, sig_note = verify_docker_image_signature(validated, run_cmd=run_cmd)
        cdx_valid, cdx_note = validate_cyclonedx_bom(cbom, work_dir, run_cmd=run_cmd)
        meta_props = cbom.setdefault("metadata", {}).setdefault("properties", [])
        meta_props.append({"name": "cbom:cosignVerified", "value": "true" if sig_verified else "false"})
        stats["cosign"] = sig_note
        stats["cdxValidate"] = cdx_note
        stats["cdxValid"] = cdx_valid
        return cbom, stats
    finally:
        run_cmd(
            ["docker", "rmi", "-f", "--", validated],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
