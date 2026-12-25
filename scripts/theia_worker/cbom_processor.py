import datetime
import json
import os
import re
import subprocess

NOISY_RULE_IDS = {
    "curl-auth-header",
    "slack-webhook-url",
    "generic-api-key",
    "generic-secret",
    "basic-auth-header",
    "bearer-token",
    "password-in-url",
}

BROKEN_TOKENS = {
    "md5",
    "sha1",
    "sha-1",
    "des",
    "3des",
    "desede",
    "rc4",
    "arc4",
    "arcfour",
    "rc2",
    "blowfish",
    "idea",
    "ecb",
    "sslv2",
    "sslv3",
    "tls-1.0",
    "tls-1.1",
    "tlsv1.0",
    "tlsv1.1",
    "non-csprng",
    "sha1withrsa",
    "md5withrsa",
    "ecdsa-with-sha1",
}

BROKEN_TOKENS_RE = re.compile(
    r"(?<![a-z0-9])(?:" + "|".join(re.escape(t) for t in sorted(BROKEN_TOKENS, key=len, reverse=True)) + r")(?![a-z0-9])",
    re.IGNORECASE,
)

PQC_SAFE_ASYMMETRIC = {
    "ml-kem",
    "mlkem",
    "kyber",
    "ml-dsa",
    "mldsa",
    "dilithium",
    "slh-dsa",
    "slhdsa",
    "sphincs",
    "fn-dsa",
    "falcon",
    "xmss",
    "lms",
    "hss",
}

QUANTUM_VULNERABLE_ASYMMETRIC = {
    "rsa",
    "ecdsa",
    "ecdh",
    "ecdhe",
    "ed25519",
    "ed448",
    "x25519",
    "x448",
    "dsa",
    "dh",
    "diffie-hellman",
    "elgamal",
    "secp256r1",
    "secp384r1",
    "secp521r1",
    "secp256k1",
    "prime256v1",
    "p-256",
    "p-384",
    "p-521",
}


def is_noisy_secret(component: dict) -> bool:
    if component.get("type") != "cryptographic-asset":
        return False

    crypto = component.get("cryptoProperties") or {}
    asset_type = (crypto.get("assetType") or "").lower()

    if asset_type in {"certificate", "algorithm", "protocol"}:
        return False

    name = (component.get("name") or "").lower()
    if any(rule in name for rule in NOISY_RULE_IDS):
        return True

    for prop in component.get("properties") or []:
        val = (prop.get("value") or "").lower()
        if any(rule in val for rule in NOISY_RULE_IDS):
            return True

    if asset_type == "related-crypto-material":
        rcm = crypto.get("relatedCryptoMaterialProperties") or {}
        mat_type = (rcm.get("type") or "").lower()
        if mat_type in {"token", "password"}:
            return True

    return False


def filter_cbom_report(cbom: dict) -> tuple[dict, int]:
    original_components = cbom.get("components") or []
    kept_components = []
    removed_refs = set()

    for comp in original_components:
        if is_noisy_secret(comp):
            if comp.get("bom-ref"):
                removed_refs.add(comp["bom-ref"])
        else:
            kept_components.append(comp)

    cbom["components"] = kept_components

    if removed_refs and isinstance(cbom.get("dependencies"), list):
        cleaned_deps = []
        for dep in cbom["dependencies"]:
            ref = dep.get("ref")
            if ref in removed_refs:
                continue
            if isinstance(dep.get("dependsOn"), list):
                dep["dependsOn"] = [d for d in dep["dependsOn"] if d not in removed_refs]
            cleaned_deps.append(dep)
        cbom["dependencies"] = cleaned_deps

    return cbom, len(removed_refs)


def get_crypto_fingerprint(component: dict) -> tuple | None:
    if component.get("type") != "cryptographic-asset":
        return None

    crypto = component.get("cryptoProperties") or {}
    asset_type = (crypto.get("assetType") or "").lower()
    name = (component.get("name") or "").strip().lower()

    if asset_type == "certificate":
        cert = crypto.get("certificateProperties") or {}
        serial = (cert.get("serialNumber") or "").strip().lower()
        subject = (cert.get("subjectName") or "").strip().lower()
        issuer = (cert.get("issuerName") or "").strip().lower()
        valid_from = (cert.get("notValidBefore") or "").strip()
        valid_to = (cert.get("notValidAfter") or "").strip()
        if serial or subject:
            return ("certificate", serial, subject, issuer, valid_from, valid_to)
        return ("certificate", name)

    if asset_type == "algorithm":
        algo = crypto.get("algorithmProperties") or {}
        return (
            "algorithm",
            name,
            (algo.get("primitive") or "").lower(),
            (algo.get("mode") or "").lower(),
            (algo.get("padding") or "").lower(),
            str(algo.get("parameterSetIdentifier") or "").lower(),
            (algo.get("curve") or "").lower(),
        )

    if asset_type == "protocol":
        proto = crypto.get("protocolProperties") or {}
        ciphers = tuple(
            sorted(
                (c.get("name") or "").lower()
                for c in (proto.get("cipherSuites") or [])
                if isinstance(c, dict)
            )
        )
        return (
            "protocol",
            (proto.get("type") or name).lower(),
            (proto.get("version") or "").lower(),
            ciphers,
        )

    if asset_type == "related-crypto-material":
        rcm = crypto.get("relatedCryptoMaterialProperties") or {}
        mat_id = (rcm.get("id") or "").strip()
        if mat_id:
            return (
                "related-crypto-material",
                (rcm.get("type") or "").lower(),
                mat_id,
            )

    return None


def merge_occurrences(target_comp: dict, source_comp: dict) -> None:
    src_occ = ((source_comp.get("evidence") or {}).get("occurrences")) or []
    if not src_occ:
        return

    evidence = target_comp.setdefault("evidence", {})
    tgt_occ = evidence.setdefault("occurrences", [])

    seen_occ = {
        (o.get("location"), o.get("line"), o.get("offset"), o.get("symbol"))
        for o in tgt_occ
        if isinstance(o, dict)
    }

    for occ in src_occ:
        if not isinstance(occ, dict):
            continue
        key = (occ.get("location"), occ.get("line"), occ.get("offset"), occ.get("symbol"))
        if key not in seen_occ:
            seen_occ.add(key)
            tgt_occ.append(occ)


def deduplicate_cbom_components(cbom: dict) -> tuple[dict, int]:
    components = cbom.get("components") or []
    canonical_map: dict[tuple, dict] = {}
    ref_remap: dict[str, str] = {}
    deduped_components: list[dict] = []
    merged_count = 0

    for comp in components:
        fp = get_crypto_fingerprint(comp)
        if fp is None:
            deduped_components.append(comp)
            continue

        if fp not in canonical_map:
            canonical_map[fp] = comp
            deduped_components.append(comp)
        else:
            primary = canonical_map[fp]
            merge_occurrences(primary, comp)
            old_ref = comp.get("bom-ref")
            new_ref = primary.get("bom-ref")
            if old_ref and new_ref and old_ref != new_ref:
                ref_remap[old_ref] = new_ref
            merged_count += 1

    cbom["components"] = deduped_components

    if ref_remap and isinstance(cbom.get("dependencies"), list):
        merged_deps: dict[str, set[str]] = {}
        dep_order: list[str] = []

        for dep in cbom["dependencies"]:
            raw_ref = dep.get("ref")
            if not raw_ref:
                continue
            canonical_ref = ref_remap.get(raw_ref, raw_ref)
            if canonical_ref not in merged_deps:
                merged_deps[canonical_ref] = set()
                dep_order.append(canonical_ref)

            for child_ref in dep.get("dependsOn") or []:
                canonical_child = ref_remap.get(child_ref, child_ref)
                if canonical_child != canonical_ref:
                    merged_deps[canonical_ref].add(canonical_child)

        cbom["dependencies"] = [
            {
                "ref": ref,
                **({"dependsOn": sorted(merged_deps[ref])} if merged_deps[ref] else {}),
            }
            for ref in dep_order
        ]

    return cbom, merged_count


def _extract_bit_size(text: str, explicit_size: int | str | None = None) -> int | None:
    if isinstance(explicit_size, int) and explicit_size > 0:
        return explicit_size
    if isinstance(explicit_size, str):
        m = re.search(r"\b(56|64|112|128|160|168|192|224|256|384|512|1024|2048|3072|4096|8192)\b", explicit_size)
        if m:
            return int(m.group(1))
    m = re.search(r"\b(56|64|112|128|160|168|192|224|256|384|512|1024|2048|3072|4096|8192)\b", text)
    return int(m.group(1)) if m else None


def classify_pqc_readiness(component: dict) -> tuple[str, str, str, int]:
    """
    Evaluates a CycloneDX cryptographic-asset against NIST IR 8547 / SP 800-131A / FIPS 203-205.
    Returns: (status, reason, nist_guidance, nist_quantum_security_level)
    """
    crypto = component.get("cryptoProperties") or {}
    asset_type = (crypto.get("assetType") or "").lower()
    name = (component.get("name") or "").strip().lower()

    algo = crypto.get("algorithmProperties") or {}
    cert = crypto.get("certificateProperties") or {}
    proto = crypto.get("protocolProperties") or {}
    rcm = crypto.get("relatedCryptoMaterialProperties") or {}

    primitive = (algo.get("primitive") or "").lower()
    mode = (algo.get("mode") or "").lower()
    curve = (algo.get("curve") or "").lower()
    param_set = algo.get("parameterSetIdentifier")
    sig_algo = (cert.get("signatureAlgorithmRef") or "").lower()
    proto_ver = (proto.get("version") or "").lower()
    mat_size = rcm.get("size")

    combined = " ".join(filter(None, [name, primitive, mode, curve, sig_algo, proto_ver]))
    bits = _extract_bit_size(combined, param_set if param_set is not None else mat_size)

    if mode == "ecb" or BROKEN_TOKENS_RE.search(combined):
        return (
            "broken",
            f"Uses disallowed or cryptographically broken primitive/mode ({component.get('name', name)})",
            "Replace immediately per NIST SP 800-131A Rev. 2 (use AES-256-GCM, SHA-256/384, or TLS 1.3)",
            0,
        )

    if asset_type == "certificate" and cert.get("notValidAfter"):
        try:
            expiry_str = cert["notValidAfter"].replace("Z", "+00:00")
            expiry = datetime.datetime.fromisoformat(expiry_str)
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=datetime.timezone.utc)
            if expiry < datetime.datetime.now(datetime.timezone.utc):
                return (
                    "broken",
                    f"X.509 certificate expired on {cert['notValidAfter']}",
                    "Renew certificate with a valid validity period and PQC/hybrid signature chain",
                    0,
                )
        except ValueError:
            pass

    if any(pqc in combined for pqc in PQC_SAFE_ASYMMETRIC):
        level = 5 if any(k in combined for k in ("1024", "87", "256f", "256s")) else (
            3 if any(k in combined for k in ("768", "65", "192f", "192s")) else 1
        )
        return (
            "quantum-safe",
            f"NIST-standardized PQC primitive ({component.get('name', name)})",
            "Compliant with NIST FIPS 203/204/205 post-quantum standards",
            level,
        )

    is_asymmetric = (
        primitive in {"asymmetric", "key-agree", "signature", "pke", "kem"}
        or any(asym in combined for asym in QUANTUM_VULNERABLE_ASYMMETRIC)
        or asset_type == "certificate"
        or (asset_type == "related-crypto-material" and (rcm.get("type") or "").lower() in {"private-key", "public-key"})
    )
    if is_asymmetric:
        if any(k in combined for k in ("rsa", "dsa", "dh", "diffie-hellman")) and bits is not None and bits < 2048:
            return (
                "broken",
                f"Asymmetric key size {bits}-bit is below the 2048-bit minimum",
                "Upgrade key size to >= 2048-bit immediately and plan migration to ML-KEM / ML-DSA",
                0,
            )
        return (
            "quantum-vulnerable",
            f"Asymmetric cryptography ({component.get('name', name)}) is vulnerable to Shor's algorithm on a CRQC",
            "Migrate key exchange to ML-KEM (FIPS 203) and signatures to ML-DSA (FIPS 204) / SLH-DSA (FIPS 205) per NIST IR 8547",
            0,
        )

    if primitive in {"hash", "xof", "mac"} or any(h in combined for h in ("sha-", "sha2", "sha3", "blake", "hmac", "kmac")):
        if bits is not None and bits < 256:
            return (
                "quantum-vulnerable",
                f"{bits}-bit hash/MAC offers less than 128-bit post-quantum security",
                "Upgrade to SHA-256, SHA-384, SHA-512, or SHA3-256+ for >= 128-bit PQ security",
                0,
            )
        return (
            "quantum-safe",
            f"Hash/MAC primitive ({component.get('name', name)}) retains >= 128-bit post-quantum security",
            "Quantum-safe for hashing/integrity; pair with ML-DSA/SLH-DSA when used for digital signatures",
            1,
        )

    if primitive in {"block-cipher", "stream-cipher", "ae"} or any(s in combined for s in ("aes", "chacha20", "camellia")):
        if bits is not None and bits < 128:
            return (
                "broken",
                f"Symmetric key length {bits}-bit is below 128-bit classical security",
                "Migrate to AES-256-GCM or ChaCha20-Poly1305",
                0,
            )
        if bits is not None and bits < 256:
            return (
                "quantum-vulnerable",
                f"128-bit symmetric key ({component.get('name', name)}) drops to 64-bit effective security under Grover's algorithm",
                "Upgrade to 256-bit keys (AES-256-GCM) to maintain 128-bit post-quantum security",
                0,
            )
        return (
            "quantum-safe",
            f"256-bit symmetric cipher ({component.get('name', name)}) retains 128-bit security against Grover's algorithm",
            "Compliant with NIST post-quantum symmetric key guidance (AES-256)",
            1,
        )

    if asset_type == "protocol" or primitive == "protocol":
        return (
            "quantum-vulnerable",
            f"Protocol ({component.get('name', name)}) relies on classical ECDHE/RSA key exchange unless hybrid PQC is enabled",
            "Enable hybrid PQ key exchange (e.g., X25519MLKEM768) in TLS 1.3",
            0,
        )

    return (
        "quantum-vulnerable",
        f"Unclassified cryptographic asset ({component.get('name', name)}); requires manual PQC review",
        "Verify underlying primitive and migrate asymmetric key establishment/signatures to NIST PQC standards",
        0,
    )


def enrich_cbom_pqc_status(cbom: dict) -> tuple[dict, dict[str, int]]:
    """Annotates every CycloneDX cryptographic-asset component with NIST PQC readiness status."""
    counts = {"quantum-safe": 0, "quantum-vulnerable": 0, "broken": 0}

    for comp in cbom.get("components") or []:
        if comp.get("type") != "cryptographic-asset":
            continue

        status, reason, guidance, nist_level = classify_pqc_readiness(comp)
        counts[status] = counts.get(status, 0) + 1

        crypto = comp.setdefault("cryptoProperties", {})
        if (crypto.get("assetType") or "").lower() == "algorithm":
            algo_props = crypto.setdefault("algorithmProperties", {})
            algo_props["nistQuantumSecurityLevel"] = nist_level

        existing_props = [
            p for p in (comp.get("properties") or [])
            if p.get("name") not in {"pqc:status", "pqc:reason", "pqc:nist-guidance"}
        ]
        existing_props.extend(
            [
                {"name": "pqc:status", "value": status},
                {"name": "pqc:reason", "value": reason},
                {"name": "pqc:nist-guidance", "value": guidance},
            ]
        )
        comp["properties"] = existing_props

    return cbom, counts


def validate_cyclonedx_bom(
    cbom: dict,
    work_dir: str,
    *,
    spec_version: str = "v1_6",
    run_cmd=subprocess.run,
) -> tuple[bool, str]:
    """Validates a CycloneDX BOM using OWASP cyclonedx-cli if installed."""
    bom_path = os.path.join(work_dir, "validate-bom.cdx.json")
    try:
        with open(bom_path, "w", encoding="utf-8") as bf:
            json.dump(cbom, bf)
    except Exception as exc:
        return True, f"cdx-validate=skipped ({str(exc)[:60]})"

    try:
        res = run_cmd(
            [
                "cyclonedx",
                "validate",
                "--input-file",
                bom_path,
                "--input-version",
                spec_version,
                "--fail-on-errors",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
        )
    except FileNotFoundError:
        return True, "cdx-validate=skipped (cyclonedx-cli not installed)"
    except Exception as exc:
        return True, f"cdx-validate=error ({str(exc)[:60]})"

    if res.returncode == 0:
        return True, f"cdx-validate=ok ({spec_version})"
    err = " ".join((res.stderr or res.stdout or "").split())[:120]
    return False, f"cdx-validate=failed ({err or f'exit {res.returncode}'})"


def evaluate_cbom_with_opa(
    cbom: dict,
    work_dir: str,
    *,
    policy_path: str | None = None,
    run_cmd=subprocess.run,
) -> tuple[list[dict], str]:
    """Evaluates a CycloneDX CBOM against CNCF OPA Rego policies (NIST SP 800-131A / FIPS 203-205)."""
    resolved_policy = policy_path or os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "policies",
        "pqc_compliance.rego",
    )
    if not os.path.exists(resolved_policy):
        return [], "opa=skipped (policy not found)"

    input_path = os.path.join(work_dir, "opa-input.cdx.json")
    try:
        with open(input_path, "w", encoding="utf-8") as inf:
            json.dump(cbom, inf)
    except Exception as exc:
        return [], f"opa=skipped ({str(exc)[:60]})"

    try:
        res = run_cmd(
            [
                "opa",
                "eval",
                "--format",
                "json",
                "-d",
                resolved_policy,
                "-i",
                input_path,
                "data.cbom.pqc.violations",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
        )
    except FileNotFoundError:
        return [], "opa=skipped (opa not installed)"
    except Exception as exc:
        return [], f"opa=error ({str(exc)[:60]})"

    if res.returncode != 0:
        err = " ".join((res.stderr or res.stdout or "").split())[:80]
        return [], f"opa=failed ({err or f'exit {res.returncode}'})"

    try:
        data = json.loads(res.stdout or "{}")
        expressions = ((data.get("result") or [{}])[0]).get("expressions") or [{}]
        violations = expressions[0].get("value") or []
        if not isinstance(violations, list):
            violations = []
        return violations, f"opa=ok (violations={len(violations)})"
    except Exception as exc:
        return [], f"opa=parse-err ({str(exc)[:60]})"
