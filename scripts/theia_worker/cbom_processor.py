NOISY_RULE_IDS = {
    "curl-auth-header",
    "slack-webhook-url",
    "generic-api-key",
    "generic-secret",
    "basic-auth-header",
    "bearer-token",
    "password-in-url",
}


def is_noisy_secret(component: dict) -> bool:
    if component.get("type") != "cryptographic-asset":
        return False

    crypto = component.get("cryptoProperties") or {}
    asset_type = (crypto.get("assetType") or "").lower()

    # Always preserve certificates, algorithms, and protocols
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
