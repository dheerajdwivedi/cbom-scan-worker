import csv
import datetime
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import requests

from scripts.theia_worker.cbom_processor import (
    deduplicate_cbom_components,
    enrich_cbom_pqc_status,
    evaluate_cbom_with_opa,
    filter_cbom_report,
    validate_cyclonedx_bom,
)
from scripts.theia_worker.docker_scanner import scan_docker_image
from scripts.theia_worker.website_scanner import scan_website

import glob


DEFAULT_IGNORE_PATTERNS = [
    ".git/",
    "**/node_modules/**",
    "**/vendor/**",
    "**/vectors/**",
    "**/docs/**",
    "**/doc/**",
    "**/*.md",
    "**/*.mdx",
    "**/test/**",
    "**/tests/**",
    "**/__tests__/**",
    "**/fixtures/**",
    "**/testdata/**",
    "**/mocks/**",
    "**/__mocks__/**",
    "**/*.test.*",
    "**/*.spec.*",
    "**/*_test.go",
    "**/test_*.py",
]

CSV_FIELDS = ["repo_name", "branch", "pickup_time", "finish_time", "status", "note"]


def cleanup_scan_artifacts(work_dir: str, *, prune_docker: bool = True) -> None:
    shutil.rmtree(work_dir, ignore_errors=True)
    for stale_dir in glob.glob("/tmp/scan-*"):
        shutil.rmtree(stale_dir, ignore_errors=True)
    if prune_docker:
        subprocess.run(
            ["docker", "image", "prune", "-f"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def _has_python_module(module_name: str) -> bool:
    import importlib.util

    return importlib.util.find_spec(module_name) is not None


def _has_docker_image(image_ref: str) -> bool:
    res = subprocess.run(
        ["docker", "image", "inspect", image_ref],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return res.returncode == 0


MAX_REPO_SBOM_COMPONENTS = 500


def generate_repo_sbom_components(
    repo_dir: str,
    work_dir: str,
    *,
    max_components: int = MAX_REPO_SBOM_COMPONENTS,
    run_cmd=subprocess.run,
) -> tuple[list[dict], str]:
    """Runs Syft against a cloned repository directory and returns deduplicated CycloneDX software components."""
    sbom_path = os.path.join(work_dir, "repo-sbom.cdx.json")
    try:
        res = run_cmd(
            ["syft", f"dir:{repo_dir}", "-o", f"cyclonedx-json={sbom_path}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180,
        )
    except FileNotFoundError:
        return [], "sbom=skipped (syft not installed)"
    except Exception as exc:
        return [], f"sbom=error ({redact(str(exc), '')[:80]})"

    if res.returncode != 0:
        err = redact(res.stderr or res.stdout, "")[:80]
        return [], f"sbom=failed ({err or f'exit {res.returncode}'})"

    try:
        with open(sbom_path, encoding="utf-8") as sf:
            syft_doc = json.load(sf)
    except Exception as exc:
        return [], f"sbom=error ({redact(str(exc), '')[:80]})"

    raw_components = syft_doc.get("components") if isinstance(syft_doc, dict) else []
    if not isinstance(raw_components, list):
        return [], "sbom=0"

    kept: list[dict] = []
    seen: set[str] = set()
    for comp in raw_components:
        if not isinstance(comp, dict):
            continue
        comp_type = str(comp.get("type") or "").lower()
        if comp_type in {"cryptographic-asset", "crypto"}:
            continue
        name = str(comp.get("name") or "").strip()
        if not name:
            continue
        version = str(comp.get("version") or "").strip()
        purl = str(comp.get("purl") or "").strip()
        key = purl or str(comp.get("bom-ref") or "").strip() or f"{name.lower()}@{version.lower()}"
        if key in seen:
            continue
        seen.add(key)
        kept.append(comp)
        if len(kept) >= max_components:
            break

    return kept, f"sbom={len(kept)}"


def scan_repo_sbom_vulnerabilities(
    work_dir: str,
    *,
    sbom_path: str | None = None,
    run_cmd=subprocess.run,
) -> tuple[list[dict], str]:
    """Scans a generated repo CycloneDX SBOM using OpenSSF osv-scanner (fallback: trivy sbom)."""
    target_sbom = sbom_path or os.path.join(work_dir, "repo-sbom.cdx.json")
    if not os.path.exists(target_sbom):
        return [], "cve=skipped (no sbom)"

    # 1. Primary: OpenSSF OSV-Scanner
    try:
        res = run_cmd(
            ["osv-scanner", "scan", "--format", "json", "--sbom", target_sbom],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=120,
        )
        # osv-scanner exits 0 (no vulns) or 1 (vulns found)
        if res.returncode in (0, 1) and (res.stdout or "").strip():
            doc = json.loads(res.stdout)
            vulns: list[dict] = []
            seen: set[tuple[str, str]] = set()
            for result in doc.get("results") or []:
                for pkg_entry in result.get("packages") or []:
                    pkg = pkg_entry.get("package") or {}
                    pkg_name = str(pkg.get("name") or "unknown")
                    purl = str(pkg.get("purl") or "")
                    for v in pkg_entry.get("vulnerabilities") or []:
                        vid = str(v.get("id") or "UNKNOWN")
                        key = (vid, purl or pkg_name)
                        if key in seen:
                            continue
                        seen.add(key)
                        sev = "medium"
                        db_sev = str((v.get("database_specific") or {}).get("severity") or "").lower()
                        if db_sev in {"critical", "high", "medium", "low"}:
                            sev = db_sev
                        vulns.append(
                            {
                                "id": vid,
                                "source": {"name": "OpenSSF OSV-Scanner"},
                                "ratings": [{"severity": sev, "method": "CVSSv3"}],
                                "description": str(v.get("summary") or v.get("details") or vid)[:500],
                                "recommendation": f"Upgrade {pkg_name} to a patched release.",
                                "affects": [{"ref": purl or pkg_name}],
                            }
                        )
            return vulns, f"osv={len(vulns)}"
    except FileNotFoundError:
        pass
    except Exception:
        pass

    # 2. Fallback: CNCF Trivy sbom mode
    try:
        res = run_cmd(
            ["trivy", "sbom", "--format", "json", "--quiet", target_sbom],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=120,
        )
        if res.returncode == 0 and (res.stdout or "").strip():
            doc = json.loads(res.stdout)
            vulns = []
            for result in doc.get("Results") or []:
                for v in result.get("Vulnerabilities") or []:
                    vid = str(v.get("VulnerabilityID") or "UNKNOWN")
                    pkg_name = str(v.get("PkgName") or "unknown")
                    fixed = v.get("FixedVersion")
                    purl = ((v.get("PkgIdentifier") or {}).get("PURL")) if isinstance(v.get("PkgIdentifier"), dict) else None
                    vulns.append(
                        {
                            "id": vid,
                            "source": {"name": "Trivy"},
                            "ratings": [{"severity": str(v.get("Severity") or "LOW").lower(), "method": "CVSSv3"}],
                            "description": str(v.get("Title") or v.get("Description") or vid)[:500],
                            "recommendation": f"Upgrade {pkg_name} to {fixed}" if fixed else "Review package advisory",
                            "affects": [{"ref": str(purl)}] if purl else [],
                        }
                    )
            return vulns, f"trivy-sbom={len(vulns)}"
    except FileNotFoundError:
        return [], "cve=skipped (osv-scanner/trivy not installed)"
    except Exception as exc:
        return [], f"cve=error ({redact(str(exc), '')[:60]})"

    return [], "cve=skipped"


def run_openssf_scorecard(
    repo_url: str,
    gh_token: str = "",
    *,
    run_cmd=subprocess.run,
) -> tuple[dict | None, str]:
    """Runs OpenSSF Scorecard against a GitHub repository when installed."""
    if "github.com" not in (repo_url or "").lower():
        return None, "scorecard=skipped (non-github)"
    env = {**os.environ}
    if gh_token:
        env["GITHUB_AUTH_TOKEN"] = gh_token
    try:
        res = run_cmd(
            ["scorecard", f"--repo={repo_url}", "--format=json"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=90,
        )
    except FileNotFoundError:
        return None, "scorecard=skipped (not installed)"
    except Exception as exc:
        return None, f"scorecard=error ({redact(str(exc), gh_token)[:60]})"

    if res.returncode != 0 or not (res.stdout or "").strip():
        return None, "scorecard=skipped"
    try:
        doc = json.loads(res.stdout)
        score = doc.get("score")
        checks = [
            {"name": c.get("name"), "score": c.get("score")}
            for c in (doc.get("checks") or [])[:20]
            if isinstance(c, dict)
        ]
        return {"score": score, "checks": checks}, f"scorecard={score}"
    except Exception:
        return None, "scorecard=parse-err"


def ensure_target_runtime(target_type: str, *, run_cmd=subprocess.run) -> None:
    """Ensures tools required for the given target_type are available, installing lazily only if missing."""
    if target_type == "website":
        return

    if target_type == "docker_image":
        if shutil.which("syft") and shutil.which("trivy"):
            return
        log("Syft/Trivy not pre-installed for docker_image job; installing on demand...")
        if not shutil.which("syft"):
            run_cmd(
                ["sh", "-c", "curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin"],
                check=True,
            )
        if not shutil.which("trivy"):
            run_cmd(
                ["sh", "-c", "curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin"],
                check=True,
            )
        return

    if target_type == "repo":
        if not _has_python_module("tree_sitter") or not _has_python_module("tree_sitter_language_pack"):
            log("Installing tree-sitter dependencies on demand for repo job...")
            run_cmd(["pip", "install", "-q", "tree-sitter", "tree-sitter-language-pack"], check=True)
        if not shutil.which("syft"):
            log("Syft not pre-installed for repo SBOM generation; installing on demand...")
            run_cmd(
                ["sh", "-c", "curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin"],
                check=True,
            )
        if not _has_docker_image("cbomkit-theia:local"):
            log("cbomkit-theia:local image not pre-loaded; pulling on demand for repo job...")
            pull = run_cmd(["docker", "pull", "ghcr.io/cbomkit/cbomkit-theia:latest"])
            if pull.returncode == 0:
                run_cmd(["docker", "tag", "ghcr.io/cbomkit/cbomkit-theia:latest", "cbomkit-theia:local"], check=True)
            else:
                run_cmd(
                    ["docker", "build", "-t", "cbomkit-theia:local", "https://github.com/cbomkit/cbomkit-theia.git#main"],
                    check=True,
                )


def _ensure_sonar_images(run_cmd=subprocess.run) -> None:
    if not _has_docker_image("sonarqube-crypto:local"):
        log("Building sonarqube-crypto:local on demand...")
        run_cmd(["docker", "build", "-f", "Dockerfile.sonar-crypto", "-t", "sonarqube-crypto:local", "."], check=True)
    if not _has_docker_image("sonarsource/sonar-scanner-cli:latest"):
        log("Pulling sonarsource/sonar-scanner-cli:latest on demand...")
        run_cmd(["docker", "pull", "sonarsource/sonar-scanner-cli:latest"], check=True)


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def normalize_repo_url(raw_url: str) -> str:
    raw_url = raw_url.strip().rstrip("/")
    if "://" not in raw_url and not raw_url.startswith("git@"):
        if raw_url.startswith("github.com/"):
            raw_url = f"https://{raw_url}"
        elif raw_url.count("/") == 1:
            raw_url = f"https://github.com/{raw_url}"
    return raw_url


def build_clone_url(repo_url: str, token: str) -> str:
    normalized = normalize_repo_url(repo_url)
    if not token:
        return normalized
    parsed = urllib.parse.urlparse(normalized)
    if parsed.scheme in ("http", "https") and parsed.netloc == "github.com":
        return parsed._replace(netloc=f"x-access-token:{token}@github.com").geturl()
    return normalized


def extract_repo_name(raw_url: str) -> str:
    cleaned = raw_url.strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.path:
        return parsed.path.lstrip("/")
    return cleaned


def redact(text: str, token: str) -> str:
    if not text:
        return ""
    out = " ".join(str(text).split())
    if token:
        out = out.replace(token, "***")
    return out[:500]


def write_step_summary(results: list[dict]) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path or not results:
        return
    with open(summary_path, "a", encoding="utf-8") as sf:
        sf.write("### CBOMkit-theia + Hybrid AST / Sonar-Cryptography Results\n\n")
        sf.write("| Repo Name | Branch | Pickup Time (UTC) | Finish Time (UTC) | Status | Note |\n")
        sf.write("| :--- | :--- | :--- | :--- | :--- | :--- |\n")
        for r in results:
            safe_note = r["note"].replace("|", "\\|")
            sf.write(
                f"| `{r['repo_name']}` | `{r['branch']}` | {r['pickup_time']} "
                f"| {r['finish_time']} | **{r['status']}** | {safe_note} |\n"
            )


def report_worker_failure(
    server_url: str,
    headers: dict[str, str],
    scan_id: str,
    target_type: str,
    worker_id: str,
    error_message: str,
) -> None:
    try:
        requests.post(
            f"{server_url}/api/scan/{urllib.parse.quote(scan_id, safe='')}/cbom",
            json={
                "status": "failed",
                "targetType": target_type,
                "workerId": worker_id,
                "error": error_message[:500],
            },
            headers=headers,
            timeout=30,
        )
    except Exception:
        pass


def process_non_repo_job(
    *,
    job: dict,
    server_url: str,
    headers: dict[str, str],
    work_dir: str,
    worker_id: str,
    docker_scan_fn=scan_docker_image,
    website_scan_fn=scan_website,
    post_fn=requests.post,
) -> tuple[str, str]:
    """Executes a docker_image or website scan job and posts the result to /api/scan/:id/cbom."""
    scan_id = str(job.get("scanId") or job.get("scan_id") or job.get("id") or "").strip()
    target_type = str(job.get("targetType") or job.get("target_type") or "repo").strip().lower()
    target_ref = str(
        job.get("targetRef") or job.get("target_ref") or job.get("url") or job.get("repo_url") or job.get("repoUrl") or ""
    ).strip()
    scan_options = job.get("scanOptions") if isinstance(job.get("scanOptions"), dict) else {}

    if target_type == "docker_image":
        cbom_report, stats = docker_scan_fn(target_ref, work_dir)
        resp = post_fn(
            f"{server_url}/api/scan/{urllib.parse.quote(scan_id, safe='')}/cbom",
            json={
                "cbom": cbom_report,
                "targetType": "docker_image",
                "targetRef": target_ref,
                "workerId": worker_id,
            },
            headers=headers,
            timeout=60,
        )
        if not resp.ok:
            return "FAILED_UPLOAD", f"HTTP {resp.status_code}: {redact(resp.text, '')}"
        return (
            "SUCCESS",
            f"target=docker_image, components={stats['components']}, vulns={stats['vulnerabilities']}",
        )

    if target_type == "website":
        scan_scope = str(scan_options.get("scanScope") or "full").strip().lower()
        web_res = website_scan_fn(target_ref, scan_scope=scan_scope)
        resp = post_fn(
            f"{server_url}/api/scan/{urllib.parse.quote(scan_id, safe='')}/cbom",
            json={
                "cbom": web_res["cbom"],
                "targetType": "website",
                "targetRef": web_res["finalUrl"],
                "tlsPosture": web_res["tlsPosture"],
                "vulnerabilities": web_res["vulnerabilities"],
                "workerId": worker_id,
            },
            headers=headers,
            timeout=60,
        )
        if not resp.ok:
            return "FAILED_UPLOAD", f"HTTP {resp.status_code}: {redact(resp.text, '')}"
        tls = web_res["tlsPosture"]
        return (
            "SUCCESS",
            f"target=website, tls={tls.get('protocol') or 'none'}, pqc={tls.get('pqcKeyExchangeSupported')}, vulns={len(web_res['vulnerabilities'])}",
        )

    return "FAILED_UNSUPPORTED_TARGET", f"Unsupported targetType '{target_type}'"


def main() -> None:
    server_url = os.environ["CBOM_SERVER_URL"].rstrip("/")
    headers = {"X-API-Key": os.environ["CBOM_WORKER_TOKEN"]}
    worker_id = os.environ.get("CBOM_WORKER_ID") or f"gha-theia-{os.environ.get('GITHUB_RUN_ID', 'local')}"
    results_csv = os.environ["RESULTS_CSV"]
    start_time = time.time()
    processed_count = 0
    results: list[dict] = []

    with open(results_csv, "w", newline="", encoding="utf-8") as cf:
        csv.DictWriter(cf, fieldnames=CSV_FIELDS).writeheader()

    def record_result(repo_name: str, branch: str, pickup_time: str, status: str, note: str) -> None:
        row = {
            "repo_name": repo_name,
            "branch": branch or "default",
            "pickup_time": pickup_time,
            "finish_time": utc_now(),
            "status": status,
            "note": note,
        }
        results.append(row)
        with open(results_csv, "a", newline="", encoding="utf-8") as cf:
            csv.DictWriter(cf, fieldnames=CSV_FIELDS).writerow(row)

    with open(os.environ["FIRST_SCAN_FILE"], encoding="utf-8") as f:
        first_payload = json.load(f)

    sonar_session = None
    try:
        while True:
            if time.time() - start_time > 50 * 60:
                log(
                    f"Reached 50-minute worker window after processing {processed_count} repo(s). Exiting cleanly."
                )
                break

            if first_payload is not None:
                payload = first_payload
                first_payload = None
                log("Processing scan claimed during initial queue check...")
            else:
                log("Checking queue for next repo...")
                q_resp = requests.put(
                    f"{server_url}/api/queue/scan/request-pickup",
                    headers=headers,
                    timeout=60,
                )
                if q_resp.status_code in (204, 404) or not q_resp.text.strip():
                    log(f"Queue empty. Finished! Total repos scanned: {processed_count}.")
                    break
                q_resp.raise_for_status()
                payload = q_resp.json()

            pickup_time = utc_now()
            job = payload.get("scan") or payload.get("job") or payload
            target_type = str(job.get("targetType") or job.get("target_type") or "repo").strip().lower()
            repo_url = job.get("url") or job.get("repo_url") or job.get("repoUrl") or ""
            target_ref = str(job.get("targetRef") or job.get("target_ref") or repo_url).strip()
            branch = job.get("branch") or ""
            scan_id = job.get("scanId") or job.get("scan_id") or job.get("id") or ""
            gh_token = job.get("githubToken") or ""

            if not target_ref or not scan_id:
                log(f"No actionable scan in response: {payload}. Exiting.")
                break

            if target_type != "repo":
                log(f"Picked up {target_type} target {target_ref} (scan_id: {scan_id})")
                work_dir = tempfile.mkdtemp(prefix=f"scan-{scan_id}-")
                try:
                    ensure_target_runtime(target_type)
                    status, note = process_non_repo_job(
                        job=job,
                        server_url=server_url,
                        headers=headers,
                        work_dir=work_dir,
                        worker_id=worker_id,
                    )
                    if status == "SUCCESS":
                        processed_count += 1
                        log(f"{target_type} scan complete: {note}")
                    else:
                        log(f"{target_type} scan failed ({status}): {note}")
                        report_worker_failure(server_url, headers, scan_id, target_type, worker_id, note)
                    record_result(target_ref, target_type, pickup_time, status, note)
                except Exception as exc:
                    err_note = redact(str(exc), gh_token)
                    log(f"Unexpected error processing {target_type} {target_ref}: {err_note}")
                    report_worker_failure(server_url, headers, scan_id, target_type, worker_id, err_note)
                    record_result(target_ref, target_type, pickup_time, "ERROR", err_note)
                finally:
                    cleanup_scan_artifacts(work_dir, prune_docker=(target_type == "docker_image"))
                continue

            repo_name = extract_repo_name(repo_url)
            log(f"Picked up {repo_name} (scan_id: {scan_id}, branch: {branch or 'default'})")
            work_dir = tempfile.mkdtemp(prefix=f"scan-{scan_id}-")
            repo_dir = os.path.join(work_dir, "repo")

            try:
                ensure_target_runtime("repo")
                from scripts.theia_worker.ast_scanner import scan_repository_ast
                from scripts.theia_worker.sonar_crypto_scanner import (
                    SonarCryptoSession,
                    should_run_sonar_crypto,
                )

                clone_url = build_clone_url(repo_url, gh_token)
                git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}

                log("Cloning repository...")
                clone_cmd = ["git", "clone", "--depth", "1"]
                if branch:
                    clone_cmd += ["--branch", branch]
                clone_cmd += ["--", clone_url, repo_dir]

                clone_res = subprocess.run(
                    clone_cmd,
                    env=git_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )

                effective_branch = branch or "default"
                if clone_res.returncode != 0 and branch and "Remote branch" in clone_res.stderr:
                    log(f"Branch '{branch}' not found; retrying default branch...")
                    clone_res = subprocess.run(
                        ["git", "clone", "--depth", "1", "--", clone_url, repo_dir],
                        env=git_env,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                    if clone_res.returncode == 0:
                        effective_branch = "default (fallback)"

                if clone_res.returncode != 0:
                    err_note = redact(clone_res.stderr or clone_res.stdout, gh_token)
                    log(f"Clone failed for {repo_name} (exit {clone_res.returncode}): {err_note}")
                    record_result(repo_name, branch, pickup_time, "FAILED_CLONE", err_note)
                    continue

                extra_ignores = job.get("ignorePatterns") or []
                ignore_patterns = DEFAULT_IGNORE_PATTERNS + [
                    p.strip() for p in extra_ignores if isinstance(p, str) and p.strip()
                ]
                ignore_args = []
                for pattern in ignore_patterns:
                    ignore_args.extend(["--ignore", pattern])

                log("Running cbomkit-theia dir scan in Docker...")
                scan_proc = subprocess.run(
                    [
                        "docker",
                        "run",
                        "--rm",
                        "-v",
                        f"{repo_dir}:/repo:ro",
                        "cbomkit-theia:local",
                        "dir",
                        "/repo",
                        *ignore_args,
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )

                if scan_proc.returncode != 0:
                    err_note = redact(scan_proc.stderr or scan_proc.stdout, gh_token)
                    log(f"Scan failed for {repo_name} (exit {scan_proc.returncode}): {err_note}")
                    record_result(repo_name, effective_branch, pickup_time, "FAILED_SCAN", err_note)
                    continue

                cbom_report = json.loads(scan_proc.stdout)
                if not isinstance(cbom_report.get("components"), list):
                    cbom_report["components"] = []
                if not isinstance(cbom_report.get("dependencies"), list):
                    cbom_report["dependencies"] = []

                run_sonar, primary_lang = should_run_sonar_crypto(repo_dir, job)
                sonar_note = "sonar=skipped"
                if run_sonar:
                    _ensure_sonar_images()
                    if sonar_session is None:
                        sonar_session = SonarCryptoSession()
                        sonar_session.__enter__()
                    log(
                        f"Primary language '{primary_lang}' eligible for deep data-flow audit; "
                        f"running sonar-cryptography on shared SonarQube instance..."
                    )
                    safe_proj_key = re.sub(r"[^A-Za-z0-9_.:-]", "_", f"cbom-{scan_id}")
                    sonar_comps, sonar_deps, sonar_note = sonar_session.scan_repo(
                        repo_dir,
                        work_dir,
                        project_key=safe_proj_key,
                    )
                    cbom_report["components"].extend(sonar_comps)
                    cbom_report["dependencies"].extend(sonar_deps)

                ast_components = scan_repository_ast(repo_dir)
                cbom_report["components"].extend(ast_components)

                sbom_components, sbom_note = generate_repo_sbom_components(repo_dir, work_dir)
                if sbom_components:
                    cbom_report["components"].extend(sbom_components)

                sbom_vulns, cve_note = scan_repo_sbom_vulnerabilities(work_dir)
                if sbom_vulns:
                    cbom_report.setdefault("vulnerabilities", []).extend(sbom_vulns)

                scorecard_data, scorecard_note = run_openssf_scorecard(repo_url, gh_token)
                if scorecard_data:
                    meta_props = cbom_report.setdefault("metadata", {}).setdefault("properties", [])
                    if scorecard_data.get("score") is not None:
                        meta_props.append({"name": "openssf:scorecardScore", "value": str(scorecard_data["score"])})

                cbom_report, filtered_count = filter_cbom_report(cbom_report)
                cbom_report, merged_count = deduplicate_cbom_components(cbom_report)
                cbom_report, pqc_counts = enrich_cbom_pqc_status(cbom_report)

                opa_violations, opa_note = evaluate_cbom_with_opa(cbom_report, work_dir)
                if opa_violations:
                    meta_props = cbom_report.setdefault("metadata", {}).setdefault("properties", [])
                    meta_props.append({"name": "opa:pqcViolations", "value": str(len(opa_violations))})

                cdx_valid, cdx_note = validate_cyclonedx_bom(cbom_report, work_dir)

                components_count = len(cbom_report.get("components", []))
                log(
                    f"Scan complete for {repo_name}: "
                    f"components={components_count} "
                    f"({sonar_note}, ast={len(ast_components)}, {sbom_note}, {cve_note}, {scorecard_note}, {opa_note}, {cdx_note}, "
                    f"filtered={filtered_count}, deduped={merged_count}, "
                    f"safe={pqc_counts['quantum-safe']}, vuln={pqc_counts['quantum-vulnerable']}, broken={pqc_counts['broken']})"
                )

                log(f"Uploading CBOM to {server_url}/api/scan/{scan_id}/upload-cbom...")
                submit_resp = requests.post(
                    f"{server_url}/api/scan/{scan_id}/upload-cbom",
                    json={
                        "cbomJson": cbom_report,
                        "fileName": f"{scan_id}.json",
                    },
                    headers=headers,
                    timeout=30,
                )
                if not submit_resp.ok:
                    err_note = f"HTTP {submit_resp.status_code}: {redact(submit_resp.text, gh_token)}"
                    log(f"Upload failed: {err_note}")
                    record_result(repo_name, effective_branch, pickup_time, "FAILED_UPLOAD", err_note)
                    continue

                processed_count += 1
                log(f"Uploaded successfully (HTTP {submit_resp.status_code}).")
                record_result(
                    repo_name,
                    effective_branch,
                    pickup_time,
                    "SUCCESS",
                    f"components={components_count}, {sonar_note}, ast={len(ast_components)}, {sbom_note}, {cve_note}, {cdx_note}, safe={pqc_counts['quantum-safe']}, vuln={pqc_counts['quantum-vulnerable']}, broken={pqc_counts['broken']}",
                )

            except Exception as exc:
                err_note = redact(str(exc), gh_token)
                log(f"Unexpected error processing {repo_name}: {err_note}")
                record_result(repo_name, branch, pickup_time, "ERROR", err_note)
            finally:
                cleanup_scan_artifacts(work_dir, prune_docker=True)
    finally:
        if sonar_session is not None:
            sonar_session.__exit__(None, None, None)
        write_step_summary(results)


if __name__ == "__main__":
    main()
