import datetime
import io
import json
import os
import stat
import sys
import tempfile
import types
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

# Ensure repo root is importable
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Allow importing ast_scanner/runner even when tree_sitter wheels are not installed locally
if "tree_sitter" not in sys.modules:
    fake_ts = types.ModuleType("tree_sitter")
    fake_ts.Parser = object
    sys.modules["tree_sitter"] = fake_ts
if "tree_sitter_language_pack" not in sys.modules:
    fake_tslp = types.ModuleType("tree_sitter_language_pack")
    fake_tslp.get_parser = lambda _lang: None
    fake_tslp.get_language = lambda _lang: None
    sys.modules["tree_sitter_language_pack"] = fake_tslp

from scripts.theia_worker import (
    ast_scanner,
    cbom_processor,
    docker_scanner,
    queue_check,
    runner,
    sonar_crypto_scanner,
    target_validators,
    website_scanner,
)


class TestCbomProcessor(unittest.TestCase):
    def test_filter_noisy_secrets_and_clean_dependencies(self):
        cbom = {
            "components": [
                {
                    "bom-ref": "secret-1",
                    "type": "cryptographic-asset",
                    "name": "generic-api-key",
                    "cryptoProperties": {"assetType": "related-crypto-material"},
                },
                {
                    "bom-ref": "token-1",
                    "type": "cryptographic-asset",
                    "name": "auth-material",
                    "cryptoProperties": {
                        "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": {"type": "token"},
                    },
                },
                {
                    "bom-ref": "algo-1",
                    "type": "cryptographic-asset",
                    "name": "AES-256-GCM",
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {"primitive": "ae", "parameterSetIdentifier": "256"},
                    },
                },
            ],
            "dependencies": [
                {"ref": "app", "dependsOn": ["secret-1", "token-1", "algo-1"]},
                {"ref": "secret-1", "dependsOn": []},
            ],
        }

        filtered, removed = cbom_processor.filter_cbom_report(cbom)
        self.assertEqual(removed, 2)
        self.assertEqual([c["bom-ref"] for c in filtered["components"]], ["algo-1"])
        self.assertEqual(filtered["dependencies"], [{"ref": "app", "dependsOn": ["algo-1"]}])

    def test_deduplicate_components_merges_occurrences_and_remaps_deps(self):
        cbom = {
            "components": [
                {
                    "bom-ref": "rsa-a",
                    "type": "cryptographic-asset",
                    "name": "RSA",
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {"primitive": "asymmetric", "parameterSetIdentifier": "2048"},
                    },
                    "evidence": {"occurrences": [{"location": "a.py", "line": 10}]},
                },
                {
                    "bom-ref": "rsa-b",
                    "type": "cryptographic-asset",
                    "name": "RSA",
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {"primitive": "asymmetric", "parameterSetIdentifier": "2048"},
                    },
                    "evidence": {"occurrences": [{"location": "b.py", "line": 20}]},
                },
            ],
            "dependencies": [
                {"ref": "svc-1", "dependsOn": ["rsa-b"]},
            ],
        }

        deduped, merged = cbom_processor.deduplicate_cbom_components(cbom)
        self.assertEqual(merged, 1)
        self.assertEqual(len(deduped["components"]), 1)
        self.assertEqual(len(deduped["components"][0]["evidence"]["occurrences"]), 2)
        self.assertEqual(deduped["dependencies"], [{"ref": "svc-1", "dependsOn": ["rsa-a"]}])

    def test_classify_pqc_readiness(self):
        ml_kem = {
            "type": "cryptographic-asset",
            "name": "ML-KEM-768",
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "kem"}},
        }
        status, _, _, level = cbom_processor.classify_pqc_readiness(ml_kem)
        self.assertEqual((status, level), ("quantum-safe", 3))

        aes_256 = {
            "type": "cryptographic-asset",
            "name": "AES-256-GCM",
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {"primitive": "ae", "parameterSetIdentifier": "256"},
            },
        }
        self.assertEqual(cbom_processor.classify_pqc_readiness(aes_256)[0], "quantum-safe")

        aes_128 = {
            "type": "cryptographic-asset",
            "name": "AES-128-GCM",
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {"primitive": "ae", "parameterSetIdentifier": "128"},
            },
        }
        self.assertEqual(cbom_processor.classify_pqc_readiness(aes_128)[0], "quantum-vulnerable")

        rsa_1024 = {
            "type": "cryptographic-asset",
            "name": "RSA-1024",
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {"primitive": "asymmetric", "parameterSetIdentifier": "1024"},
            },
        }
        self.assertEqual(cbom_processor.classify_pqc_readiness(rsa_1024)[0], "broken")

        md5 = {
            "type": "cryptographic-asset",
            "name": "MD5",
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}},
        }
        self.assertEqual(cbom_processor.classify_pqc_readiness(md5)[0], "broken")

        expired_date = (
            datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5)
        ).isoformat().replace("+00:00", "Z")
        expired_cert = {
            "type": "cryptographic-asset",
            "name": "example.com",
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {"notValidAfter": expired_date},
            },
        }
        self.assertEqual(cbom_processor.classify_pqc_readiness(expired_cert)[0], "broken")

        cbom = {"components": [ml_kem, aes_128, md5]}
        enriched, counts = cbom_processor.enrich_cbom_pqc_status(cbom)
        self.assertEqual(counts, {"quantum-safe": 1, "quantum-vulnerable": 1, "broken": 1})
        self.assertTrue(
            any(p["name"] == "pqc:status" and p["value"] == "quantum-safe" for p in enriched["components"][0]["properties"])
        )

    def test_broken_tokens_word_boundary_no_false_positive(self):
        comp = {
            "type": "cryptographic-asset",
            "name": "AES-256-GCM modes ideal",
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {"primitive": "ae", "parameterSetIdentifier": "256"},
            },
        }
        status, _, _, _ = cbom_processor.classify_pqc_readiness(comp)
        self.assertEqual(status, "quantum-safe")

        des_comp = {
            "type": "cryptographic-asset",
            "name": "DES-CBC",
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "block-cipher"}},
        }
        self.assertEqual(cbom_processor.classify_pqc_readiness(des_comp)[0], "broken")

    def test_validate_cyclonedx_bom_and_opa_evaluation(self):
        class FakeProc:
            def __init__(self, code=0, stdout="", stderr=""):
                self.returncode = code
                self.stdout = stdout
                self.stderr = stderr

        bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
        with tempfile.TemporaryDirectory() as tmp:
            ok, note = cbom_processor.validate_cyclonedx_bom(bom, tmp, run_cmd=lambda *_a, **_k: FakeProc(0))
            self.assertTrue(ok)
            self.assertIn("ok", note)

            ok_fail, note_fail = cbom_processor.validate_cyclonedx_bom(
                bom, tmp, run_cmd=lambda *_a, **_k: FakeProc(1, stderr="schema error")
            )
            self.assertFalse(ok_fail)
            self.assertIn("failed", note_fail)

            opa_out = json.dumps({"result": [{"expressions": [{"value": [{"id": "opa_broken_md5", "severity": "HIGH"}]}]}]})
            violations, opa_note = cbom_processor.evaluate_cbom_with_opa(
                bom, tmp, run_cmd=lambda *_a, **_k: FakeProc(0, stdout=opa_out)
            )
            self.assertEqual(len(violations), 1)
            self.assertIn("violations=1", opa_note)


class TestSonarCryptoScanner(unittest.TestCase):
    def test_detect_primary_language_and_eligibility(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app.py").write_text("print('hi')\n")
            Path(tmp, "lib.py").write_text("pass\n")
            tests_dir = Path(tmp, "tests")
            tests_dir.mkdir()
            for i in range(5):
                (tests_dir / f"t_{i}.js").write_text("// ignored\n")

            self.assertEqual(sonar_crypto_scanner.detect_primary_language(tmp), "py")
            run_sonar, lang = sonar_crypto_scanner.should_run_sonar_crypto(tmp, {})
            self.assertTrue(run_sonar)
            self.assertEqual(lang, "py")

        with tempfile.TemporaryDirectory() as tmp_js:
            Path(tmp_js, "index.ts").write_text("export const x = 1;\n")
            run_default, lang = sonar_crypto_scanner.should_run_sonar_crypto(tmp_js, {})
            self.assertFalse(run_default)
            self.assertEqual(lang, "typescript")

            run_enterprise, _ = sonar_crypto_scanner.should_run_sonar_crypto(tmp_js, {"tier": "enterprise"})
            self.assertTrue(run_enterprise)


class TestRunnerHelpersAndContract(unittest.TestCase):
    def test_url_and_redaction_helpers(self):
        self.assertEqual(runner.normalize_repo_url("octocat/hello-world"), "https://github.com/octocat/hello-world")
        self.assertEqual(runner.normalize_repo_url("github.com/octocat/hello-world/"), "https://github.com/octocat/hello-world")
        self.assertEqual(
            runner.build_clone_url("https://github.com/octocat/hello-world", "ghp_secret"),
            "https://x-access-token:ghp_secret@github.com/octocat/hello-world",
        )
        self.assertEqual(
            runner.build_clone_url("https://gitlab.com/org/repo", "ghp_secret"),
            "https://gitlab.com/org/repo",
        )
        self.assertEqual(runner.extract_repo_name("https://github.com/octocat/hello-world.git"), "octocat/hello-world")
        self.assertEqual(runner.redact("auth failed\nwith ghp_secret token", "ghp_secret"), "auth failed with *** token")

    def test_runner_dispatches_docker_website_and_rejects_unknown(self):
        posted = []

        class FakeResp:
            ok = True
            status_code = 200
            text = '{"success":true}'

        def fake_post(url, json=None, headers=None, timeout=None):
            posted.append((url, json))
            return FakeResp()

        with tempfile.TemporaryDirectory() as tmp:
            status_d, note_d = runner.process_non_repo_job(
                job={"scanId": "img_1", "targetType": "docker_image", "targetRef": "nginx:1.27-alpine"},
                server_url="https://cbom.in",
                headers={"X-API-Key": "k"},
                work_dir=tmp,
                worker_id="w1",
                docker_scan_fn=lambda ref, _wd: (
                    {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [], "vulnerabilities": []},
                    {"components": 2, "vulnerabilities": 1},
                ),
                post_fn=fake_post,
            )
            self.assertEqual(status_d, "SUCCESS")
            self.assertIn("docker_image", note_d)
            self.assertEqual(posted[-1][0], "https://cbom.in/api/scan/img_1/cbom")
            self.assertEqual(posted[-1][1]["targetType"], "docker_image")

            status_w, note_w = runner.process_non_repo_job(
                job={
                    "scanId": "web_1",
                    "targetType": "website",
                    "targetRef": "https://example.com/",
                    "scanOptions": {"scanScope": "full"},
                },
                server_url="https://cbom.in",
                headers={"X-API-Key": "k"},
                work_dir=tmp,
                worker_id="w1",
                website_scan_fn=lambda url, scan_scope="full": {
                    "targetUrl": url,
                    "finalUrl": url,
                    "cbom": {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []},
                    "tlsPosture": {"protocol": "TLSv1.3", "pqcKeyExchangeSupported": True, "headers": []},
                    "vulnerabilities": [],
                },
                post_fn=fake_post,
            )
            self.assertEqual(status_w, "SUCCESS")
            self.assertIn("pqc=True", note_w)
            self.assertEqual(posted[-1][0], "https://cbom.in/api/scan/web_1/cbom")
            self.assertEqual(posted[-1][1]["targetType"], "website")

            status_u, _ = runner.process_non_repo_job(
                job={"scanId": "bad_1", "targetType": "ftp_server", "targetRef": "ftp://example.com"},
                server_url="https://cbom.in",
                headers={"X-API-Key": "k"},
                work_dir=tmp,
                worker_id="w1",
                post_fn=fake_post,
            )
            self.assertEqual(status_u, "FAILED_UNSUPPORTED_TARGET")

    def test_ensure_target_runtime_skips_unneeded_tools(self):
        calls = []

        class FakeProc:
            returncode = 0

        def fake_run(cmd, **_kwargs):
            calls.append(cmd)
            return FakeProc()

        # website never installs or invokes Docker/pip/syft/trivy
        runner.ensure_target_runtime("website", run_cmd=fake_run)
        self.assertEqual(calls, [])

        # docker_image skips install when both tools exist
        with mock.patch("shutil.which", return_value="/usr/local/bin/tool"):
            runner.ensure_target_runtime("docker_image", run_cmd=fake_run)
        self.assertEqual(calls, [])

        # docker_image installs only missing trivy when syft is already present
        with mock.patch("shutil.which", side_effect=lambda name: "/usr/local/bin/syft" if name == "syft" else None):
            runner.ensure_target_runtime("docker_image", run_cmd=fake_run)
        self.assertEqual(len(calls), 1)
        self.assertIn("trivy", calls[0][2])

        # cleanup_scan_artifacts skips docker prune when prune_docker=False
        with tempfile.TemporaryDirectory() as tmp, mock.patch("subprocess.run") as sub_run:
            runner.cleanup_scan_artifacts(tmp, prune_docker=False)
            sub_run.assert_not_called()

    def test_workflow_gates_setup_steps_by_target_type(self):
        wf_path = REPO_ROOT / ".github" / "workflows" / "cbomkit-theia-scan-worker.yml"
        wf_text = wf_path.read_text(encoding="utf-8")
        self.assertIn("steps.queue-check.outputs.target_type == 'repo'", wf_text)
        self.assertIn("steps.queue-check.outputs.target_type == 'docker_image'", wf_text)
        self.assertIn("steps.queue-check.outputs.target_type != 'website'", wf_text)
        self.assertIn("CBOM_INITIAL_TARGET_TYPE", wf_text)

    def test_generate_repo_sbom_components_dedupes_and_handles_failures(self):
        syft_doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "type": "library",
                    "bom-ref": "pkg:npm/express@4.19.2",
                    "name": "express",
                    "version": "4.19.2",
                    "purl": "pkg:npm/express@4.19.2",
                },
                {
                    "type": "library",
                    "bom-ref": "pkg:npm/express@4.19.2",
                    "name": "express",
                    "version": "4.19.2",
                    "purl": "pkg:npm/express@4.19.2",
                },
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "crypto:ignored",
                    "name": "AES-256-GCM",
                },
                {
                    "type": "library",
                    "bom-ref": "pkg:pypi/requests@2.32.3",
                    "name": "requests",
                    "version": "2.32.3",
                    "purl": "pkg:pypi/requests@2.32.3",
                },
            ],
        }

        class FakeProc:
            def __init__(self, code=0, stdout="", stderr=""):
                self.returncode = code
                self.stdout = stdout
                self.stderr = stderr

        def fake_syft_ok(cmd, **_kwargs):
            out_arg = cmd[cmd.index("-o") + 1]
            out_path = out_arg.split("=", 1)[1]
            Path(out_path).write_text(json.dumps(syft_doc), encoding="utf-8")
            return FakeProc(0)

        with tempfile.TemporaryDirectory() as tmp:
            comps, note = runner.generate_repo_sbom_components(tmp, tmp, run_cmd=fake_syft_ok)
            self.assertEqual(note, "sbom=2")
            self.assertEqual([c["name"] for c in comps], ["express", "requests"])

            comps_cap, note_cap = runner.generate_repo_sbom_components(tmp, tmp, max_components=1, run_cmd=fake_syft_ok)
            self.assertEqual(note_cap, "sbom=1")
            self.assertEqual(len(comps_cap), 1)

            comps_fail, note_fail = runner.generate_repo_sbom_components(
                tmp, tmp, run_cmd=lambda *_a, **_kw: FakeProc(1, stderr="syft error")
            )
            self.assertEqual(comps_fail, [])
            self.assertTrue(note_fail.startswith("sbom=failed"))

            def raise_missing(*_a, **_kw):
                raise FileNotFoundError("syft")

            comps_missing, note_missing = runner.generate_repo_sbom_components(tmp, tmp, run_cmd=raise_missing)
            self.assertEqual(comps_missing, [])
            self.assertIn("skipped", note_missing)

    def test_scan_repo_sbom_vulns_osv_and_trivy_fallback(self):
        class FakeProc:
            def __init__(self, code=0, stdout="", stderr=""):
                self.returncode = code
                self.stdout = stdout
                self.stderr = stderr

        with tempfile.TemporaryDirectory() as tmp:
            sbom_file = Path(tmp, "repo-sbom.cdx.json")
            sbom_file.write_text('{"bomFormat":"CycloneDX","components":[]}', encoding="utf-8")

            osv_payload = json.dumps(
                {
                    "results": [
                        {
                            "packages": [
                                {
                                    "package": {"name": "lodash", "purl": "pkg:npm/lodash@4.17.20"},
                                    "vulnerabilities": [
                                        {
                                            "id": "GHSA-35jh-r3h4-6jhm",
                                            "summary": "Command Injection",
                                            "database_specific": {"severity": "HIGH"},
                                        }
                                    ],
                                }
                            ]
                        }
                    ]
                }
            )
            vulns, note = runner.scan_repo_sbom_vulnerabilities(
                tmp, sbom_path=str(sbom_file), run_cmd=lambda *_a, **_k: FakeProc(1, stdout=osv_payload)
            )
            self.assertEqual(note, "osv=1")
            self.assertEqual(vulns[0]["id"], "GHSA-35jh-r3h4-6jhm")

            def osv_missing_then_trivy(cmd, **_k):
                if cmd[0] == "osv-scanner":
                    raise FileNotFoundError("osv-scanner")
                return FakeProc(
                    0,
                    stdout=json.dumps(
                        {
                            "Results": [
                                {
                                    "Vulnerabilities": [
                                        {
                                            "VulnerabilityID": "CVE-2024-9999",
                                            "PkgName": "openssl",
                                            "Severity": "CRITICAL",
                                            "PkgIdentifier": {"PURL": "pkg:apk/alpine/openssl@3.0.0"},
                                        }
                                    ]
                                }
                            ]
                        }
                    ),
                )

            tvulns, tnote = runner.scan_repo_sbom_vulnerabilities(
                tmp, sbom_path=str(sbom_file), run_cmd=osv_missing_then_trivy
            )
            self.assertEqual(tnote, "trivy-sbom=1")
            self.assertEqual(tvulns[0]["id"], "CVE-2024-9999")

            sc_out = json.dumps({"score": 8.5, "checks": [{"name": "Pinned-Dependencies", "score": 9}]})
            sc_data, sc_note = runner.run_openssf_scorecard(
                "https://github.com/org/repo", run_cmd=lambda *_a, **_k: FakeProc(0, stdout=sc_out)
            )
            self.assertEqual(sc_data["score"], 8.5)
            self.assertEqual(sc_note, "scorecard=8.5")

    def test_verify_docker_image_signature_cosign(self):
        class FakeProc:
            def __init__(self, code=0):
                self.returncode = code
                self.stdout = ""
                self.stderr = ""

        ok, note = docker_scanner.verify_docker_image_signature(
            "ghcr.io/org/app:1.0", run_cmd=lambda *_a, **_k: FakeProc(0)
        )
        self.assertTrue(ok)
        self.assertEqual(note, "cosign=verified")

        ok2, note2 = docker_scanner.verify_docker_image_signature(
            "ghcr.io/org/app:1.0", run_cmd=lambda *_a, **_k: FakeProc(1)
        )
        self.assertFalse(ok2)
        self.assertEqual(note2, "cosign=unverified")

    def test_workflow_pins_versions_and_caches_trivy_db(self):
        wf_text = (REPO_ROOT / ".github" / "workflows" / "cbomkit-theia-scan-worker.yml").read_text(encoding="utf-8")
        for key in ("SYFT_VERSION", "TRIVY_VERSION", "OSV_SCANNER_VERSION", "CYCLONEDX_CLI_VERSION", "OPA_VERSION", "COSIGN_VERSION", "TESTSSL_VERSION"):
            self.assertIn(key, wf_text)
        self.assertIn("actions/cache@v4", wf_text)
        self.assertIn("Install testssl.sh", wf_text)


class TestTargetValidators(unittest.TestCase):
    def test_blocks_ssrf_hosts_and_validates_website_urls(self):
        self.assertTrue(target_validators.validate_website_url("https://example.com/path?a=1&b=2")[0])
        for bad in [
            "http://localhost:8080/",
            "http://127.0.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/",
            "http://[::1]/",
            "http://[::ffff:7f00:1]/",
            "https://user:pass@example.com/",
            "file:///etc/passwd",
            "https://example.com/a;id",
            "https://2130706433/",
        ]:
            self.assertFalse(target_validators.validate_website_url(bad)[0], f"Expected blocked: {bad}")

    def test_validates_docker_refs_and_blocks_injection_or_private_registries(self):
        for good in [
            "nginx:1.27-alpine",
            "ghcr.io/org/service:v1.2.3",
            "gcr.io/proj/app@sha256:" + "a" * 64,
        ]:
            self.assertTrue(target_validators.validate_docker_image_ref(good)[0], f"Expected valid: {good}")
        for bad in [
            "-v:/:/host",
            "https://ghcr.io/org/app:latest",
            "ghcr.io/org/app:latest;id",
            "localhost:5000/app:latest",
            "127.0.0.1:5000/app:latest",
            "169.254.169.254/app:latest",
            "ghcr.io/org/../app:latest",
        ]:
            self.assertFalse(target_validators.validate_docker_image_ref(bad)[0], f"Expected invalid: {bad}")


class TestDockerScanner(unittest.TestCase):
    def test_scan_docker_image_merges_syft_and_trivy(self):
        syft_doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {
                    "type": "library",
                    "bom-ref": "pkg:apk/alpine/openssl@3.1.4-r5",
                    "name": "openssl",
                    "version": "3.1.4-r5",
                    "purl": "pkg:apk/alpine/openssl@3.1.4-r5",
                }
            ],
        }
        trivy_doc = {
            "Results": [
                {
                    "Target": "ghcr.io/org/app:1.0",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-0727",
                            "PkgName": "openssl",
                            "FixedVersion": "3.1.4-r6",
                            "Severity": "MEDIUM",
                            "Title": "PKCS12 null dereference",
                            "PkgIdentifier": {"PURL": "pkg:apk/alpine/openssl@3.1.4-r5"},
                        }
                    ],
                }
            ]
        }

        class FakeProc:
            def __init__(self, code=0, stdout="", stderr=""):
                self.returncode = code
                self.stdout = stdout
                self.stderr = stderr

        def fake_run(cmd, **_kwargs):
            if cmd[0] == "docker" and cmd[1] == "pull":
                return FakeProc(0)
            if cmd[0] == "docker" and cmd[1] == "image":
                return FakeProc(0, stdout="1048576\n")
            if cmd[0] == "syft":
                out_path = cmd[3].split("=", 1)[1]
                Path(out_path).write_text(json.dumps(syft_doc), encoding="utf-8")
                return FakeProc(0)
            if cmd[0] == "trivy":
                out_path = cmd[cmd.index("--output") + 1]
                Path(out_path).write_text(json.dumps(trivy_doc), encoding="utf-8")
                return FakeProc(0)
            return FakeProc(0)

        with tempfile.TemporaryDirectory() as tmp:
            cbom, stats = docker_scanner.scan_docker_image(
                "ghcr.io/org/app:1.0", tmp, max_image_bytes=10_000_000, run_cmd=fake_run
            )

        self.assertEqual(cbom["bomFormat"], "CycloneDX")
        self.assertEqual(cbom["specVersion"], "1.6")
        self.assertEqual(cbom["metadata"]["component"]["type"], "container")
        self.assertEqual(stats["vulnerabilities"], 1)
        self.assertTrue(any(c.get("type") == "cryptographic-asset" for c in cbom["components"]))

    def test_scan_docker_image_rejects_oversized_image(self):
        class FakeProc:
            def __init__(self, code=0, stdout="", stderr=""):
                self.returncode = code
                self.stdout = stdout
                self.stderr = stderr

        def fake_run(cmd, **_kwargs):
            if cmd[0] == "docker" and cmd[1] == "image":
                return FakeProc(0, stdout="9999999999\n")
            return FakeProc(0)

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                docker_scanner.scan_docker_image(
                    "nginx:latest", tmp, max_image_bytes=1024, run_cmd=fake_run
                )


class TestWebsiteScanner(unittest.TestCase):
    def test_reports_tls13_pqc_headers_and_js_sbom(self):
        res = website_scanner.scan_website(
            "https://secure.example.com/",
            dns_lookup=lambda _h: ["93.184.216.34"],
            inspect_tls=lambda _u, _ip, _t: {
                "protocol": "TLSv1.3",
                "cipherSuite": "TLS_AES_256_GCM_SHA384",
                "keyExchangeGroup": "X25519MLKEM768",
                "certificate": {
                    "subject": "secure.example.com",
                    "issuer": "Let's Encrypt",
                    "daysUntilExpiry": 60,
                    "expired": False,
                    "selfSigned": False,
                },
            },
            fetch_page=lambda _u, _ip, _t, _m: {
                "statusCode": 200,
                "headers": {
                    "Strict-Transport-Security": "max-age=63072000",
                    "Content-Security-Policy": "default-src 'self'",
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": "no-referrer",
                    "Permissions-Policy": "geolocation=()",
                    "Cross-Origin-Opener-Policy": "same-origin",
                },
                "body": '<script src="/static/react-18.3.1.min.js"></script>',
            },
        )
        self.assertTrue(res["tlsPosture"]["pqcKeyExchangeSupported"])
        self.assertEqual(res["vulnerabilities"], [])
        self.assertEqual(res["cbom"]["specVersion"], "1.6")
        self.assertTrue(any(c.get("name") == "react" for c in res["cbom"]["components"]))

    def test_detects_tech_stack_languages_frameworks_cloud_and_system_components(self):
        secret_cookie_value = "SUPER_SECRET_SESSION_VALUE_DO_NOT_LEAK"
        res = website_scanner.scan_website(
            "https://app.example.com/",
            dns_lookup=lambda _h: ["93.184.216.34"],
            inspect_tls=lambda _u, _ip, _t: {
                "protocol": "TLSv1.3",
                "cipherSuite": "TLS_AES_256_GCM_SHA384",
                "keyExchangeGroup": "X25519MLKEM768",
                "certificate": {
                    "subject": "app.example.com",
                    "issuer": "Let's Encrypt",
                    "daysUntilExpiry": 90,
                    "expired": False,
                    "selfSigned": False,
                },
            },
            fetch_page=lambda _u, _ip, _t, _m: {
                "statusCode": 200,
                "headers": {
                    "Server": "nginx/1.25.3",
                    "X-Powered-By": "Express",
                    "CF-Ray": "abc123-SIN",
                    "X-Amz-Cf-Id": "xyz789",
                    "Set-Cookie": f"PHPSESSID={secret_cookie_value}; HttpOnly; Secure",
                },
                "body": """
                <html>
                  <head>
                    <meta name="generator" content="WordPress 6.6.1" />
                    <script src="/_next/static/chunks/app.js"></script>
                    <script src="https://cdn.example.com/react-18.3.1.min.js"></script>
                    <script src="https://www.googletagmanager.com/gtag/js?id=G-123"></script>
                    <script src="https://js.stripe.com/v3/"></script>
                    <script src="https://browser.sentry-cdn.com/7.0.0/bundle.min.js"></script>
                    <script src="https://www.google.com/recaptcha/api.js"></script>
                  </head>
                  <body><div id="__NEXT_DATA__"></div></body>
                </html>
                """,
            },
        )
        stack = res["tlsPosture"]["techStack"]
        lang_names = {i["name"] for i in stack["languages"]}
        fw_names = {i["name"] for i in stack["frameworks"]}
        cloud_names = {i["name"] for i in stack["cloudProviders"]}
        srv_map = {i["name"]: i.get("version") for i in stack["webServers"]}
        sys_names = {i["name"] for i in stack["systemComponents"]}

        self.assertTrue({"Node.js", "PHP"}.issubset(lang_names))
        self.assertTrue({"Express", "Next.js", "WordPress", "React"}.issubset(fw_names))
        self.assertTrue({"Cloudflare", "AWS CloudFront"}.issubset(cloud_names))
        self.assertEqual(srv_map.get("Nginx"), "1.25.3")
        self.assertTrue({"Google Tag Manager", "Stripe", "Sentry", "reCAPTCHA"}.issubset(sys_names))

        # Ensure cookie secret value is NEVER persisted anywhere in the output
        self.assertNotIn(secret_cookie_value, json.dumps(res))

        # Ensure tech stack items are emitted into CycloneDX components
        comp_names = {c.get("name") for c in res["cbom"]["components"]}
        self.assertTrue({"Cloudflare", "Nginx", "Stripe", "Next.js"}.issubset(comp_names))

    def test_testssl_zap_and_webappanalyzer_adapters(self):
        import urllib.parse

        class FakeProc:
            returncode = 0

        # testssl.sh JSON parsing including PQC X25519MLKEM768
        testssl_json = [
            {"id": "TLS1_3", "finding": "offered (OK)"},
            {"id": "cipher_negotiated", "finding": "TLS_AES_256_GCM_SHA384"},
            {"id": "FS_ECDHE_curves", "finding": "X25519MLKEM768"},
            {"id": "cert_caIssuers", "finding": "Let's Encrypt"},
            {"id": "cert_notAfter", "finding": "2027-06-01 (150 days)"},
        ]

        def fake_testssl(cmd, **_kwargs):
            out_path = cmd[cmd.index("--jsonfile") + 1]
            Path(out_path).write_text(json.dumps(testssl_json), encoding="utf-8")
            return FakeProc()

        with mock.patch("shutil.which", return_value="/usr/local/bin/testssl.sh"):
            tls_info = website_scanner.probe_tls_with_testssl(
                urllib.parse.urlparse("https://pqc.example.com"), run_cmd=fake_testssl
            )
        self.assertIsNotNone(tls_info)
        self.assertEqual(tls_info["protocol"], "TLSv1.3")
        self.assertEqual(tls_info["keyExchangeGroup"], "X25519MLKEM768")
        self.assertEqual(tls_info["certificate"]["issuer"], "Let's Encrypt")
        self.assertEqual(tls_info["certificate"]["daysUntilExpiry"], 150)

        # OWASP ZAP baseline JSON parsing
        zap_json = {
            "site": [
                {
                    "alerts": [
                        {
                            "pluginid": "10020",
                            "name": "Missing Anti-clickjacking Header",
                            "riskcode": "2",
                            "desc": "<p>No X-Frame-Options</p>",
                            "solution": "<p>Set DENY</p>",
                        }
                    ]
                }
            ]
        }

        def fake_zap(cmd, **_kwargs):
            out_path = cmd[cmd.index("-J") + 1]
            Path(out_path).write_text(json.dumps(zap_json), encoding="utf-8")
            return FakeProc()

        with mock.patch("shutil.which", return_value="/usr/local/bin/zap-baseline.py"):
            zap_vulns = website_scanner.run_owasp_zap_baseline("https://pqc.example.com", run_cmd=fake_zap)
        self.assertEqual(len(zap_vulns), 1)
        self.assertEqual(zap_vulns[0]["id"], "zap_10020")
        self.assertEqual(zap_vulns[0]["severity"], "MEDIUM")

        # webappanalyzer JSON loading & matching
        wa_data = {
            "FastAPI": {
                "cats": [18],
                "headers": {"x-framework": r"FastAPI/([0-9.]+)\;version:\1"},
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            wa_path = Path(tmp, "technologies.json")
            wa_path.write_text(json.dumps(wa_data), encoding="utf-8")
            with mock.patch.dict(os.environ, {"WEBAPPANALYZER_PATH": str(wa_path)}):
                stack = website_scanner._detect_tech_stack("", {"x-framework": "FastAPI/0.115.0"})
        self.assertTrue(any(i["name"] == "FastAPI" and i.get("version") == "0.115.0" for i in stack["frameworks"]))

    def test_flags_weak_tls_expired_cert_and_blocks_ssrf_redirects_and_rebinding(self):
        weak = website_scanner.scan_website(
            "https://legacy.example.com/",
            dns_lookup=lambda _h: ["93.184.216.34"],
            inspect_tls=lambda _u, _ip, _t: {
                "protocol": "TLSv1.1",
                "cipherSuite": "TLS_RSA_WITH_RC4_128_SHA",
                "keyExchangeGroup": "secp256r1",
                "certificate": {
                    "subject": "legacy.example.com",
                    "issuer": "legacy.example.com",
                    "daysUntilExpiry": -5,
                    "expired": True,
                    "selfSigned": True,
                },
            },
            fetch_page=lambda _u, _ip, _t, _m: {"statusCode": 200, "headers": {}, "body": ""},
        )
        ids = {v["id"] for v in weak["vulnerabilities"]}
        self.assertTrue({"web_deprecated_tls", "web_weak_cipher", "web_cert_expired", "web_cert_self_signed"}.issubset(ids))

        with self.assertRaises(ValueError):
            website_scanner.scan_website(
                "https://rebind.example.com/",
                dns_lookup=lambda _h: ["127.0.0.1"],
                inspect_tls=lambda _u, _ip, _t: None,
                fetch_page=lambda _u, _ip, _t, _m: {"statusCode": 200, "headers": {}, "body": ""},
            )

        with self.assertRaises(ValueError):
            website_scanner.scan_website(
                "https://pub.example.com/",
                dns_lookup=lambda _h: ["93.184.216.34"],
                inspect_tls=lambda _u, _ip, _t: None,
                fetch_page=lambda _u, _ip, _t, _m: {
                    "statusCode": 302,
                    "headers": {"location": "http://169.254.169.254/latest/meta-data/"},
                    "body": "",
                },
            )

        with self.assertRaises(RuntimeError):
            website_scanner.scan_website(
                "https://loop.example.com/",
                dns_lookup=lambda _h: ["93.184.216.34"],
                inspect_tls=lambda _u, _ip, _t: None,
                fetch_page=lambda u, _ip, _t, _m: {
                    "statusCode": 302,
                    "headers": {"location": f"https://loop.example.com/hop/{u.path}"},
                    "body": "",
                },
            )


class TestQueueCheck(unittest.TestCase):
    def test_empty_queue_writes_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            gh_out = Path(tmp, "github_output.txt")
            err = urllib.error.HTTPError("https://cbom.in", 204, "No Content", hdrs=None, fp=io.BytesIO(b""))
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "CBOM_SERVER_URL": "https://cbom.in",
                        "CBOM_WORKER_TOKEN": "test_key",
                        "RUNNER_TEMP": tmp,
                        "GITHUB_OUTPUT": str(gh_out),
                    },
                ),
                mock.patch("urllib.request.urlopen", side_effect=err),
            ):
                queue_check.main()
            self.assertIn("has_jobs=false", gh_out.read_text(encoding="utf-8"))

    def test_claimed_job_writes_first_scan_file_with_0600_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            gh_out = Path(tmp, "github_output.txt")
            payload = {"scan": {"scanId": "scan_123", "url": "https://github.com/octocat/hello-world"}}

            class FakeResp:
                def __enter__(self):
                    return self

                def __exit__(self, *_args):
                    return False

                def read(self):
                    return json.dumps(payload).encode("utf-8")

            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "CBOM_SERVER_URL": "https://cbom.in/",
                        "CBOM_WORKER_TOKEN": "test_key",
                        "RUNNER_TEMP": tmp,
                        "GITHUB_OUTPUT": str(gh_out),
                    },
                ),
                mock.patch("urllib.request.urlopen", return_value=FakeResp()),
            ):
                queue_check.main()

            first_scan = Path(tmp, "first-scan.json")
            self.assertTrue(first_scan.exists())
            self.assertEqual(stat.S_IMODE(first_scan.stat().st_mode), 0o600)
            self.assertEqual(json.loads(first_scan.read_text(encoding="utf-8")), payload)
            self.assertIn("has_jobs=true", gh_out.read_text(encoding="utf-8"))

    def test_claimed_docker_job_with_target_ref_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            gh_out = Path(tmp, "github_output.txt")
            payload = {"scan": {"scanId": "img_9", "targetType": "docker_image", "targetRef": "nginx:1.27-alpine"}}

            class FakeResp:
                def __enter__(self):
                    return self

                def __exit__(self, *_args):
                    return False

                def read(self):
                    return json.dumps(payload).encode("utf-8")

            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "CBOM_SERVER_URL": "https://cbom.in/",
                        "CBOM_WORKER_TOKEN": "test_key",
                        "RUNNER_TEMP": tmp,
                        "GITHUB_OUTPUT": str(gh_out),
                    },
                ),
                mock.patch("urllib.request.urlopen", return_value=FakeResp()),
            ):
                queue_check.main()

            out_text = gh_out.read_text(encoding="utf-8")
            self.assertIn("has_jobs=true", out_text)
            self.assertIn("target_type=docker_image", out_text)


class TestAstScannerRules(unittest.TestCase):
    def test_crypto_rules_match_expected_apis(self):
        samples = [
            ("MD5", "hashlib.md5(data)"),
            ("SHA-1", "crypto.createHash('sha1')"),
            ("DES/3DES", "Cipher.getInstance('DES/CBC/PKCS5Padding')"),
            ("RC4", "crypto.createCipheriv('rc4', key, iv)"),
            ("AES-ECB", "Cipher.getInstance('AES/ECB/PKCS5Padding')"),
            ("RSA-1024", "RSA.generate(1024)"),
            ("TLS-1.0/1.1", "ssl.PROTOCOL_TLSv1_1"),
        ]
        for expected_name, snippet in samples:
            matched = [name for regex, name, *_ in ast_scanner.CRYPTO_RULES if regex.search(snippet)]
            self.assertIn(expected_name, matched, f"Expected {expected_name} to match {snippet!r}")


if __name__ == "__main__":
    unittest.main()
