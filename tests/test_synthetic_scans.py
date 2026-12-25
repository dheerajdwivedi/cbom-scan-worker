import io
import json
import os
import sys
import tempfile
import types
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

# Ensure repo root is importable
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Stub optional tree-sitter wheels for offline test environments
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
    cbom_processor,
    docker_scanner,
    queue_check,
    runner,
    website_scanner,
)


class _FakeProc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class _FakeHttpResp:
    def __init__(self, body: bytes = b'{"success":true}', status_code: int = 200, ok: bool = True):
        self._body = body
        self.status_code = status_code
        self.ok = ok
        self.text = body.decode("utf-8", errors="replace")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return self._body


class TestSyntheticEndToEndScans(unittest.TestCase):
    """Deterministic offline synthetic tests covering repo, website, and docker_image targets."""

    def test_synthetic_repo_pipeline(self):
        payload = {
            "scan": {
                "scanId": "syn_repo_001",
                "targetType": "repo",
                "url": "https://github.com/acme/payments-api",
                "branch": "main",
            }
        }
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
                    "licenses": [{"license": {"id": "MIT"}}],
                },
                {
                    "type": "library",
                    "bom-ref": "pkg:pypi/cryptography@42.0.0",
                    "name": "cryptography",
                    "version": "42.0.0",
                    "purl": "pkg:pypi/cryptography@42.0.0",
                },
            ],
        }
        osv_doc = {
            "results": [
                {
                    "packages": [
                        {
                            "package": {"name": "express", "purl": "pkg:npm/express@4.19.2"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-synth-express-001",
                                    "summary": "Synthetic advisory for express",
                                    "database_specific": {"severity": "MEDIUM"},
                                }
                            ],
                        }
                    ]
                }
            ]
        }
        opa_doc = {
            "result": [
                {
                    "expressions": [
                        {
                            "value": [
                                {
                                    "id": "opa_broken_md5",
                                    "severity": "HIGH",
                                    "component": "MD5",
                                    "standard": "NIST SP 800-131A Rev. 2",
                                }
                            ]
                        }
                    ]
                }
            ]
        }
        scorecard_doc = {"score": 7.8, "checks": [{"name": "Pinned-Dependencies", "score": 8}]}

        with tempfile.TemporaryDirectory() as tmp:
            gh_out = Path(tmp, "github_output.txt")
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "CBOM_SERVER_URL": "https://cbom.in",
                        "CBOM_WORKER_TOKEN": "tok_synth",
                        "RUNNER_TEMP": tmp,
                        "GITHUB_OUTPUT": str(gh_out),
                    },
                ),
                mock.patch("urllib.request.urlopen", return_value=_FakeHttpResp(json.dumps(payload).encode("utf-8"))),
            ):
                queue_check.main()

            out_text = gh_out.read_text(encoding="utf-8")
            self.assertIn("has_jobs=true", out_text)
            self.assertIn("target_type=repo", out_text)

            cbom = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": {"type": "application", "name": "acme/payments-api"}, "properties": []},
                "components": [
                    {
                        "bom-ref": "c-md5",
                        "type": "cryptographic-asset",
                        "name": "MD5",
                        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}},
                    },
                    {
                        "bom-ref": "c-aes",
                        "type": "cryptographic-asset",
                        "name": "AES-256-GCM modes ideal",
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {"primitive": "ae", "parameterSetIdentifier": "256"},
                        },
                    },
                    {
                        "bom-ref": "c-noise",
                        "type": "cryptographic-asset",
                        "name": "generic-api-key",
                        "cryptoProperties": {"assetType": "related-crypto-material"},
                    },
                ],
                "vulnerabilities": [],
            }

            def fake_syft(cmd, **_kwargs):
                out_path = cmd[cmd.index("-o") + 1].split("=", 1)[1]
                Path(out_path).write_text(json.dumps(syft_doc), encoding="utf-8")
                return _FakeProc(0)

            sbom_comps, sbom_note = runner.generate_repo_sbom_components(tmp, tmp, run_cmd=fake_syft)
            self.assertEqual(sbom_note, "sbom=2")
            cbom["components"].extend(sbom_comps)

            vulns, cve_note = runner.scan_repo_sbom_vulnerabilities(
                tmp, run_cmd=lambda *_a, **_k: _FakeProc(1, stdout=json.dumps(osv_doc))
            )
            self.assertEqual(cve_note, "osv=1")
            cbom["vulnerabilities"].extend(vulns)

            sc_data, sc_note = runner.run_openssf_scorecard(
                payload["scan"]["url"], run_cmd=lambda *_a, **_k: _FakeProc(0, stdout=json.dumps(scorecard_doc))
            )
            self.assertEqual(sc_note, "scorecard=7.8")
            cbom["metadata"]["properties"].append({"name": "openssf:scorecardScore", "value": str(sc_data["score"])})

            cbom, filtered = cbom_processor.filter_cbom_report(cbom)
            self.assertEqual(filtered, 1)
            cbom, merged = cbom_processor.deduplicate_cbom_components(cbom)
            self.assertEqual(merged, 0)
            cbom, pqc = cbom_processor.enrich_cbom_pqc_status(cbom)
            self.assertEqual(pqc["quantum-safe"], 1)  # word-boundary fix verified
            self.assertEqual(pqc["broken"], 1)

            opa_violations, opa_note = cbom_processor.evaluate_cbom_with_opa(
                cbom, tmp, run_cmd=lambda *_a, **_k: _FakeProc(0, stdout=json.dumps(opa_doc))
            )
            self.assertEqual(len(opa_violations), 1)
            self.assertIn("violations=1", opa_note)

            cdx_ok, cdx_note = cbom_processor.validate_cyclonedx_bom(
                cbom, tmp, run_cmd=lambda *_a, **_k: _FakeProc(0)
            )
            self.assertTrue(cdx_ok)
            self.assertIn("cdx-validate=ok", cdx_note)

    def test_synthetic_website_pipeline(self):
        secret_cookie = "SYNTH_SECRET_SESSION_TOKEN_NEVER_LEAK"
        payload = {
            "scan": {
                "scanId": "syn_web_001",
                "targetType": "website",
                "targetRef": "https://portal.example.com/",
                "scanOptions": {"scanScope": "full"},
            }
        }
        posted = []

        def fake_post(url, json=None, headers=None, timeout=None):
            posted.append((url, json))
            return _FakeHttpResp()

        with tempfile.TemporaryDirectory() as tmp:
            gh_out = Path(tmp, "github_output.txt")
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "CBOM_SERVER_URL": "https://cbom.in",
                        "CBOM_WORKER_TOKEN": "tok_synth",
                        "RUNNER_TEMP": tmp,
                        "GITHUB_OUTPUT": str(gh_out),
                    },
                ),
                mock.patch("urllib.request.urlopen", return_value=_FakeHttpResp(json.dumps(payload).encode("utf-8"))),
            ):
                queue_check.main()

            out_text = gh_out.read_text(encoding="utf-8")
            self.assertIn("has_jobs=true", out_text)
            self.assertIn("target_type=website", out_text)

            # Confirm website skips ALL external runtime installs
            calls = []
            runner.ensure_target_runtime("website", run_cmd=lambda cmd, **_k: calls.append(cmd))
            self.assertEqual(calls, [])

            def fake_website_scan(url, scan_scope="full"):
                return website_scanner.scan_website(
                    url,
                    scan_scope=scan_scope,
                    dns_lookup=lambda _h: ["93.184.216.34"],
                    inspect_tls=lambda _u, _ip, _t: {
                        "protocol": "TLSv1.3",
                        "cipherSuite": "TLS_AES_256_GCM_SHA384",
                        "keyExchangeGroup": "X25519MLKEM768",
                        "certificate": {
                            "subject": "portal.example.com",
                            "issuer": "DigiCert",
                            "validTo": "2027-06-15T00:00:00Z",
                            "daysUntilExpiry": 172,
                            "expired": False,
                            "selfSigned": False,
                        },
                    },
                    fetch_page=lambda _u, _ip, _t, _m: {
                        "statusCode": 200,
                        "headers": {
                            "Server": "nginx/1.27.0",
                            "CF-Ray": "synth-ray-123",
                            "X-Powered-By": "Next.js",
                            "Strict-Transport-Security": "max-age=63072000",
                            "Content-Security-Policy": "default-src 'self'",
                            "X-Content-Type-Options": "nosniff",
                            "X-Frame-Options": "DENY",
                            "Referrer-Policy": "strict-origin-when-cross-origin",
                            "Permissions-Policy": "geolocation=()",
                            "Cross-Origin-Opener-Policy": "same-origin",
                            "Set-Cookie": f"PHPSESSID={secret_cookie}; HttpOnly",
                        },
                        "body": (
                            '<html><head>'
                            '<script src="/_next/static/app.js"></script>'
                            '<script src="https://js.stripe.com/v3/"></script>'
                            '</head><body>ok</body></html>'
                        ),
                    },
                )

            status, note = runner.process_non_repo_job(
                job=payload["scan"],
                server_url="https://cbom.in",
                headers={"X-API-Key": "tok_synth"},
                work_dir=tmp,
                worker_id="syn-worker",
                website_scan_fn=fake_website_scan,
                post_fn=fake_post,
            )

            self.assertEqual(status, "SUCCESS")
            self.assertIn("pqc=True", note)
            self.assertEqual(len(posted), 1)
            endpoint, body = posted[0]
            self.assertEqual(endpoint, "https://cbom.in/api/scan/syn_web_001/cbom")
            self.assertEqual(body["targetType"], "website")
            self.assertEqual(body["tlsPosture"]["certificate"]["issuer"], "DigiCert")
            self.assertTrue(any(i["name"] == "Cloudflare" for i in body["tlsPosture"]["techStack"]["cloudProviders"]))
            self.assertTrue(any(i["name"] == "Next.js" for i in body["tlsPosture"]["techStack"]["frameworks"]))
            self.assertTrue(any(i["name"] == "Stripe" for i in body["tlsPosture"]["techStack"]["systemComponents"]))
            self.assertNotIn(secret_cookie, json.dumps(body))

    def test_synthetic_docker_image_pipeline(self):
        payload = {
            "scan": {
                "scanId": "syn_img_001",
                "targetType": "docker_image",
                "targetRef": "ghcr.io/acme/payments:1.4.0",
            }
        }
        syft_doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "type": "library",
                    "bom-ref": "pkg:apk/alpine/openssl@3.1.4-r5",
                    "name": "openssl",
                    "version": "3.1.4-r5",
                    "purl": "pkg:apk/alpine/openssl@3.1.4-r5",
                    "licenses": [{"license": {"id": "Apache-2.0"}}],
                }
            ],
        }
        trivy_doc = {
            "Results": [
                {
                    "Target": "ghcr.io/acme/payments:1.4.0",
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

        def fake_docker_cmd(cmd, **_kwargs):
            if cmd[0] == "docker" and cmd[1] == "image":
                return _FakeProc(0, stdout="4096000\n")
            if cmd[0] == "syft":
                out_path = cmd[3].split("=", 1)[1]
                Path(out_path).write_text(json.dumps(syft_doc), encoding="utf-8")
                return _FakeProc(0)
            if cmd[0] == "trivy":
                out_path = cmd[cmd.index("--output") + 1]
                Path(out_path).write_text(json.dumps(trivy_doc), encoding="utf-8")
                return _FakeProc(0)
            if cmd[0] == "cosign":
                return _FakeProc(0)
            if cmd[0] == "cyclonedx":
                return _FakeProc(0)
            return _FakeProc(0)

        posted = []

        def fake_post(url, json=None, headers=None, timeout=None):
            posted.append((url, json))
            return _FakeHttpResp()

        with tempfile.TemporaryDirectory() as tmp:
            gh_out = Path(tmp, "github_output.txt")
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "CBOM_SERVER_URL": "https://cbom.in",
                        "CBOM_WORKER_TOKEN": "tok_synth",
                        "RUNNER_TEMP": tmp,
                        "GITHUB_OUTPUT": str(gh_out),
                    },
                ),
                mock.patch("urllib.request.urlopen", return_value=_FakeHttpResp(json.dumps(payload).encode("utf-8"))),
            ):
                queue_check.main()

            out_text = gh_out.read_text(encoding="utf-8")
            self.assertIn("has_jobs=true", out_text)
            self.assertIn("target_type=docker_image", out_text)

            status, note = runner.process_non_repo_job(
                job=payload["scan"],
                server_url="https://cbom.in",
                headers={"X-API-Key": "tok_synth"},
                work_dir=tmp,
                worker_id="syn-worker",
                docker_scan_fn=lambda ref, wd: docker_scanner.scan_docker_image(
                    ref, wd, max_image_bytes=50_000_000, run_cmd=fake_docker_cmd
                ),
                post_fn=fake_post,
            )

            self.assertEqual(status, "SUCCESS")
            self.assertIn("docker_image", note)
            self.assertEqual(len(posted), 1)
            endpoint, body = posted[0]
            self.assertEqual(endpoint, "https://cbom.in/api/scan/syn_img_001/cbom")
            self.assertEqual(body["targetType"], "docker_image")
            props = {p["name"]: p["value"] for p in body["cbom"]["metadata"]["properties"]}
            self.assertEqual(props.get("cbom:cosignVerified"), "true")
            self.assertEqual(body["cbom"]["vulnerabilities"][0]["id"], "CVE-2024-0727")
            self.assertTrue(any(c.get("type") == "cryptographic-asset" for c in body["cbom"]["components"]))


if __name__ == "__main__":
    unittest.main()
