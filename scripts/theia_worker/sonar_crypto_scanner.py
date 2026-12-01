import base64
import json
import os
import subprocess
import time
import urllib.parse
import urllib.request
import uuid
from collections import Counter
from pathlib import Path

SONAR_SUPPORTED_EXTS = {
    ".java": "java",
    ".py": "py",
    ".go": "go",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
}

OTHER_CODE_EXTS = {
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".rs": "rust",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
}

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "docs",
    "doc",
    "test",
    "tests",
    "__tests__",
    "dist",
    "build",
    "target",
}


def detect_primary_language(repo_dir: str) -> str | None:
    counts: Counter[str] = Counter()
    for dirpath, dirnames, filenames in os.walk(repo_dir):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            ext = Path(fname).suffix.lower()
            if ext in SONAR_SUPPORTED_EXTS:
                counts[SONAR_SUPPORTED_EXTS[ext]] += 1
            elif ext in OTHER_CODE_EXTS:
                counts[OTHER_CODE_EXTS[ext]] += 1
    return counts.most_common(1)[0][0] if counts else None


def should_run_sonar_crypto(repo_dir: str, job: dict) -> tuple[bool, str | None]:
    primary_lang = detect_primary_language(repo_dir)
    if primary_lang in {"java", "py", "go", "cpp", "c"}:
        return True, primary_lang

    tier = str(job.get("tier") or "").lower()
    if job.get("deepAudit") or tier == "enterprise":
        return True, primary_lang or "auto"

    return False, primary_lang


def _sonar_api(
    base_url: str,
    path: str,
    auth_header: str,
    method: str = "GET",
    form_data: dict[str, str] | None = None,
    timeout: int = 30,
) -> dict:
    url = f"{base_url}{path}"
    body = urllib.parse.urlencode(form_data).encode("utf-8") if form_data else None
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header("Authorization", auth_header)
    if body is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")

    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}


def _basic_auth(user: str, password: str) -> str:
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


class SonarCryptoSession:
    """
    Lazily starts a single ephemeral SonarQube container (with sonar-cryptography-plugin)
    on the first eligible repository and reuses it across all subsequent eligible jobs
    until close() / __exit__ is called.
    """

    def __init__(
        self,
        sonarqube_image: str = "sonarqube-crypto:local",
        scanner_image: str = "sonarsource/sonar-scanner-cli:latest",
        startup_timeout_sec: int = 180,
        scan_timeout_sec: int = 420,
    ) -> None:
        self.sonarqube_image = sonarqube_image
        self.scanner_image = scanner_image
        self.startup_timeout_sec = startup_timeout_sec
        self.scan_timeout_sec = scan_timeout_sec

        self._run_tag = uuid.uuid4().hex[:10]
        self._net_name = f"cbom-sonar-net-{self._run_tag}"
        self._sq_container = f"cbom-sq-{self._run_tag}"
        self._started = False
        self._failed_boot_reason: str | None = None
        self._sonar_token: str | None = None

    def __enter__(self) -> "SonarCryptoSession":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def _wait_for_up(self, base_url: str) -> None:
        deadline = time.time() + self.startup_timeout_sec
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"{base_url}/api/system/status", timeout=5) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    if data.get("status") == "UP":
                        return
            except Exception:
                pass
            time.sleep(3)
        raise TimeoutError(f"SonarQube did not reach UP state within {self.startup_timeout_sec}s")

    def _configure_profiles(self, base_url: str, admin_password: str) -> str:
        default_auth = _basic_auth("admin", "admin")
        _sonar_api(
            base_url,
            "/api/users/change_password",
            default_auth,
            method="POST",
            form_data={
                "login": "admin",
                "previousPassword": "admin",
                "password": admin_password,
            },
        )

        auth = _basic_auth("admin", admin_password)
        tok_resp = _sonar_api(
            base_url,
            "/api/user_tokens/generate",
            auth,
            method="POST",
            form_data={"name": f"cbom-session-{self._run_tag}"},
        )
        token = tok_resp["token"]

        langs_resp = _sonar_api(base_url, "/api/languages/list", auth)
        available_langs = {item["key"] for item in langs_resp.get("languages", [])}

        repos_resp = _sonar_api(base_url, "/api/rules/repositories", auth)
        cbom_repos = [
            r
            for r in repos_resp.get("repositories", [])
            if "cbom" in r.get("key", "").lower() or "crypto" in r.get("key", "").lower()
        ]

        for repo_info in cbom_repos:
            lang = repo_info.get("language")
            repo_key = repo_info.get("key")
            if not lang or lang not in available_langs:
                continue

            profile_name = f"CBOM-{lang.upper()}"
            created = _sonar_api(
                base_url,
                "/api/qualityprofiles/create",
                auth,
                method="POST",
                form_data={"language": lang, "name": profile_name},
            )
            profile_key = created["profile"]["key"]

            _sonar_api(
                base_url,
                "/api/qualityprofiles/activate_rules",
                auth,
                method="POST",
                form_data={
                    "targetKey": profile_key,
                    "repositories": repo_key,
                },
            )

            _sonar_api(
                base_url,
                "/api/qualityprofiles/set_default",
                auth,
                method="POST",
                form_data={
                    "language": lang,
                    "qualityProfile": profile_name,
                },
            )

        return token

    def ensure_started(self) -> bool:
        """Lazily boots and configures SonarQube once per worker session."""
        if self._started and self._sonar_token:
            return True
        if self._failed_boot_reason is not None:
            return False

        try:
            subprocess.run(
                ["docker", "network", "create", self._net_name],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            subprocess.run(
                [
                    "docker",
                    "run",
                    "-d",
                    "--rm",
                    "--name",
                    self._sq_container,
                    "--network",
                    self._net_name,
                    "-p",
                    "127.0.0.1::9000",
                    "-e",
                    "SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true",
                    "-e",
                    "SONAR_WEB_JAVAOPTS=-Xmx1g -Xms512m",
                    "-e",
                    "SONAR_CE_JAVAOPTS=-Xmx1g -Xms512m",
                    self.sonarqube_image,
                ],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self._started = True

            port_res = subprocess.run(
                ["docker", "port", self._sq_container, "9000/tcp"],
                check=True,
                stdout=subprocess.PIPE,
                text=True,
            )
            host_binding = port_res.stdout.strip().splitlines()[0]
            local_base_url = f"http://{host_binding}"

            self._wait_for_up(local_base_url)
            admin_pass = f"Cbom!{uuid.uuid4().hex[:12]}"
            self._sonar_token = self._configure_profiles(local_base_url, admin_pass)
            return True
        except Exception as exc:
            self._failed_boot_reason = str(exc)[:180]
            self.close()
            return False

    def scan_repo(
        self,
        repo_dir: str,
        work_dir: str,
        project_key: str | None = None,
    ) -> tuple[list[dict], list[dict], str]:
        """Runs sonar-scanner-cli against the shared SonarQube instance for one repo."""
        if not self.ensure_started():
            return [], [], f"sonar-boot-err={self._failed_boot_reason}"

        out_dir = os.path.join(work_dir, "sonar-out")
        os.makedirs(out_dir, exist_ok=True)
        cbom_out_path = os.path.join(out_dir, "cbom.json")
        safe_key = project_key or f"cbom-audit-{uuid.uuid4().hex[:8]}"

        scanner_cmd = [
            "docker",
            "run",
            "--rm",
            "--network",
            self._net_name,
            "-v",
            f"{repo_dir}:/src:ro",
            "-v",
            f"{out_dir}:/out",
            "-e",
            f"SONAR_HOST_URL=http://{self._sq_container}:9000",
            "-e",
            f"SONAR_TOKEN={self._sonar_token}",
            self.scanner_image,
            f"-Dsonar.projectKey={safe_key}",
            "-Dsonar.sources=/src",
            "-Dsonar.exclusions=**/test/**,**/tests/**,**/vendor/**,**/node_modules/**,**/docs/**",
            "-Dsonar.java.binaries=/src",
            "-Dsonar.cfamily.build-wrapper-output.bypass=true",
            "-Dsonar.scm.disabled=true",
            "-Dsonar.cbom.export=true",
            "-Dsonar.cbom.output=/out/cbom.json",
        ]

        try:
            scan_proc = subprocess.run(
                scanner_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self.scan_timeout_sec,
            )
        except subprocess.TimeoutExpired:
            return [], [], f"sonar-crypto=timeout({self.scan_timeout_sec}s)"
        except Exception as exc:
            return [], [], f"sonar-crypto-err={str(exc)[:180]}"

        if not os.path.exists(cbom_out_path):
            alt_path = os.path.join(out_dir, "bom.json")
            if os.path.exists(alt_path):
                cbom_out_path = alt_path
            else:
                tail_err = " ".join((scan_proc.stderr or scan_proc.stdout).split())[-200:]
                return [], [], f"sonar-crypto=0 (exit={scan_proc.returncode}: {tail_err})"

        try:
            with open(cbom_out_path, encoding="utf-8") as f:
                sonar_cbom = json.load(f)
        except Exception as exc:
            return [], [], f"sonar-crypto-parse-err={str(exc)[:180]}"

        components = sonar_cbom.get("components") or []
        dependencies = sonar_cbom.get("dependencies") or []
        for comp in components:
            props = comp.setdefault("properties", [])
            if not any(p.get("name") == "scanner:source" for p in props):
                props.append({"name": "scanner:source", "value": "sonar-cryptography"})

        return components, dependencies, f"sonar-crypto={len(components)}"

    def close(self) -> None:
        """Stops the shared SonarQube container and cleans up the Docker network."""
        subprocess.run(
            ["docker", "rm", "-f", self._sq_container],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["docker", "network", "rm", self._net_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._started = False
        self._sonar_token = None
