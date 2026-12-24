import json
import os
import urllib.error
import urllib.request


def main() -> None:
    server_url = os.environ["CBOM_SERVER_URL"].rstrip("/")
    req = urllib.request.Request(
        f"{server_url}/api/queue/scan/request-pickup",
        headers={"X-API-Key": os.environ["CBOM_WORKER_TOKEN"]},
        method="PUT",
    )

    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = resp.read()
    except urllib.error.HTTPError as err:
        if err.code in (204, 404):
            body = b""
        else:
            raise

    if not body.strip():
        print("Scan queue is empty; ending workflow.")
        write_output("has_jobs", "false")
        return

    payload = json.loads(body)
    job = payload.get("scan") or payload.get("job") or payload
    target_type = str(job.get("targetType") or job.get("target_type") or "repo").strip().lower()
    target_ref = job.get("targetRef") or job.get("target_ref") or job.get("url") or job.get("repo_url") or job.get("repoUrl")
    scan_id = job.get("scanId") or job.get("scan_id") or job.get("id")

    if not target_ref or not scan_id:
        print("Queue response contains no actionable scan; ending workflow.")
        write_output("has_jobs", "false")
        return

    first_scan_file = os.path.join(os.environ["RUNNER_TEMP"], "first-scan.json")
    with open(first_scan_file, "w", encoding="utf-8") as f:
        json.dump(payload, f)
    os.chmod(first_scan_file, 0o600)

    write_output("has_jobs", "true")
    write_output("target_type", target_type)
    print(f"Claimed initial {target_type} job {scan_id} ({target_ref}); proceeding.")


def write_output(key: str, value: str) -> None:
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as out:
            out.write(f"{key}={value}\n")


if __name__ == "__main__":
    main()
