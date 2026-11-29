# CBOM Scan Worker

A GitHub Actions worker that drains the CBOMkit scan queue, scans repositories with the CBOMkit service, and uploads the resulting Cyber Bill of Materials (CBOM) reports to a configured server.

## How it works

The `CBOMkit Scan Queue Worker` workflow:

1. Starts a temporary PostgreSQL database and the CBOMkit backend using Docker Compose.
2. Waits for the backend API to become available.
3. Requests the next repository from the scan queue.
4. Submits the repository URL and branch to CBOMkit for scanning. If the queued job includes a GitHub token, it is passed to CBOMkit as repository credentials.
5. Waits for the CBOM report, then uploads it to the scan server.
6. Continues until the queue is empty or the worker window ends, and tears down its containers.

## Workflow triggers

The workflow is defined in [`.github/workflows/cbom-worker.yml`](.github/workflows/cbom-worker.yml). It runs when:

- The repository receives a `repository_dispatch` event of type `scan_queued`.
- Its scheduled run occurs (every four hours).
- A user starts it manually with **Actions → CBOMkit Scan Queue Worker → Run workflow**.

## Configuration

Add these repository or organization **Actions secrets** before running the worker:

| Secret | Purpose |
| --- | --- |
| `CBOM_SERVER_URL` | Base URL of the server that provides the scan queue and accepts uploaded CBOM reports. |
| `CBOM_WORKER_TOKEN` | API key sent in the `X-API-Key` header when communicating with that server. |

Queued scan jobs should provide a repository URL and scan ID. A branch can also be supplied; if it is omitted, the worker uses `main`. A GitHub token is optional and is used when included in the queued job.

## Components

- **GitHub Actions workflow** — orchestrates queue processing and uploads.
- **`docker-compose.worker.yml`** — starts PostgreSQL 16 and the CBOMkit backend (`ghcr.io/cbomkit/cbomkit:latest`) for the scan run.
- **CBOM server** — external service configured through the two Actions secrets; it supplies queued work and receives scan results.

## Running a scan

To process queued scans manually, open the repository's **Actions** tab, select **CBOMkit Scan Queue Worker**, and choose **Run workflow**. The worker exits when there are no actionable jobs in the queue. Logs for each run are available in the workflow run details.

To trigger a run from another system, send a GitHub `repository_dispatch` event with the event type `scan_queued`. The dispatch starts queue processing; scan details are obtained from the configured CBOM server.

## Operational notes

- Each workflow run has a 120-minute job timeout. The worker stops starting additional queue items after its 50-minute processing window, allowing later scheduled or dispatched runs to continue the queue.
- Docker Compose services are removed at the end of the run, including their volumes; the worker's PostgreSQL data is temporary.
- The backend image currently uses the `latest` tag. Pin an image version or digest if you need reproducible worker runs.
- Do not commit API keys, personal access tokens, or other credentials to the repository. Store server credentials in GitHub Actions secrets.

## Repository files

```text
.github/workflows/cbom-worker.yml  # Queue worker workflow
Docker-compose.worker.yml          # PostgreSQL and CBOMkit backend services
README.md                          # Project documentation
```

> The Compose filename is `docker-compose.worker.yml` (lowercase) in this repository.
