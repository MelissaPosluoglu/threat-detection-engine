# Local Docker deployment

## Purpose and prerequisites

The Docker setup packages the existing Streamlit SOC dashboard and Python detection engine as a local, synthetic-data-only demo. It does not publish an application to the internet. Install or start Docker Desktop with Linux containers on Windows, or use a compatible Linux Docker Engine (28.0 or later) and Docker Compose v2. The native Python virtual environment remains independent.

Docker is intentionally a separate demo mode: both local import and status-editing flags are disabled. The normal native Streamlit command still supports explicitly enabled local workflows.

## Start and verify

From the repository root:

```powershell
docker version
docker compose version
docker compose config
docker compose up --build -d
docker compose ps
docker compose logs --tail=80 dashboard
```

First ensure the Docker Engine is updated to at least 28.0.0 if using the published-port commands. Check that the server is running and wait until the health check reports healthy. Open <http://127.0.0.1:8503>. The container listens on port 8501; the published port is 8503 on host loopback only, leaving the usual native port 8502 available.

Run these checks:

```powershell
(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8503/_stcore/health).StatusCode
docker compose exec dashboard python -m threat_detection_engine.demo
docker compose exec dashboard python -c "import os; print(os.getuid())"
```

Expect HTTP 200 after startup, `Synthetic demo ready: 17 events, 3 alerts, 2 incidents.` and UID `10001`.

On a fresh volume the Overview page displays the sample analysis, including 2 Open incidents. Confirm that Analysis disables CSV upload, Incidents is read-only, Evaluation displays the baseline, and PDF/JSON downloads work. The sample-analysis action remains available and reuses the same sample dataset.

## Stop, restart and persistence

```powershell
docker compose down
docker compose up -d
```

Docker Compose creates a dedicated named volume for `/app/data/local`. Stopping or replacing the container does not delete the named volume. It is not a bind mount of the project's local `data/local` directory. The image creates its initial SQLite database from just two bundled sample CSVs, not from a host database. At container startup, the initializer checks the current volume against the expected synthetic analysis and refuses incompatible records instead of replacing it.

If initialization fails because the sample data or schema has legitimately changed, review the logs and create a fresh dedicated demo volume after preserving anything needed. **Do not remove the named volume unless you intend to delete its contained data.** There is no automated migration or deletion.

## Security and reproducibility boundaries

- `.dockerignore` starts with a deny-all rule and permits only explicitly named application source files, CSS, Streamlit config, package metadata and verified synthetic CSV fixtures. Private databases, logs, secrets and Git metadata are not passed to the build.
- The image uses the Python 3.11 slim base and installs the existing dashboard extra. The container runs as UID/GID 10001, not root. Compose drops Linux capabilities and uses no-new-privileges. There is no host directory mount.
- The engine only publishes to host loopback in the provided Compose file. Docker documentation notes a localhost port publishing caveat on Engine releases before 28.0.0. No user authentication, TLS or public access controls are provided. Do not expose this service through a tunnel, proxy, or public network.
- The container has an HTTP liveness check for Streamlit, not an end-to-end UI test. The seed/verification command runs before the server starts.
- The base image tag and dependency ranges are not immutable locks. A rebuild may resolve newer compatible packages. This is a more repeatable environment, not a byte-for-byte reproducible image. Exact version locking, dependency vulnerability scanning and public deployment hardening remain separate tasks. Both [Phase 7 and Phase 8 hosted CI runs](ci.md) passed, including the isolated Docker smoke test. The separate public entry point is documented in [public demo](public-demo.md).

## Verification status

Seven unit tests cover seed behavior and preservation of existing data. The full Windows regression reported 184 passing cases and 12 subtests on 26 December 2026. On 26–27 December, the image was built and run successfully in Docker Desktop (Engine 27.3.1, Compose 2.30.3) using `docker compose run` without host port publication. The demo initializer reported 17 events, 3 alerts and 2 incidents; UID 10001, zero effective capabilities, NoNewPrivs 1, Seccomp 2, healthy status and internal HTTP 200 were observed. Seccomp mode confirms a filter is active but does not identify it. The temporary container was stopped. The published-port browser check remains pending until Docker is updated; production or public access remains outside this setup.

Official references:

- [Streamlit Docker deployment](https://docs.streamlit.io/deploy/tutorials/docker)
- [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)
- [Docker named volumes](https://docs.docker.com/engine/storage/volumes/)
