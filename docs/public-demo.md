# Public portfolio demonstration

**Live demo:** [threat-detection-engine.streamlit.app](https://threat-detection-engine.streamlit.app)

The public entry point is `public_demo.py`. Do not deploy the local `dashboard.py`, or expose an editing-enabled local server through a proxy or tunnel.

## Deployment boundary

```mermaid
flowchart TD
    A[Bundled sample CSVs] --> B[Existing detection pipeline]
    B --> C[(Fresh temporary synthetic SQLite database)]
    C -->|Read-only queries| D[Public SOC workspace]
    D --> E[In-memory incident PDF]
    F[Bundled labeled evaluation fixture] --> G[Evaluation and threshold study]
    G --> D
    G --> H[In-memory PDF and JSON]
    I[Developer local database and imports]
    J[CSV upload and status editing]
```

The disconnected nodes at the bottom represent paths that are not exposed in the public workspace.

- The entry point generates its own synthetic dataset from exactly two bundled files. A process-local Streamlit cached resource owns a temporary directory, independent of the configured local database and import directory. A cache reset or process restart creates a fresh dataset; no persistent shared mutable case history is needed.
- The public dataset registry contains only this generated database. The local upload and status-editing opt-ins are ignored even if accidentally enabled in the environment. The sample-analysis action becomes a link to the already generated results.
- All analysis, history and report reads use SQLite read-only URI connections. Visitors cannot modify the shared case database through the application. The evaluation settings are temporary and exports remain session-scoped, in memory.
- The public view uses the original presentation, filtering, evidence inspection, Evaluation and download controls. Its purpose is demonstration, not authentication or isolation for sensitive data.
- The temporary database is seeded by application code on startup, not shipped as a file. Neither any local DB, imported file, credentials nor generated private report belongs in Git.
- The four direct dashboard dependency versions in `requirements.txt` match the successful first CI run. They are not a full transitive dependency lock. Review security updates regularly.

## Verify locally before hosting

From the repository root in an activated virtual environment:

```powershell
python -m pip install -r requirements.txt
python -m pip check
python -m pytest tests/test_public_demo.py -v
python -m pytest -q
python -m streamlit run public_demo.py --server.address 127.0.0.1 --server.port 8502
```

The expected fresh demo displays 17 events, 3 alerts and 2 Open incidents, without the need to run an analysis manually. Check every page, especially the absence of an uploader, status buttons and a mutable sample-analysis action. Prepare one incident PDF and one evaluation PDF/JSON pair; change the evaluation threshold and confirm the operational incident view remains unchanged. This test does not require Docker or changing existing local database files.

The test module includes a Streamlit AppTest (script-level UI exercise, not a real browser test). It verifies the public behavior even with both local opt-ins set and with unrelated local/imported database paths.

## Deploy on Streamlit Community Cloud

1. Confirm the full local test run and the new GitHub Actions run. Inspect tracked files to ensure only synthetic data and no secrets/database files are present.
2. Sign in at [share.streamlit.io](https://share.streamlit.io/) and connect GitHub as needed. Use **Create app** and the option for an existing app.
3. Choose `MelissaPosluoglu/threat-detection-engine`, branch `main`, and main file path `public_demo.py`. Choose Python 3.11 in Advanced settings; do not enter any secrets. An optional custom subdomain must be available.
4. Deploy. Wait for successful startup, check logs in the app management panel if necessary, and verify the actual address.
5. Check app privacy in Sharing settings. For a public portfolio, verify the URL in a signed-out/private browser session.
6. Repeat the local acceptance checks, including report downloads and evaluation changes. Capture screenshots from the actual synthetic demo. Add the verified URL and screenshots to the README only after these checks pass.

Community Cloud is a free hosting service subject to its resource and availability limits. Apps may sleep, restart or be rate limited; no uptime commitment applies to this project. The hosted environment is managed by the provider. The project keeps the existing local loopback configuration; if hosting-specific startup configuration is needed, review the actual Cloud logs rather than weakening the local workspace defaults.

Official references: [Deploy](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy), [dependencies](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/app-dependencies), [sharing](https://docs.streamlit.io/deploy/streamlit-community-cloud/share-your-app), [limitations](https://docs.streamlit.io/deploy/streamlit-community-cloud/status).

## Acceptance status

The public entry point is implemented. All eight public-demo tests passed locally on Windows on 27 December 2026. The full regression passed 192 cases and 12 subtests. The local browser displayed 17 events, 3 alerts and 2 Open incidents. The [Phase 8 GitHub Actions run](https://github.com/MelissaPosluoglu/threat-detection-engine/actions/runs/52025460203) passed 192 cases and 12 subtests on Windows and Linux and passed the Docker smoke job. The Cloud application is online at [the public URL](https://threat-detection-engine.streamlit.app) and was opened in a separate unsigned-in browser session. The correct sample counts, disabled uploads, read-only incidents, baseline evaluation and incident/evaluation report preparation with download controls were observed. Actual hosted file download/content checks and comprehensive browser acceptance remain separate manual checks; they are not established by CI or report preparation alone.
