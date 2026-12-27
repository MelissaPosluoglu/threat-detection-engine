# Continuous integration

The GitHub Actions workflow at [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) turns the manual regression process into an automated repository check. It is not a deployment pipeline and does not publish an application or container image.

## Triggers and jobs

The workflow runs for pushes to `main`, pull requests targeting `main`, and manually requested runs. Concurrent runs for the same ref cancel older in-progress runs.

| Job | Runner | What it verifies |
|---|---|---|
| Python 3.11 / ubuntu-latest | GitHub-hosted Linux | Editable dependency installation, dependency consistency, full pytest suite, synthetic evaluation CLI |
| Python 3.11 / windows-latest | GitHub-hosted Windows | Same checks on Windows, including SQLite resource handling |
| Docker build and smoke test | GitHub-hosted Linux | Runs after both matrix jobs pass: Compose validation, image build, internal health and HTTP, UID/GID, security settings, synthetic database contents and baseline PDF/JSON export |

The two operating-system jobs run in parallel with fail-fast disabled, so a failure in one does not cancel the other. The container job depends on the entire matrix. It uses a fresh dedicated CI volume on the hosted runner, never mounts or publishes the developer's data, and deliberately leaves service ports unpublished. Local uploads and status editing must be disabled and incidents are initially Open. The container job prints relevant logs even if an earlier check fails and removes its own disposable container, network and volume.

## Security design

- Workflow-level token permissions are limited to repository contents read access. Checkout does not persist Git credentials.
- The trigger is `pull_request`, not `pull_request_target`. The workflow runs on GitHub-hosted runners and has no deployment secrets or write-token step.
- Official checkout and Python setup actions are pinned to their full release commit SHAs, not mutable version tags. The human-readable release versions appear in YAML comments. Review new releases and update the SHA when appropriate.
- The Docker smoke test checks no published ports, internal HTTP 200, UID/GID 10001, no effective Linux capabilities, NoNewPrivs 1, and Seccomp mode 2 (an active filter, not identification of its exact policy).
- The runtime image generates a baseline evaluation PDF and JSON inside its temporary directory. The PDF header and JSON confusion counts are checked. Local operational databases, secrets and report outputs are not uploaded.
- Job timeouts, a bounded health-check loop and explicit cleanup limit runaway test execution.

These checks reduce risk and improve regression detection. They do not prove the absence of vulnerabilities, authenticate users, provide exact dependency locking or validate public deployment. The internal health endpoint is not a substitute for browser end-to-end testing.

## Verification and inspecting future runs

After verifying the staged changes, commit and push to the repository. Open its **Actions** tab, choose the **CI** workflow and open the new run. Inspect both Python matrix jobs and the Docker job. A successful run should show the full test suite passing on each OS, then a healthy container, internal HTTP 200, correct security settings, correct sample counts, and verified evaluation exports. When a job fails, inspect the failed step and relevant log before changing code or configuration.

The [first hosted run (52023395843)](https://github.com/MelissaPosluoglu/threat-detection-engine/actions/runs/52023395843) completed successfully for commit `663086c`. Both operating-system jobs passed 184 cases and 12 subtests, dependency checks and the evaluation CLI. The Docker job passed internal HTTP and health, UID/GID, capability and security checks, 17/3/2 synthetic records, and baseline evaluation PDF/JSON generation. The Phase 8 update installs the pinned direct public-demo dependencies in the matrix and introduces public-demo isolation and AppTest coverage; the [Phase 8 hosted run (52025460203)](https://github.com/MelissaPosluoglu/threat-detection-engine/actions/runs/52025460203) for commit `2676841` passed all three jobs. Both Python jobs passed 192 test cases and 12 subtests, dependency checks and the evaluation CLI; Docker passed the internal smoke checks and evaluation exports. CI uses the current suite rather than hardcoding a count.

## Official references

- [GitHub Actions workflow syntax](https://docs.github.com/actions/writing-workflows/workflow-syntax-for-github-actions)
- [Security hardening for GitHub Actions](https://docs.github.com/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions)
- [actions/checkout v7.0.1 commit](https://github.com/actions/checkout/commit/3d3c42e5aac5ba805825da76410c181273ba90b1)
- [actions/setup-python v7.1.0 commit](https://github.com/actions/setup-python/commit/6d4fd22b20465ccc0f7354476588e8df7c9ca0e0)
- [Docker Compose run](https://docs.docker.com/reference/cli/docker/compose/run/)
