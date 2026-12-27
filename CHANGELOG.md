# Changelog

## 1.0.0

First portfolio milestone of the Threat Detection Engine: an educational, batch-oriented security monitoring and investigation prototype.

### Detection and investigation
- Validated authentication CSV ingestion and UTC normalization.
- Three configurable detection rules, shared-evidence incident grouping and MITRE ATT&CK annotations.
- SQLite persistence, deterministic identifiers, incident lifecycle and UTC status history.
- Six SOC-inspired dashboard views with evidence inspection and explicitly enabled local workflows.

### Evaluation and reporting
- Separate labeled synthetic fixture with 24 scenarios, 137 events and 72 scenario/rule decisions.
- Confusion counts, precision, recall, F1, false positive rate and one-factor threshold sensitivity.
- Selected-incident PDF reports and paired evaluation PDF/JSON exports.

### Engineering and demonstration
- Local Docker demo with non-root runtime and health check.
- GitHub Actions regression on Windows and Linux, plus isolated Docker smoke testing.
- Synthetic-only public entry point, read-only after initialization, hosted at https://threat-detection-engine.streamlit.app.
- Documentation and dashboard screenshots.

Verification before the documentation/version update: [Phase 8 CI](https://github.com/MelissaPosluoglu/threat-detection-engine/actions/runs/52025460203) passed 192 cases and 12 subtests on each OS and the Docker smoke job. The public demo was accessible without authentication. Synthetic evaluation describes development scenarios, not real-world accuracy. The release is not a production SIEM.
