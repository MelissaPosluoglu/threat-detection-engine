# Local incident workflow

The dashboard reuses the existing incident lifecycle and audit history. Case
status is separate from detection severity and from remediation of an affected
system. Changing a status does not perform any action against a host or account.

## Enable local editing

The incident workspace is read-only by default. From the project root in
PowerShell, with the virtual environment active:

```powershell
$env:TDE_ENABLE_LOCAL_IMPORTS = "1"
$env:TDE_ENABLE_LOCAL_STATUS_EDITS = "1"
python -m streamlit run dashboard.py --server.address 127.0.0.1 --server.port 8502
```

Local imports are optional and independent of incident status editing. To
return to read-only incident management, stop Streamlit, remove the editing
flag, and restart it.

```powershell
Remove-Item Env:TDE_ENABLE_LOCAL_STATUS_EDITS -ErrorAction SilentlyContinue
python -m streamlit run dashboard.py --server.address 127.0.0.1 --server.port 8502
```

The feature requires an explicit editing flag and a configured loopback
listener. This is a trusted-local-development restriction, **not authentication
or role-based authorization**. Do not enable the flag on a public/shared demo
or expose an editing-enabled local server through a proxy or tunnel. Public
demos must keep uploads and status editing disabled.

## Lifecycle

| Current state | Action | New state |
| --- | --- | --- |
| Open | Start investigation | Investigating |
| Investigating | Mark resolved | Resolved |
| Resolved | Reopen incident | Investigating |

Only transitions permitted by the existing storage policy are exposed. Select
a case in **Incidents**, then click its available action. The case retains its
severity, evidence, linked alerts, identifiers, and observation timestamps. The
database, case queue, and status counters refresh on the next render. A status
filter that would hide the updated case is reset to All.

## Persistence and audit behavior

The action callback checks the selected dataset and resolves its database
path from the server-side dataset registry. No user-supplied path is accepted.
An imported batch cannot change the status of an identically identified
incident stored in a different batch.

SQLite validates the transition and compares the stored status with the
status displayed when the action was offered. The comparison, status update,
and insertion of the history record are handled within the same write
transaction. If the displayed status no longer matches, the action is
rejected and the analyst is prompted to review the refreshed case. This is
a status comparison, not a general record-version or actor-identity system.

The **Status history** tab shows the previous status, new status, and UTC
timestamp. It is not a tamper-proof audit log and does not record an
authenticated analyst identity. Rerunning the same analysis preserves history
and existing incident statuses.

## Tests

```powershell
python -m pytest tests/test_incident_workflow.py -v
```

The regression tests cover opt-in and loopback restrictions, allowed and
invalid transitions, audit timestamps, stale actions, dataset isolation,
existing storage compatibility, and preservation during reanalysis.
