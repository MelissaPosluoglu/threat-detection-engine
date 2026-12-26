# Log Ingestion and Normalization

## Purpose

The ingestion module converts structured CSV authentication logs into a consistent, validated security-event representation. This isolates format-specific processing from detection rules.

## Raw and normalized fields

| CSV field | AuthenticationEvent attribute | Conversion |
|---|---|---|
| id | event_id | Strip surrounding whitespace; require non-empty value |
| time | timestamp | Parse ISO-format timestamp, require timezone, normalize to UTC |
| user | username | Strip surrounding whitespace; require non-empty value |
| src_ip | source_ip | Validate and normalize IPv4/IPv6 text |
| destination_host | host | Strip surrounding whitespace; require non-empty value |
| result | outcome | Strip whitespace, lowercase, and map to AuthenticationOutcome |

Supported outcome strings are `success`, `failed`, and `failure` (case-insensitive after trimming). Both failed variants map to `AuthenticationOutcome.FAILURE`.

### Example

Raw CSV row:

```csv
id,time,user,src_ip,destination_host,result
EVT-001,2026-01-15T10:00:00+01:00,alice,192.0.2.10,workstation-01,SUCCESS
```

Normalized representation:

```text
event_id:   EVT-001
timestamp:  2026-01-15T09:00:00+00:00
username:   alice
source_ip:  192.0.2.10
host:       workstation-01
outcome:    success
```

## Implementation

- `parse_authentication_row(row)` converts one raw row into an AuthenticationEvent.
- `load_authentication_events(file_path)` opens the CSV using UTF-8 with optional BOM handling and reads it using the standard-library CSV parser in strict mode.
- `_required_value(row, field)` rejects missing or whitespace-only required values.

The loader verifies all required column names, rejects duplicate header names and unexpected extra row values, and rejects duplicate event IDs within a single file. Extra named columns are tolerated. Input is returned in file order; chronological sorting is performed by the detection stage.

## Error handling and validation

The loader raises `LogParseError` on invalid CSV structure or event data. Row-level errors include the CSV line number. It wraps parsing failures such as invalid timestamps and IP addresses; filesystem errors are not converted into validation errors. The direct row parser raises ValueError for invalid data.

The current implementation uses a fail-fast strategy: invalid input aborts the load rather than returning a partial list. A production ingestion pipeline would need a more resilient strategy, potentially a separate invalid-event quarantine, bounded error reporting, and sensitive-data redaction.

## Sample datasets

| File | Rows | Purpose |
|---|---:|---|
| `data/samples/authentication.csv` | 10 | Normal logins, isolated failures, and a synthetic suspicious sequence |
| `data/samples/password_spraying.csv` | 7 | Synthetic multi-account failure pattern plus benign activity |

The datasets contain fabricated events and no credentials. Their values are designed to exercise the code and illustrate rule behavior; they are not a benchmark of actual attacks and normal enterprise traffic.

## Tests

The ingestion test suite verifies all six normalized fields, UTC conversion, outcome mapping, rejection of invalid input values, sample import, missing required columns, and duplicate event IDs.

## Batch analysis and local CSV imports

The Phase 5 analysis layer orchestrates one or more files as a single batch. It rejects duplicate IDs across the batch and empty event sets, and accepts at most 5,000 events. The dashboard upload path accepts 1–5 CSV files and at most 1 MiB total. It uses generated temporary file names, reuses the same ingestion parser, and removes the temporary directory after analysis. Successfully analyzed batches are passed to persistence. Imported batches are stored separately by content identity, and normalized data remains on disk. See [dashboard usage](dashboard.md).

## Current limitations

Only CSV authentication logs are supported. Data is held in memory. Duplicate IDs are checked per file by the loader, and across the full dataset by the unified detection pipeline. Hostnames and usernames are non-empty strings but are not normalized across identity domains or case variants. The ingestion module does not perform streaming, enrichment, or persistence itself. The separate `storage.py` module persists normalized events and related analysis objects in SQLite.
