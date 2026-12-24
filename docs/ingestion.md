# Log Ingestion and Normalization

## Purpose

The ingestion module converts raw authentication logs into a
consistent and validated security event representation.

## Processing Pipeline

1. Read structured CSV logs.
2. Validate the CSV header.
3. Validate required event attributes.
4. Normalize timestamps to UTC.
5. Validate and normalize IP addresses.
6. Normalize authentication outcomes.
7. Detect duplicate event identifiers within the input file.
8. Return structured AuthenticationEvent objects.

## Event Schema

| Field | Type |
|---|---|
| event_id | str |
| timestamp | datetime |
| username | str |
| source_ip | str |
| host | str |
| outcome | AuthenticationOutcome |

## Design Decisions

- Authentication events are represented using immutable dataclasses.
- Authentication outcomes are represented using an enumeration.
- Timestamps are normalized to UTC for event correlation.
- Invalid input is rejected using a fail-fast validation strategy.
- The ingestion module uses the Python standard library to minimize
  runtime dependencies.

## Error Handling

Invalid security logs raise a LogParseError with descriptive error
information. Row-level errors include the CSV line number.

## Testing

The ingestion tests cover valid events, timestamp normalization,
invalid authentication data, missing required columns, duplicate
event identifiers, and sample dataset ingestion.

## Current Limitations

- Only structured CSV authentication logs are supported.
- Invalid events cause the current file import to fail.
- Duplicate event identifiers are checked within individual files.
- Streaming ingestion and persistent event storage are not yet supported.