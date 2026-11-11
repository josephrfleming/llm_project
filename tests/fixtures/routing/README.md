# Project-owned Phase-2 fixtures

These eight synthetic Sysmon-shaped records and four packaged YAML rules are authored for this project's tests. They are not imported public rules or production detections. Command strings are inert. The destination 192.0.2.10 is documentation space.

Rows 1–3: repeated encoded PowerShell. Row 4: PowerShell Get-Date control.
Rows 5–6: Office shell child versus notepad child.
Rows 7–8: shell network port 4444 versus 443.

The event_count positive is the third matching row; the second matching row is the below-threshold control. Unit tests additionally generate deterministic boundary, missing-field, malformed, temporal, and history controls through real raw ingestion. `validation_expected.json` contains replay/integrity engineering metrics, not ground-truth detection labels.
