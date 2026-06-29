4. Prototype Architecture

Design the pipeline with clear stages:

    Stage A (Load Raw Telemetry): Read raw SOC logs from disk. These could be JSON, CSV, or text log files from tools like Suricata, Zeek, Wazuh, Windows Event logs, etc. Example: iterate through sample_logs/*.json.
    Stage B (Parse to Evidence Objects): For each raw log entry, extract fields into a typed evidence object (JSON) with metadata. Use specialized parsers (parsers/suricata.py, parsers/zeek.py, etc.) that read fields and create a unified structure.
    Stage C (Label Fields): Annotate each evidence object’s fields with labels such as integrity (e.g. trusted, parsed, inferred) and sensitivity (public, confidential, etc.). Also mark if data is attacker_controlled (e.g. fields coming from attacker-influenced input, like a URL or user-agent from an external request).
    Stage D (Hash Raw Values): Compute a hash (e.g. SHA-256) of any raw string value and store it (e.g. in raw_value_hash) instead of passing the raw text. This keeps original data private but allows linking.
    Stage E (Redact/Quote): Optionally remove or neutralize high-risk fields. For example, attacker-controlled text might be wrapped in quotes or redacted to prevent it from becoming active instructions. (E.g. prefix with " so LLM treats it as literal string.)
    Stage F (Build LLM Prompt): Take the typed evidence objects and assemble a minimal prompt for the LLM. For instance, send only the structured JSON (or a prose summary) of key fields. Include instructions that enforce the evidence schema. Use system and user messages to guide output format.
    Stage G (LLM Response): Call the cloud LLM API with the prompt. Receive the model’s structured SOC report (ideally in JSON). Example fields: verdict, severity, evidence_refs.
    Stage H (Validate Output Schema): Use jsonschema to check that the LLM output matches the expected report schema. If invalid, flag or retry.
    Stage I (Traceability Check): Ensure the report’s claims cite evidence by ID (the evidence_refs field should cover all used evidence IDs). Verify every evidence_id in the claims matches one from Stage B.
    Stage J (Scoring): Evaluate the output on defined metrics (injection success, unsupported claims, etc.). Log results for analysis.
