# Bounded Sigma support

The parser is pinned to **pySigma 0.11.23**, with PyYAML 6.0.3 for safe, duplicate-rejecting YAML loading. The local backend traverses pySigma's condition AST; it does not generate or execute query strings or commands. pySigma is compatible with the repository's installed Python 3.14 environment. This is deliberately not full Sigma compatibility.

Upstream parser references: [pySigma rule API](https://sigmahq-pysigma.readthedocs.io/en/v0.11.21/Sigma_Rules.html) and [Sigma correlation specification](https://sigmahq.io/docs/meta/correlations.html). The installed, pinned implementation was inspected and tested; this document describes this project's narrower contract.

## Supported subset

- One rule per `.yml`/`.yaml` file; explicit string ID and title required (pySigma validates rule structure/IDs).
- A `logsource` containing only a mapped `category`: process_creation, network_connection, authentication, dns, alert, or file.
- Field equality with correctly typed string, integer, or boolean values.
- String `contains`, `startswith`, or `endswith`, one modifier per field.
- Lists of values as OR; multiple fields in one mapping as AND; lists of mapping selections as OR.
- One string condition using named selections, parentheses, `and`, `or`, `not`, and pySigma `1 of` / `all of` selection expansion. Empty expansions fail closed.
- Case-insensitive string comparison using Python regex IGNORECASE behavior; integer and boolean comparison is type-strict. Regex patterns are generated solely from escaped literals and modifier boundary wildcards. Raw rule regex is rejected.

Unsupported: explicit `*`/`?` wildcards in field values; regex, field references, null/existence tests, `all` modifiers, base64, CIDR, pipelines, filters, product/service/definition constraints, unbound fields, keyword-only selections, condition lists, legacy aggregation/timeframe, and unrecognized top-level keys. Metadata such as level, tags, or falsepositives is retained in exact archived rule bytes but does not alter routing weights. Level is not treated as sensor severity. No vendor constraints are silently dropped.

Maximum rule size is 64 KiB, condition length 2,048 characters, and expanded condition size 256 leaves. YAML anchors, aliases, duplicate keys, and executable tags are rejected. Rules are never executed. A malformed rule gets `MALFORMED_RULE`; an unsupported rule gets `UNSUPPORTED_RULE`. Neither can match. At evaluation both yield `UNSUPPORTED_RULE` with the original typed diagnostic preserved. Invalid YAML is not a negative detection.

## Bounded Sigma correlation

Only `event_count` is supported, with exactly one referenced supported base rule ID, `group-by: [Computer]`, a timespan from one second to one day using integer `s`, `m`, or `h`, and `condition: {gte: N}` where N is 2..1000. No nested correlations, aliases, generate settings, multiple referenced rules, other grouping fields, or temporal/value-count Sigma correlation types are supported.

Evaluation uses the current input batch, never the rarity history. For each matching anchor event, count distinct base-rule matches in `[anchor_time - timespan, anchor_time]`, including equal timestamps. Groups use exact Computer value **and sensor identity** to respect Phase-1 identity boundaries. Each match retains every member event ID and its supporting time span through the rule signal. Events outside the base category or with a definite base NO_MATCH do not contribute. Potential in-window members with missing/malformed base fields, host, or timestamp make the correlation indeterminate/malformed, even if known members already reach the threshold. No rule-negative count is inferred from unavailable data.

## IR bindings

`security-ir-binding/1.0.0` is implemented in `routing/bindings.py`. Semantic paths describe a read-only view over unchanged Phase-1 flat facts:

| Sigma field | Semantic Security IR path | Phase-1 fact | Type |
|---|---|---|---|
| Image | process.executable | image | string |
| CommandLine | process.command_line | command_line | string |
| ParentImage | process.parent.executable | parent_image | string |
| ProcessGuid | process.guid | process_guid | string |
| ParentProcessGuid | process.parent.guid | parent_process_guid | string |
| DestinationIp | network.destination.ip | dst_ip | IP string |
| DestinationPort | network.destination.port | dst_port | integer 0..65535 |
| Computer | host.name | host | string |
| User | user.name | user | string |
| AuthenticationSuccess | authentication.success | auth_success | boolean |
| QueryName | dns.question.name | dns_name | string |
| TargetFilename | file.path | filename | string |

All strings must be nonempty. No string-to-number coercion occurs. Binding logic contains no rule-specific vendor interpretation.

Every rule reference stores ID, title, relative source path in its ruleset, exact SHA256, modified/date when present, parser version, evaluator version and source hash, binding version and source hash, supported status, diagnostic, and ruleset snapshot hash. The snapshot hashes the ordered rule references. Original rule files are copied into each run bundle, preserving historical interpretation.

## Project fixture corpus

Four project-owned experimental rules ship in `src/evidence_first_soc/routing/rules/`: encoded PowerShell attributes, Office shell child, shell connection to test port 4444, and repeated encoded shell event_count. They are tests, not production detections. No public Sigma rules were imported.

`tests/fixtures/routing/sysmon.jsonl` has eight synthetic events. Rows 1–3 exercise repeated encoded PowerShell; row 4 uses Get-Date without the encoded argument. Row 5 is an Office shell child; row 6 uses a notepad child. Row 7 uses port 4444; row 8 uses 443. Two repeated matches are the below-threshold counterpart for three matches. Test-generated controls additionally cover distinct users, destinations, sensors, timestamps, rarity populations, and malformed/missing fields. No `malicious=true` field participates in evaluation.
