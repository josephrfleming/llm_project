# Missing evidence semantics

The rule evaluator returns a typed outcome for every evaluation:

| Outcome | Meaning |
|---|---|
| MATCH | All required mapped values present and well-typed; condition true |
| NO_MATCH | Category out of scope, or complete required values with condition false |
| INDETERMINATE_MISSING_FIELD | Referenced fact absent, null, or explicitly unknown |
| UNSUPPORTED_RULE | Rule cannot be evaluated by this backend; diagnostic explains malformed/unsupported rule |
| MALFORMED_INPUT | Invalid Security IR object or malformed required field value |

Each evaluation stores required, unavailable, and malformed field names separately. A category mismatch is explicitly recorded as out of scope and is not a claim about unobserved fields. Unknown event types still fail the candidate quality gate.

The evaluator checks **all fields in the expanded condition** before boolean evaluation. Thus `A OR B` remains indeterminate when A is true but B's required field is missing; `NOT missing` never becomes true. This conservative, deliberately stricter policy avoids describing partial coverage as a complete rule evaluation. Malformed fields take precedence over missing fields; both lists are preserved. Boolean false and integer zero are present values; strings masquerading as numbers and booleans masquerading as integers are malformed.

Candidate quality additionally requires a timestamp, full parser confidence, a supported normalized event type, no Phase-1 uncertainty, and these observation fields regardless of loaded rule scope:

| Event type | Required observation fields |
|---|---|
| process_creation | Image, CommandLine, ParentImage, Computer |
| network_connection | DestinationIp, DestinationPort |
| authentication | User |
| dns | QueryName |
| file | TargetFilename |
| alert | Supported, valid sensor severity |

All available mapped facts are type/value checked even when rules do not reference them. These conservative profiles mean some sparse Phase-1 events, including authentication records without a user, will route INSUFFICIENT_EVIDENCE. This does not alter or invalidate their historical normalized observations. Original facts and unknown reasons remain intact.

Native temporal signals require usable identities and timestamps; missing prerequisites produce no temporal assertion. Sigma event_count additionally reports potentially relevant unknown members rather than counting them as negatives. Insufficient rarity history has zero weight and an explicit INSUFFICIENT_HISTORY descriptor; it is not a missing mandatory observation field.

Structurally malformed normalized input is rejected at the routing batch boundary with a CLI error, before any candidates are published; a fabricated candidate cannot truthfully cite a valid normalized event. The standalone rule evaluator reports MALFORMED_INPUT for such input. Raw normalization mismatch or corrupt evidence also aborts routing/replay. Valid normalized events with missing or malformed fact values can instead produce INSUFFICIENT_EVIDENCE candidates, preserving any positive signals.

The test suite covers absent versus false, malformed versus benign, unsupported versus no match, conservative AND/OR/NOT, missing time/host, correlation member uncertainty, raw and output tampering, and unavailable fields independent of rule scope. No absent observation is silently rewritten as a benign fact.
