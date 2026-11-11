# Entity identity

Identity categories are EXACT, STRONG, WEAK, and UNRESOLVED. They are qualitative, never probabilities. Provenance says where an assertion came from; it does not make the source truthful. Source-controlled identifiers remain subject to source compromise and identifier reuse outside the declared contract.

| Entity | Identity basis | Scope and uncertainty |
|---|---|---|
| Event | Phase-1 raw record + normalizer version | Exact record-derived identity |
| Host | MachineGuid when source supplies it | Source + sensor namespace; exact source-asserted host identity |
| Host fallback | Computer/host name | Source + sensor; STRONG, with recorded name stability/reassignment assumption |
| Process | ProcessGuid | Scoped host identity; EXACT only with stable machine ID, otherwise STRONG; absent host stays observation-local |
| Process fallback | PID + BootId + ProcessStartTime | Exact only with stable machine identity; PID alone remains observation-local |
| User | UserSid/TargetUserSid | Scoped host; exact only with stable machine identity |
| Username fallback | Observation ID + username | UNRESOLVED; never merges principals; shared text can produce a weak contextual relation |
| Authentication session | MachineGuid + BootId + LogonId/TargetLogonId | Exact scoped logon identity; incomplete scope remains observation-local |
| IP address | Canonical address + source/sensor + host if known + 60-second observed-time bucket | Address identity only; not endpoint ownership, DHCP continuity, or cross-time identity |
| Domain | Lowercase DNS name without trailing dot + sensor namespace | DNS name identity only, not shared infrastructure |
| File | Host scope + exact path text | PATH_IDENTITY, never file-content identity; no case-folding or filesystem alias resolution |

Phase-3 Windows extension bindings read `MachineGuid`, `BootId`, `ProcessStartTime`, `UserSid`, `TargetUserSid`, `LogonId`, and `TargetLogonId` from `EventData` or Wazuh `data/win/eventdata`, including the first-letter lowercase spelling. These are optional source assertions, not values inferred from command text. Real sensor deployments must establish that their collector actually supplies these fields and their scope contracts. The historical normalizer is unchanged; extensions remain traceable through the original raw object. Synthetic fixtures explicitly supply these identifiers.

Every uncertain coalescence retains all supporting event/raw IDs, derivation, category, and assumptions on its node. Context edges retain their own assumptions. Sensor/host namespace boundaries deliberately prevent silent cross-sensor identity reconciliation. Future identity reconciliation should propose reversible relations backed by additional evidence, not rewrite observed IDs.
