# 12H_002 external-skills preflight repair

- **Trigger**: `EXTERNAL_POLICY_OR_SKILLS_REQUIRE_REVIEW: /home/whitehat/.codex/skills` during 12H_001 `prepare`.
- **Owner observation**: Only `.system` cache, five named bundled directories and `.codex-system-skills.marker` at max depth two; no `~/.agents/skills` directory reported.
- **Repair**: Accept only a non-symlinked `.system` marker and the five observed bundled directory names; refuse unknown top-level or nested system-cache entries, symlinks, and nonempty `~/.agents/skills`.
- **Independent restriction**: The new `CODEX_HOME` contains no personal skills; `[skills.bundled] enabled = false` is pinned in the campaign config. This is a structural audit, not assurance of installed skill contents.
- **Drift**: Both preparation and launch check the structure; contract carries audit summary.
- **No automatic permission**: A new contract review and owner development authorization is still required. Old six-hour, 12H_001, and historical grants are unusable.
- **Unchanged**: All 12-hour limits, frozen evidence, historical scores, retained reservations, and no-live-experiment restrictions.
- **Local evidence needed**: Both Codex isolation canaries and the systemd preflight still must succeed on tachy0n.

Original construction reports are preserved unchanged under `lineage/twelve_hour_001/`; the new release reports separate fresh test outcomes.
