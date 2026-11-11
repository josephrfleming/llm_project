# Capture privilege decision v1
CAPTURE_PRIVILEGE_MODE = SUDO_ZEEK_PROCESS
CAPTURE_PERMISSION_REMEDIATION = READY_FOR_MANUAL_PREFLIGHT

Only the Zeek capture process is launched through sudo. The existing timeout supervisor, client/server processes, journals, normalization and analysis remain unprivileged. No sudo -E, sudo -S, password automation, credentials, persistent file capabilities, sysctls, firewall, interface, accounts, software installation or daemon changes. Sudo availability was inspected by path only; authorization and successful capture are not claimed.

Phase12B's unprivileged failure is retained. This amendment authorizes a human-only permission test, not smoke actions or primary execution. If sudo is unavailable or denied, stop and report FAIL. Do not substitute persistent capabilities. The root-owned output access plan changes access metadata only, after closure and hashing. Rules, source visibility, trial order and analysis are unchanged.
