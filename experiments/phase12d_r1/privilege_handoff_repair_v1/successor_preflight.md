# Human permission/launch preflight — NOT RUN

From a real human terminal, run exactly:

```sh
bash /home/whitehat/Desktop/evidence-first-soc/experiments/phase12d_r1/privilege_handoff_repair_v1/manual_preflight.sh
```

This checks the freeze, authenticates with sudo -v, checks sudo -n -- /usr/bin/true, and runs only scripts/phase12d_r1/capture_preflight.py. Do not run this command as part of the repair task. No manual_smoke.sh or successor smoke entry point is invoked.

Expected PASS: noninteractive authorization succeeds; unchanged Zeek command opens lo (`listening on lo`) within 15 seconds; the capture stays alive for five seconds with no unexpected error; the helper sends SIGINT to the exact retained control PID and observes exit 0 within 35 seconds. Review diagnostics for normal capture completion and no sensor errors. An incidental packet count of zero is acceptable. Review preflight_result.json, capture_diagnostics.txt and exact-process closure; preserve all files and perform privileged custody later where needed. Root-owned raw data stays outside this artifact directory.

The preflight creates one uniquely named *-phase12d-r1-permission directory, never reuses the aborted directory, starts no campaign services, and sends no smoke actions. Incidental loopback traffic is permission evidence only. Script status PASS plus human diagnostics/closure review is required; script PASS alone cannot establish source visibility. Failure or lingering owned processes means STOP, preserve diagnostics and inspect exact identity before human cleanup. No automatic retry.

After PASS, STOP. A later separately authorized smoke retry and fresh manifest freeze are required. This preflight is not source-gate evidence, campaign evidence or detection efficacy evidence.
