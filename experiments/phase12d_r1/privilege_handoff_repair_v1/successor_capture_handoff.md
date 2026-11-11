# Successor handoff

Historical manual_smoke.sh and scripts/phase12d/manual_smoke.py are preserved as evidence. The prospective scripts/phase12d_r1/manual_smoke.py uses the shared smoke_gate.privilege launch boundary. It retains the complete action executor, services, ports, timing and cleanup. It verifies the successor integrity manifest. A successor smoke_session_manifest.json is deliberately NOT supplied; missing manifest causes STOP before services.

Run only the permission preflight described in successor_preflight.md after human authorization. It never imports a service/action executor. After a human PASS, a later separately authorized task must freeze a distinct unused session and human smoke wrapper using this contract, with its own integrity update. Do not modify, overwrite, reuse or analyze the aborted session as source evidence. Do not infer PASS or FAIL for rules 601/602/603/604/606 from this attempt. No primary campaign authorization exists.
