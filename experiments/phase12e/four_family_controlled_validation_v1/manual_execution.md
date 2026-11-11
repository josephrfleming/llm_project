# One human execution entry point — preparation is not execution authorization

Obtain separate authorization for the exact campaign protocol hash in
integrity_manifest.json. The future human command, from a real controlling terminal:

```sh
/usr/bin/bash /home/whitehat/Desktop/evidence-first-soc/scripts/phase12e/manual_campaign.sh --execute AUTHORIZED_PROTOCOL_HASH
```

Substitute the explicitly authorized 64-character hash, not an unchecked runtime hash.
The final preparation report supplies the concrete command. The launcher requires the
human phrase `EXECUTE SEPARATELY AUTHORIZED PHASE12E V1` before creating the session.
No execution is authorized merely by committing this launcher or by a prior smoke PASS.

Stages: frozen hash/tool verification → interactive sudo -v → sudo -n authorization →
exact fresh-path and local-port checks → private unprivileged services → terminal-preserving
sudo -n capture → readiness → frozen 40 originals and permitted mechanical replacements →
clean SIGINT/closure → independent journal seal → human reauthentication → privileged
custody copy/verification → stop. No additional smoke or privilege capture is included.

The fixed session is `phase12e-four-family-controlled-validation-v1-primary-001`.
Authoritative: `data/lab_capture/<session>/`.
Replay: `data/lab_replay_input/phase12e/<session>/`.
Runtime: `build/phase12e/<session>/`.
These are reservations only and are not created during preparation. A partial session
consumes the reservation. Refuse overwrite, no alternative suffix, no whole-run retry.

If custody authentication expired or collection ended with a preserved clean partial
prefix, the already prepared continuation is:

```sh
/usr/bin/bash /home/whitehat/Desktop/evidence-first-soc/scripts/phase12e/manual_campaign.sh --custody-only AUTHORIZED_PROTOCOL_HASH
```

It does not run collection or any action. It requires actual closed state and a sealed
journal; it refuses an existing replay/result and never assumes successful missing hashes.
Do not use it to bypass uncertain or nonzero capture closure. Preserve evidence and
report that state. After successful custody, offline analysis stays unprivileged and
separate as documented in analysis_plan.md.
