#!/usr/bin/bash
# HUMAN-ONLY permission test. Do not execute as part of Phase12C engineering.
set -eu
if [[ ! -t 0 || ! -t 1 ]]; then
    echo 'Run manually in an interactive terminal; never pipe a password.' >&2
    exit 2
fi
umask 077
cd /home/whitehat/Desktop/evidence-first-soc
amendment_hash=$(PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m evidence_first_soc.capture_amendment.protocol)
# Human terminal authentication only. Never performed by Phase12C engineering.
/usr/bin/sudo -v
permission_session="/home/whitehat/Desktop/evidence-first-soc/data/lab_capture/$(date -u +%Y%m%dT%H%M%SZ)-phase12c-${amendment_hash:0:12}-permission-preflight"
mkdir -- "$permission_session"
mkdir -- "$permission_session/zeek"
printf '%s\n' "$amendment_hash" > "$permission_session/amendment_hash.txt"
date -u +%Y-%m-%dT%H:%M:%SZ > "$permission_session/start_utc.txt"
printf 'Permission-only session: %s\nPress Ctrl-C about five seconds after listening on lo appears. No trial actions.\n' "$permission_session"
cd "$permission_session/zeek"
# Retain the unprivileged supervisor PID; Ctrl-C forwards through sudo to Zeek.
set +e
/usr/bin/timeout --signal=INT --kill-after=30s 600s /usr/bin/sudo -- /usr/bin/zeek -b -C -i lo -f 'host 127.0.0.1 and (tcp portrange 65001-65002 or udp port 53535 or tcp port 18080 or tcp port 18443 or udp port 18444)' -w capture.pcap /home/whitehat/Desktop/evidence-first-soc/experiments/phase12a/labeled_campaign_preflight_v1/assets/campaign.zeek &
permission_timeout_pid=$!
printf '%s\n' "$permission_timeout_pid" > "$permission_session/timeout_pid.txt"
permission_stop_requested=0
trap 'permission_stop_requested=1; kill -INT "$permission_timeout_pid" 2>/dev/null || true' INT
wait "$permission_timeout_pid"
capture_exit_status=$?
if [[ "$permission_stop_requested" == 1 ]]; then
    wait "$permission_timeout_pid"
    capture_exit_status=$?
fi
set -e
trap - INT
printf '%s\n' "$capture_exit_status" > "$permission_session/capture_exit_status.txt"
date -u +%Y-%m-%dT%H:%M:%SZ > "$permission_session/end_utc.txt"
printf 'Capture exit status: %s\nRecord manual PASS or FAIL using manual_permission_preflight.md. Do not run smoke actions.\n' "$capture_exit_status"
