"""Pure, finite allocation proposal from admitted evidence."""

from ipaddress import IPv4Address, IPv4Network
from math import isfinite

from .controller import Snapshot
from .parsers import interval, uuid

POOL = tuple(zip(
    (f"efslab{i:02d}" for i in range(1, 17)),
    (f"virbrefs{i:02d}" for i in range(1, 17)),
    (*(f"10.203.{i}.0/24" for i in range(16, 24)),
     *(f"172.29.{i}.0/24" for i in range(240, 244)),
     *(f"192.168.{i}.0/24" for i in range(240, 244))),
    strict=True,
))
FRESH_NAME = "efs-live-target-002"
STABLE = "NO_RELEVANT_DRIFT_OBSERVED_BETWEEN_TWO_COMPLETE_PASSES"


def select(snapshot, proposed_network_uuid=None, proposed_fresh_target_uuid=None, *,
           now=None, clock_context=None):
    result = {"selected": None, "candidates": [], "prospective_lab_bridge": None,
              "capture_point_requirement": "FUTURE_FRESH_TARGET_TAP",
              "actual_capture_interface": None, "current_sensor_configuration": None,
              "packet_visibility": "NOT_ESTABLISHED"}
    if (type(snapshot) is not Snapshot or snapshot.status != STABLE or len(snapshot.passes) != 2
            or snapshot.passes[0] != snapshot.passes[1] or snapshot.error is not None):
        return dict(result, status="SNAPSHOT_INCOMPLETE")
    if (not clock_context or clock_context != snapshot.clock_context or
            type(now) not in {int, float} or type(snapshot.finished) not in {int, float}
            or not isfinite(now) or not 0 <= now - snapshot.finished <= 300):
        return dict(result, status="SNAPSHOT_AGE_UNCERTAIN_OR_EXPIRED")
    evidence = snapshot.passes[1]
    blockers = []
    missing = proposed_network_uuid is None or proposed_fresh_target_uuid is None
    if not missing:
        try:
            uuid(proposed_network_uuid, 4)
            uuid(proposed_fresh_target_uuid, 4)
        except (ValueError, AttributeError, TypeError):
            blockers.append("INVALID_UUIDV4")
        if proposed_network_uuid == proposed_fresh_target_uuid:
            blockers.append("UUIDS_NOT_DISTINCT")
        if proposed_network_uuid in evidence["networks"]:
            blockers.append("NETWORK_UUID_COLLISION")
        if proposed_fresh_target_uuid in evidence["domain_uuids"]:
            blockers.append("FRESH_DOMAIN_UUID_COLLISION")
    else:
        blockers.append("SELECTION_INPUT_REQUIRED")
    if FRESH_NAME in evidence["domain_names"]:
        blockers.append("FRESH_DOMAIN_NAME_COLLISION")
    first = None
    for index, (name, bridge, prefix) in enumerate(POOL, 1):
        reasons = list(blockers)
        if name in evidence["occupied_network_names"]:
            reasons.append("NETWORK_NAME_COLLISION")
        if bridge in evidence["occupied_devices"]:
            reasons.append("BRIDGE_NAME_COLLISION")
        _, start, end = interval(IPv4Network(prefix))
        collisions = [entry for entry in evidence["allocations"]
                      if entry[0] == 4 and entry[1] <= end and start <= entry[2]]
        if collisions:
            reasons.append("IPV4_INTERVAL_COLLISION")
        candidate = dict(index=index, network_name=name, bridge=bridge, subnet=prefix,
                         rejection_reasons=reasons, overlapping_intervals=collisions)
        result["candidates"].append(candidate)
        if not reasons and first is None:
            first = dict(index=index, network_name=name, bridge=bridge, subnet=prefix,
                         network_uuid=proposed_network_uuid, fresh_target_name=FRESH_NAME,
                         fresh_target_uuid=proposed_fresh_target_uuid,
                         host_ipv4=str(IPv4Address(start + 1)),
                         attacker_ipv4=str(IPv4Address(start + 10)),
                         fresh_target_ipv4=str(IPv4Address(start + 20)))
    if first is None:
        return dict(result, status="SELECTION_INPUT_REQUIRED" if missing else
                    ("SELECTION_INPUT_REFUSED" if blockers else "POOL_EXHAUSTED"))
    return dict(result, status="PROSPECTIVE_SELECTION", selected=first,
                prospective_lab_bridge=first["bridge"],
                absence="No observed collision in the complete declared local allocation domain during the recorded interval.")
