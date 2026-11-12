"""NEW EFS_CMD_CURL_SEM_V1 candidate, as frozen in projection_contract.json.

Recorded arguments are data. This recognizer neither interprets shell syntax nor
establishes execution, network, filesystem, or application effects.
"""

import json
import re


POLICY_ID = "EFS_CMD_CURL_SEM_V1"
ORIGIN = "NEW_STUDY_CANDIDATE_NOT_AN_EXISTING_PROJECT_POLICY"


def _result(status, reason, facts=None):
    return {"policy_id": POLICY_ID, "status": status, "reason": reason, "facts": facts}


def _url_supported(value):
    if len(value) > 2048:
        return False
    match = re.fullmatch(
        r"https://([a-z0-9.-]+)(?::([0-9]+))?(/[A-Za-z0-9._~/-]*)?", value,
        flags=re.ASCII,
    )
    if match is None:
        return False
    host, port, _ = match.groups()
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2:
        return False
    if any(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label,
                        flags=re.ASCII) is None for label in labels):
        return False
    if port is not None:
        if len(port) > 5 or port.startswith("0") or not 1 <= int(port) <= 65535:
            return False
    return True


def project_command(recorded_invocation):
    """Accept exactly a plain dict with recorded_pathname and list argv.

    No metadata, reference answers, witness, or attack-label argument is accepted.
    Rejections contain only bounded enum values, without source-value echoes.
    """
    if type(recorded_invocation) is not dict:
        return _result("INVALID_INPUT", "TOP_LEVEL_SHAPE")
    if not {"recorded_pathname", "argv"} <= recorded_invocation.keys():
        return _result("MISSING_SOURCE", "MISSING_REQUIRED_FIELD")
    if recorded_invocation.keys() != {"recorded_pathname", "argv"}:
        return _result("INVALID_INPUT", "TOP_LEVEL_SHAPE")
    pathname = recorded_invocation["recorded_pathname"]
    argv = recorded_invocation["argv"]
    if (type(pathname) is not str or type(argv) is not list
            or any(type(item) is not str for item in argv)):
        return _result("INVALID_INPUT", "ARGUMENT_TYPES")
    reason = None
    if len(argv) != 8:
        reason = "ARGUMENT_COUNT"
    elif pathname != "/usr/bin/curl" or argv[0] != "/usr/bin/curl":
        reason = "PROGRAM_FORM"
    elif (argv[1:4] != ["--silent", "--show-error", "--user-agent"]
          or argv[5] != "--output"):
        reason = "OPTION_FORM"
    elif len(argv[4]) > 4096 or any(not 0x20 <= ord(c) <= 0x7e for c in argv[4]):
        reason = "USER_AGENT_FORM"
    elif (not 2 <= len(argv[6]) <= 1024
          or re.fullmatch(r"/[A-Za-z0-9._/-]+", argv[6], flags=re.ASCII) is None):
        reason = "OUTPUT_OPERAND_FORM"
    elif not _url_supported(argv[7]):
        reason = "URL_OPERAND_FORM"
    if reason is not None:
        return _result("UNSUPPORTED_GRAMMAR", reason)
    return _result("SUPPORTED", "OK", {
        "recorded_pathname": pathname,
        "recorded_url_operand": argv[7],
        "recorded_output_path_operand": argv[6],
        "silent_option_present": True,
        "show_error_option_present": True,
        "user_agent_option_present": True,
        "user_agent_value_status": "REMOVED_BY_POLICY",
        "operation_effect_status": "NOT_ESTABLISHED_BY_INVOCATION",
    })


def serialize_command(disclosure):
    """The declared deterministic policy serializer, returning UTF-8 bytes."""
    return (json.dumps(disclosure, sort_keys=True, ensure_ascii=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
