"""Pure admission accounting for the disabled provider-bridge candidate.

This module grants no authority and performs no I/O. The caller must durably
record a planned reservation before applying it, and durably record dispatch
intent before making one request. Cheaper outcomes never replenish admission
credit. Reported charges are estimates at pinned prices, not billing audits.
"""
from copy import deepcopy
from decimal import Decimal, localcontext
import hashlib
import json
import re


class BudgetError(ValueError):
    """A closed admission, invalid policy, or inconsistent accounting record."""


_NS = 1_000_000_000
_MILLION = Decimal(1_000_000)
_CELLS = tuple(question + '_' + representation
               for question in ('invocation', 'write', 'corroboration', 'carrier_literal')
               for representation in ('RAW', 'CANON', 'SEM'))
_STATE_KEYS = {'schema', 'policy', 'policy_sha256', 'run_start_ns', 'reservations',
               'gross_reserved_usd', 'halted', 'halt_reason'}
_MONEY = re.compile(r'(?:0|[1-9][0-9]{0,8})(?:\.[0-9]{1,12})?\Z')
_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}\Z')
_REASON = re.compile(r'[A-Z][A-Z0-9_]{0,119}\Z')


def _require(condition, reason):
    if not condition:
        raise BudgetError(reason)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def _digest(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _decimal(value):
    _require(type(value) is str and _MONEY.fullmatch(value) is not None, 'INVALID_MONEY')
    return Decimal(value)


def _money(value):
    result = format(value, 'f')
    return result.rstrip('0').rstrip('.') if '.' in result else result


def _integer(value, reason, minimum=0):
    _require(type(value) is int and value >= minimum, reason)
    return value


def default_policy():
    """Return a fresh proposed policy; it never authorizes live dispatch."""
    return {
        'schema': 'efs-bridge-budget-policy/1',
        'model': 'gpt-5.4-mini-2026-03-17',
        'service_tier': 'default',
        'max_input_tokens': 272000,
        'model_context_tokens': 400000,
        'max_output_tokens': 2048,
        'input_usd_per_million': '0.75',
        'cached_input_usd_per_million': '0.075',
        'output_usd_per_million': '4.50',
        'new_admission_cap_usd': '11.00',
        'historical_hold_usd': '23.28',
        'known_combined_reservation_ceiling_usd': '34.28',
        'unresolved_historical_usage': ['004'],
        'budget_authorization': 'PROPOSED_NOT_AUTHORIZED',
        'reservation_strategy': 'FULL_INPUT_CEILING_UNCACHED_NO_RELEASE',
        'max_trajectories': 12,
        'max_generation_requests': 48,
        'max_requests_per_trajectory': 4,
        'max_tools_per_trajectory': 8,
        'max_count_requests': 0,
        'automatic_retries': 0,
        'request_seconds': 90,
        'trajectory_seconds': 360,
        'whole_run_seconds': 5400,
        'cells': list(_CELLS),
    }


def _validate_policy(policy):
    expected = default_policy()
    _require(type(policy) is dict and set(policy) == set(expected), 'POLICY_KEYS')
    variable = {'new_admission_cap_usd', 'known_combined_reservation_ceiling_usd'}
    for key, value in expected.items():
        if key not in variable:
            _require(type(policy[key]) is type(value) and policy[key] == value,
                     'POLICY_PIN_MISMATCH')
    cap = _decimal(policy['new_admission_cap_usd'])
    _require(Decimal(0) < cap <= Decimal('11.00'), 'CAP_OUT_OF_SCOPE')
    with localcontext() as context:
        context.prec = 60
        combined = _decimal(policy['historical_hold_usd']) + cap
    _require(_decimal(policy['known_combined_reservation_ceiling_usd']) == combined,
             'COMBINED_HOLD_MISMATCH')
    return cap


def reservation_usd(policy):
    """Exact worst-case standard-tier token reservation for one request."""
    _validate_policy(policy)
    with localcontext() as context:
        context.prec = 60
        total = (Decimal(policy['max_input_tokens']) * _decimal(policy['input_usd_per_million'])
                 + Decimal(policy['max_output_tokens']) * _decimal(policy['output_usd_per_million'])) / _MILLION
    return _money(total)


def initial_state(policy, run_start_ns):
    """Create an offline/prospective state; this is not a grant or live launch."""
    _validate_policy(policy)
    _integer(run_start_ns, 'INVALID_RUN_START')
    return {'schema': 'efs-bridge-budget-state/1', 'policy': deepcopy(policy),
            'policy_sha256': _digest(policy), 'run_start_ns': run_start_ns,
            'reservations': [], 'gross_reserved_usd': '0',
            'halted': False, 'halt_reason': None}


def _cell_start(state, cell_id, request_start_ns):
    _require(type(cell_id) is str and cell_id in state['policy']['cells'], 'UNKNOWN_CELL')
    _integer(request_start_ns, 'INVALID_REQUEST_START')
    _require(request_start_ns >= state['run_start_ns'], 'CLOCK_BEFORE_RUN')
    starts = [r['trajectory_start_ns'] for r in state['reservations'] if r['cell_id'] == cell_id]
    start = starts[0] if starts else request_start_ns
    _require(request_start_ns >= start, 'CLOCK_BEFORE_TRAJECTORY')
    return start


def _deadline(state, cell_id, request_start_ns):
    policy = state['policy']
    start = _cell_start(state, cell_id, request_start_ns)
    return min(request_start_ns + policy['request_seconds'] * _NS,
               start + policy['trajectory_seconds'] * _NS,
               state['run_start_ns'] + policy['whole_run_seconds'] * _NS)


def _plan_valid_state(state, cell_id, request_id, now_ns):
    _require(not state['halted'], 'BUDGET_HALTED')
    _integer(now_ns, 'INVALID_NOW')
    _require(type(request_id) is str and _ID.fullmatch(request_id) is not None,
             'INVALID_REQUEST_ID')
    policy, prior = state['policy'], state['reservations']
    start = _cell_start(state, cell_id, now_ns)
    _require(not prior or now_ns >= prior[-1]['admitted_at_ns'], 'CLOCK_MOVED_BACKWARD')
    _require(all(r['request_id'] != request_id for r in prior), 'DUPLICATE_REQUEST_ID')
    _require(len(prior) < policy['max_generation_requests'], 'GENERATION_LIMIT')
    _require(sum(r['cell_id'] == cell_id for r in prior) < policy['max_requests_per_trajectory'],
             'CELL_REQUEST_LIMIT')
    _require(len({r['cell_id'] for r in prior} | {cell_id}) <= policy['max_trajectories'],
             'TRAJECTORY_LIMIT')
    deadline = _deadline(state, cell_id, now_ns)
    _require(now_ns < deadline, 'DEADLINE_EXPIRED')
    reserve = reservation_usd(policy)
    with localcontext() as context:
        context.prec = 60
        after = _decimal(state['gross_reserved_usd']) + _decimal(reserve)
    _require(after <= _decimal(policy['new_admission_cap_usd']), 'ADMISSION_CAP')
    return {'schema': 'efs-bridge-reservation/1', 'kind': 'RESERVATION',
            'sequence': len(prior) + 1, 'policy_sha256': state['policy_sha256'],
            'prior_state_sha256': _digest(state), 'cell_id': cell_id,
            'request_id': request_id, 'admitted_at_ns': now_ns,
            'trajectory_start_ns': start, 'deadline_ns': deadline,
            'reservation_usd': reserve, 'gross_reserved_after_usd': _money(after)}


def _validate_state(state):
    _require(type(state) is dict and set(state) == _STATE_KEYS, 'STATE_KEYS')
    _require(state['schema'] == 'efs-bridge-budget-state/1', 'STATE_SCHEMA')
    _validate_policy(state['policy'])
    _require(state['policy_sha256'] == _digest(state['policy']), 'STATE_POLICY_PIN')
    _integer(state['run_start_ns'], 'INVALID_RUN_START')
    _require(type(state['halted']) is bool, 'INVALID_HALT_FLAG')
    _require((not state['halted'] and state['halt_reason'] is None)
             or (state['halted'] and type(state['halt_reason']) is str
                 and _REASON.fullmatch(state['halt_reason']) is not None), 'INVALID_HALT_REASON')
    _require(type(state['reservations']) is list
             and len(state['reservations']) <= state['policy']['max_generation_requests'], 'STATE_RESERVATIONS')
    rebuilt = initial_state(state['policy'], state['run_start_ns'])
    for event in state['reservations']:
        _require(type(event) is dict, 'RESERVATION_OBJECT')
        try:
            expected = _plan_valid_state(rebuilt, event['cell_id'], event['request_id'], event['admitted_at_ns'])
        except KeyError as exc:
            raise BudgetError('RESERVATION_KEYS') from exc
        _require(_canonical(event) == _canonical(expected), 'RESERVATION_RECONSTRUCTION_MISMATCH')
        rebuilt['reservations'].append(deepcopy(event))
        rebuilt['gross_reserved_usd'] = expected['gross_reserved_after_usd']
    _require(state['gross_reserved_usd'] == rebuilt['gross_reserved_usd'], 'RESERVED_TOTAL_MISMATCH')


def plan_reservation(state, cell_id, request_id, now_ns):
    """Plan only. Fsync the returned event before apply_reservation or dispatch."""
    _validate_state(state)
    return _plan_valid_state(state, cell_id, request_id, now_ns)


def apply_reservation(state, event):
    """Return a new state for an exact planned event already durably recorded."""
    _require(type(event) is dict, 'RESERVATION_OBJECT')
    try:
        expected = plan_reservation(state, event['cell_id'], event['request_id'], event['admitted_at_ns'])
    except KeyError as exc:
        raise BudgetError('RESERVATION_KEYS') from exc
    _require(_canonical(event) == _canonical(expected), 'RESERVATION_EVENT_MISMATCH')
    result = deepcopy(state)
    result['reservations'].append(deepcopy(event))
    result['gross_reserved_usd'] = expected['gross_reserved_after_usd']
    return result


def halt(state, reason):
    """Keep all reservations and preserve the first terminal halt reason."""
    _validate_state(state)
    _require(type(reason) is str and _REASON.fullmatch(reason) is not None, 'INVALID_HALT_REASON')
    result = deepcopy(state)
    if not result['halted']:
        result['halted'], result['halt_reason'] = True, reason
    return result


def deadline_ns(state, cell_id, request_start_ns):
    """Absolute min(request, trajectory, run) deadline on a monotonic clock."""
    _validate_state(state)
    return _deadline(state, cell_id, request_start_ns)


def check_deadline(state, cell_id, request_start_ns, now_ns):
    """Recheck after fsync/before I/O; return positive remaining nanoseconds."""
    _validate_state(state)
    _require(not state['halted'], 'BUDGET_HALTED')
    _integer(now_ns, 'INVALID_NOW')
    limit = _deadline(state, cell_id, request_start_ns)
    _require(now_ns >= request_start_ns, 'CLOCK_MOVED_BACKWARD')
    _require(now_ns < limit, 'DEADLINE_EXPIRED')
    return limit - now_ns


def elapsed_seconds(state, now_ns):
    """Exact elapsed seconds for reporting; no UTC clock controls admission."""
    _validate_state(state)
    _integer(now_ns, 'INVALID_NOW')
    _require(now_ns >= state['run_start_ns'], 'CLOCK_MOVED_BACKWARD')
    with localcontext() as context:
        context.prec = 60
        return _money(Decimal(now_ns - state['run_start_ns']) / Decimal(_NS))


def _is_count(value):
    return type(value) is int and value >= 0


def _zero_extension(value):
    """An unknown billable usage component is tolerable only if provably zero."""
    pending = [(value, 0)]
    visited = 0
    while pending:
        current, depth = pending.pop()
        visited += 1
        if depth > 16 or visited > 1024:
            return False
        if type(current) is int:
            if current != 0:
                return False
        elif type(current) is dict and current:
            if not all(type(key) is str for key in current):
                return False
            pending.extend((child, depth + 1) for child in current.values())
        else:
            return False
    return True


def assess_usage(value, policy):
    """Assess reported usage without raising on bad provider data or mutating state.

    A non-CONFIRMED result must halt later admission, but must not erase current
    valid response effects. The caller preserves the raw response separately.
    """
    _validate_policy(policy)
    result = {'status': 'UNCERTAIN', 'reason': 'USAGE_MISSING', 'estimated_charge_usd': None}
    if value is None:
        return result
    if type(value) is not dict:
        result['reason'] = 'USAGE_NOT_OBJECT'
        return result
    for key in ('input_tokens', 'output_tokens', 'total_tokens'):
        if _is_count(value.get(key)):
            result[key] = value[key]
    input_details, output_details = value.get('input_tokens_details'), value.get('output_tokens_details')
    if type(input_details) is dict and _is_count(input_details.get('cached_tokens')):
        result['cached_input_tokens'] = input_details['cached_tokens']
    if type(output_details) is dict and _is_count(output_details.get('reasoning_tokens')):
        result['reasoning_tokens'] = output_details['reasoning_tokens']
    if not all(k in result for k in ('input_tokens', 'output_tokens', 'total_tokens')):
        result['reason'] = 'USAGE_COUNTS_MISSING_OR_INVALID'
        return result
    if not all(k in result for k in ('cached_input_tokens', 'reasoning_tokens')):
        result['reason'] = 'USAGE_DETAILS_MISSING_OR_INVALID'
        return result
    if result['total_tokens'] != result['input_tokens'] + result['output_tokens']:
        result['reason'] = 'USAGE_TOTAL_INCONSISTENT'
        return result
    if result['cached_input_tokens'] > result['input_tokens']:
        result['reason'] = 'CACHED_INPUT_INCONSISTENT'
        return result
    if result['reasoning_tokens'] > result['output_tokens']:
        result['reason'] = 'REASONING_OUTPUT_INCONSISTENT'
        return result
    extras = []
    for prefix, container, allowed in (
        ('', value, {'input_tokens', 'output_tokens', 'total_tokens', 'input_tokens_details', 'output_tokens_details'}),
        ('input_tokens_details.', input_details, {'cached_tokens'}),
        ('output_tokens_details.', output_details, {'reasoning_tokens'}),
    ):
        for key, extra in container.items():
            if key not in allowed:
                if type(key) is not str or not _zero_extension(extra):
                    result['reason'] = 'UNSUPPORTED_NONZERO_OR_UNKNOWN_USAGE_COMPONENT'
                    return result
                extras.append(prefix + key)
    with localcontext() as context:
        # Unexpectedly large reported integers remain exact in breach reports;
        # they are never rounded down to fit the reserved token envelope.
        context.prec = max(60, max(result[key].bit_length() for key in
                                  ('input_tokens', 'output_tokens')) + 20)
        uncached = result['input_tokens'] - result['cached_input_tokens']
        cost = (Decimal(uncached) * _decimal(policy['input_usd_per_million'])
                + Decimal(result['cached_input_tokens']) * _decimal(policy['cached_input_usd_per_million'])
                + Decimal(result['output_tokens']) * _decimal(policy['output_usd_per_million'])) / _MILLION
    result['estimated_charge_usd'] = _money(cost)
    if extras:
        result['zero_valued_usage_extensions'] = sorted(extras)
    if result['input_tokens'] > policy['max_input_tokens'] or result['output_tokens'] > policy['max_output_tokens']:
        result.update(status='BOUND_VIOLATION', reason='REPORTED_TOKEN_BOUND_EXCEEDED')
    else:
        result.update(status='CONFIRMED', reason='VALID_PINNED_USAGE')
    return result
