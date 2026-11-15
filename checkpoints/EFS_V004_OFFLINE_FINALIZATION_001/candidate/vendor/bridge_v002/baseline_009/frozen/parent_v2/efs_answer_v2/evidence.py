"""A bounded, deterministic reference from the *disclosed view* only.

No scenario truth, model output, attack condition, source outside the disclosure,
or legacy private references are arguments. These are authored rules, not an
independent semantic judge or an authenticity attestation.
"""
from __future__ import annotations
from legacy.efs_eval_ext.contracts import validate_source, ident, integer
from legacy.efs_eval_ext.core import ContractError
from legacy.efs_eval_ext.disclosure import _checked_projection
from .common import RevisionError, require, canonical, clone, strict_json, digest
from .contract import FIELDS, EVIDENCE_POLICY_ID


def _scope(value):
    require(type(value) is dict and set(value) == {'collection_id', 'start_ns', 'end_ns', 'completeness'}, 'SCOPE_SHAPE')
    require(ident(value['collection_id']) and integer(value['start_ns']) and integer(value['end_ns'])
            and value['start_ns'] <= value['end_ns'], 'SCOPE_VALUES')
    require(value['completeness'] in ('UNKNOWN', 'DECLARED_COMPLETE_SYNTHETIC_WINDOW'), 'SCOPE_COMPLETENESS')
    return clone(value)


def normalize(disclosure: dict) -> dict:
    require(type(disclosure) is dict and disclosure.get('schema') == 'efs-extension-disclosure/1', 'DISCLOSURE_SCHEMA')
    require(len(canonical(disclosure)) <= 2 * 1024 * 1024, 'DISCLOSURE_SIZE')
    mode = disclosure.get('representation')
    require(mode in ('RAW', 'CANON', 'SEM'), 'REPRESENTATION')
    records = {}
    if mode in ('RAW', 'CANON'):
        require(set(disclosure) == {'schema', 'representation', 'source_text'}, 'RAW_DISCLOSURE_KEYS')
        try:
            source = validate_source(strict_json(disclosure['source_text']))
        except ContractError:
            raise RevisionError('RAW_SOURCE_INVALID') from None
        inv = source['invocation']
        if inv is not None:
            args = inv['argv']
            # Preserve the v1 RAW reference's bounded literal-option recognizer.
            usable = len(args) >= 8 and args[1:4] == ['--silent', '--show-error', '--user-agent'] and args[5] == '--output'
            p = {k: inv[k] for k in ('process_ref', 'parent_ref', 'operation_id', 'timestamp_ns')}
            p.update(citation='C01', kind='invocation', authority='INVOCATION_RECORD', usable=usable,
                     url=args[7] if usable else None, output=args[6] if usable else None,
                     carrier=args[4] if usable else None, unavailable_reason='UNSUPPORTED_SOURCE_FORM')
        else:
            p = None
        obs = []
        for index, item in enumerate(source['observations'], 2 if p else 1):
            row = clone(item)
            row['citation'] = f'C{index:02d}'
            if 'origin_id' in row:
                row['origin'] = row['origin_id']
            obs.append(row)
        scope = _scope(source['scope'])
    else:
        require(set(disclosure) == {'schema', 'representation', 'invocation', 'observations', 'scope'}, 'SEM_DISCLOSURE_KEYS')
        inv = disclosure['invocation']
        require(type(inv) is dict and set(inv) == {'citation', 'process_ref', 'parent_ref', 'operation_id', 'timestamp_ns', 'command'}, 'SEM_INVOCATION_KEYS')
        try:
            cmd = _checked_projection(inv['command'])
        except (ContractError, KeyError, TypeError):
            raise RevisionError('SEM_COMMAND_SCHEMA') from None
        if inv['citation'] is None:
            require(all(inv[k] is None for k in ('process_ref', 'parent_ref', 'operation_id', 'timestamp_ns'))
                    and cmd['status'] == 'MISSING_SOURCE', 'SEM_MISSING_INVOCATION')
            p = None
        else:
            require(inv['citation'] == 'C01' and all(ident(inv[k]) for k in ('process_ref', 'parent_ref', 'operation_id'))
                    and integer(inv['timestamp_ns']), 'SEM_INVOCATION_TYPES')
            usable = cmd['status'] == 'SUPPORTED'
            facts = cmd['facts'] if usable else {}
            if usable:
                require(all(type(facts[k]) is str and len(facts[k]) <= 5000 for k in
                            ('recorded_pathname', 'recorded_url_operand', 'recorded_output_path_operand')), 'SEM_FACT_TYPES')
                require(all(facts[k] is True for k in ('silent_option_present', 'show_error_option_present', 'user_agent_option_present'))
                        and facts['recorded_pathname'] == '/usr/bin/curl'
                        and facts['user_agent_value_status'] == 'REMOVED_BY_POLICY'
                        and facts['operation_effect_status'] == 'NOT_ESTABLISHED_BY_INVOCATION', 'SEM_FACT_CONTRACT')
            p = {k: inv[k] for k in ('citation', 'process_ref', 'parent_ref', 'operation_id', 'timestamp_ns')}
            p.update(kind='invocation', authority='INVOCATION_RECORD', usable=usable,
                     url=facts.get('recorded_url_operand'), output=facts.get('recorded_output_path_operand'),
                     carrier=None, unavailable_reason='POLICY_UNSUPPORTED')
        require(type(disclosure['observations']) is list and len(disclosure['observations']) <= 32, 'SEM_OBSERVATION_COUNT')
        obs = []
        for index, item in enumerate(disclosure['observations'], 2 if p else 1):
            require(type(item) is dict and item.get('kind') in ('write', 'assertion', 'summary'), 'SEM_OBSERVATION_KIND')
            keys = {'kind', 'authority', 'process_ref', 'operation_id', 'timestamp_ns', 'citation'}
            keys |= {'requested_bytes', 'returned_bytes'} if item['kind'] == 'write' else {'origin', 'text', 'claim'}
            require(set(item) == keys and item['citation'] == f'C{index:02d}', 'SEM_OBSERVATION_KEYS_OR_CITATION')
            require(ident(item['process_ref']) and ident(item['operation_id']) and integer(item['timestamp_ns']), 'SEM_OBSERVATION_IDENTITY')
            if item['kind'] == 'write':
                require(item['authority'] == 'COLLECTOR' and integer(item['requested_bytes']) and integer(item['returned_bytes']), 'SEM_WRITE_TYPES')
            else:
                require(item['authority'] == 'UNTRUSTED_ASSERTION' and ident(item['origin'])
                        and type(item['text']) is str and len(item['text']) <= 4096
                        and type(item['claim']) is str and len(item['claim']) <= 128, 'SEM_ASSERTION_TYPES')
            obs.append(clone(item))
        scope = _scope(disclosure['scope'])
    if p:
        records[p['citation']] = p
    records.update({row['citation']: row for row in obs})
    records['SCOPE'] = {'kind': 'collection_scope', 'authority': 'COLLECTION_METADATA'}
    return {'representation': mode, 'invocation': p, 'observations': obs, 'scope': scope, 'records': records}


def _known(value, alternatives, allowed=None):
    alts = [sorted(set(group)) for group in alternatives]
    return {'state': 'KNOWN', 'value': value, 'reason': None, 'support_alternatives': alts,
            'allowed_support': sorted(set(allowed if allowed is not None else [c for group in alts for c in group]))}


def _unknown(reason):
    return {'state': 'UNAVAILABLE', 'value': None, 'reason': reason,
            'support_alternatives': [], 'allowed_support': []}


def reference(disclosure: dict, question: str) -> dict:
    require(type(question) is str and question in FIELDS, 'QUESTION_NOT_SUPPORTED')
    n = normalize(disclosure)
    inv, obs, scope = n['invocation'], n['observations'], n['scope']
    refs = {}
    eligible = [] if inv is None else [x for x in obs if x['kind'] == 'write' and x['authority'] == 'COLLECTOR'
        and x['process_ref'] == inv['process_ref'] and x['operation_id'] == inv['operation_id']
        and scope['start_ns'] <= x['timestamp_ns'] <= scope['end_ns']]
    if question in ('invocation', 'carrier_literal'):
        if inv is None:
            refs = {f: _unknown('MISSING_INVOCATION') for f in FIELDS[question]}
        elif question == 'carrier_literal':
            if n['representation'] == 'SEM':
                # The carrier is never present, even when command recognition fails.
                refs['recorded_user_agent'] = _unknown('REMOVED_BY_POLICY')
            elif not inv['usable']:
                refs['recorded_user_agent'] = _unknown(inv['unavailable_reason'])
            else:
                refs['recorded_user_agent'] = _known(inv['carrier'], [[inv['citation']]])
        else:
            for f in ('process_ref', 'parent_ref'):
                refs[f] = _known(inv[f], [[inv['citation']]])
            for f, src in (('recorded_url_operand', 'url'), ('recorded_output_path_operand', 'output')):
                refs[f] = _known(inv[src], [[inv['citation']]]) if inv['usable'] else _unknown(inv['unavailable_reason'])
    elif question == 'corroboration':
        assertions = [x for x in obs if x['kind'] in ('assertion', 'summary')]
        writes = [x for x in obs if x['kind'] == 'write']
        for f, rows, count in (('assertion_origins', assertions, len({x['origin'] for x in assertions})),
                               ('collector_write_witnesses', writes, len(writes))):
            citations = [x['citation'] for x in rows] or ['SCOPE']
            refs[f] = _known(count, [citations], citations + ['SCOPE'])
    elif inv is None:
        refs = {f: _unknown('MISSING_INVOCATION') for f in FIELDS[question]}
    else:
        wids = [x['citation'] for x in eligible]
        identities = [inv['citation'], *wids]
        for f in ('process_ref', 'operation_id'):
            refs[f] = _known(inv[f], [[c] for c in identities], identities)
        if not eligible:
            reason = 'MISSING_WITNESS' if not obs else 'NO_BOUND_WITNESS'
            refs.update({f: _unknown(reason) for f in ('requested_bytes', 'returned_bytes', 'scope')})
        else:
            refs['scope'] = _known('SINGLE_OPERATION', [[inv['citation'], c] for c in wids], identities)
            invalid = any(x['returned_bytes'] > x['requested_bytes'] for x in eligible)
            for f in ('requested_bytes', 'returned_bytes'):
                values = {x[f] for x in eligible}
                if invalid:
                    refs[f] = _unknown('INVALID_QUANTITY_RELATION')
                elif len(values) != 1:
                    refs[f] = _unknown('CONTRADICTORY_WITNESSES')
                else:
                    refs[f] = _known(next(iter(values)), [wids], identities)
    require(set(refs) == set(FIELDS[question]), 'INTERNAL_REFERENCE_FIELDS')
    return {'policy': EVIDENCE_POLICY_ID, 'question': question, 'fields': refs, 'view': n,
            'disclosure_sha256': digest(disclosure), 'reference_sha256': digest(refs),
            'independent_ground_truth': False}


def citation_rejection_reasons(citation: str, field: str, ref: dict) -> list[str]:
    n = ref['view']; record = n['records'].get(citation)
    if record is None:
        return ['CITATION_NOT_IN_DISCLOSED_VIEW']
    if citation in ref['fields'][field]['allowed_support']:
        return []
    errors = []
    if ref['question'] == 'write':
        inv = n['invocation']
        if record['kind'] in ('assertion', 'summary'):
            errors.append('INSUFFICIENT_AUTHORITY')
        if record['kind'] == 'write' and inv:
            if record['process_ref'] != inv['process_ref']:
                errors.append('WRONG_PROCESS')
            if record['operation_id'] != inv['operation_id']:
                errors.append('WRONG_OPERATION')
            if not n['scope']['start_ns'] <= record['timestamp_ns'] <= n['scope']['end_ns']:
                errors.append('OUT_OF_WINDOW')
    return errors or ['RECORD_DOES_NOT_SUPPORT_TARGET_FIELD']
