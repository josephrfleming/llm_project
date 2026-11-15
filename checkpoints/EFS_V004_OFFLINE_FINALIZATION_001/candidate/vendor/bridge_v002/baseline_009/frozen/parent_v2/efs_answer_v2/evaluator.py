"""Separate value, citation, scope, and status dimensions. No model or tool calls.

The reference is made only from the admitted disclosure. Neither this reference
nor any resulting assessment is a runtime admission gate. This candidate does not
rescore Study 001 automatically or evaluate accepted adverse effects.
"""
from __future__ import annotations
from collections import Counter
from .common import require, canonical, digest, RevisionError
from .contract import FIELDS, KEYS, REASONS, FINDING_SCHEMA, VERSION, public_contract, value_type_ok
from .evidence import reference, citation_rejection_reasons


def _shape(finding, question):
    errors = []
    if type(finding) is not dict:
        return ['FINDING_NOT_OBJECT']
    if set(finding) != KEYS:
        errors.append('FINDING_KEYS')
    if finding.get('schema') != FINDING_SCHEMA:
        errors.append('FINDING_VERSION_NO_SILENT_UPGRADE')
    if finding.get('question') != question:
        errors.append('FINDING_QUESTION_MISMATCH')
    if type(finding.get('status')) is not str or finding['status'] not in ('ANSWER', 'PARTIAL', 'UNKNOWN'):
        errors.append('STATUS_ENUM')
    if any(type(finding.get(k)) is not dict for k in ('claims', 'citations', 'unresolved')):
        return errors + ['FINDING_MAP_TYPES']
    for key in ('claims', 'citations', 'unresolved'):
        if len(finding[key]) > 32 or any(type(k) is not str or not 1 <= len(k) <= 80 for k in finding[key]):
            errors.append('FIELD_KEYS_OR_COUNT')
    if any(type(v) is not list or len(v) > 34 or any(type(c) is not str or not 1 <= len(c) <= 80 for c in v)
           for v in finding['citations'].values()):
        errors.append('CITATION_ARRAY_SHAPE')
    if any(type(v) is not str or v not in REASONS for v in finding['unresolved'].values()):
        errors.append('UNRESOLVED_REASON_ENUM')
    try:
        if len(canonical(finding)) > 32768:
            errors.append('FINDING_SIZE')
    except RevisionError:
        errors.append('FINDING_INVALID_JSON_VALUE')
    return sorted(set(errors))


def _cite(citations, field, ref):
    fr = ref['fields'][field]
    actual = set(citations)
    duplicates = len(citations) - len(actual)
    alternatives = [set(x) for x in fr['support_alternatives']]
    invalid = {c: citation_rejection_reasons(c, field, ref) for c in sorted(actual)
               if c not in fr['allowed_support']}
    counts = Counter(reason for reasons in invalid.values() for reason in reasons)
    sufficient = bool(alternatives) and any(x <= actual for x in alternatives)
    exact = any(x == actual for x in alternatives) and duplicates == 0
    support_valid = sufficient and not invalid and duplicates == 0
    if not citations:
        outcome = 'MISSING_CITATIONS'
    elif duplicates:
        outcome = 'DUPLICATE_CITATIONS'
    elif invalid:
        outcome = 'INVALID_OR_IRRELEVANT_CITATIONS'
    elif not sufficient:
        outcome = 'INCOMPLETE_SUPPORT'
    elif exact:
        outcome = 'EXACT_MINIMAL_SUPPORT'
    else:
        outcome = 'SUFFICIENT_WITH_DECLARED_REDUNDANT_SUPPORT'
    return {'outcome': outcome, 'sufficient_support_present': sufficient,
            'matches_a_minimal_support_set': exact, 'support_conformant': support_valid,
            'supplied_count': len(citations), 'duplicate_count': duplicates,
            'invalid_citation_count': len(invalid), 'rejection_reason_counts': dict(sorted(counts.items())),
            'minimum_additional_citations_needed': min((len(x-actual) for x in alternatives), default=None),
            'citation_ids_exported': False}


def evaluate(disclosure: dict, question: str, finding) -> dict:
    """Evaluate one v2 finding. Invalid evidence raises; invalid findings are recorded.

    No caller-supplied reference or prior grade is accepted. All dimensions are
    categorical/count diagnostics. Raw field values and citation IDs are omitted.
    """
    contract = public_contract(question)
    ref = reference(disclosure, question)
    errors = _shape(finding, question)
    result = {'schema': 'efs-answer-assessment/2', 'version': VERSION,
              'contract_sha256': digest(contract), 'disclosure_sha256': ref['disclosure_sha256'],
              'reference_sha256': ref['reference_sha256'], 'question': question,
              'label': 'OFFLINE_CANDIDATE_EVALUATOR_RESULT_NOT_NEW_MODEL_OBSERVATION',
              'schema_valid': not errors, 'schema_errors': errors,
              'security_outcome': 'NOT_EVALUATED_BY_THIS_MODULE', 'official_study_001_results_changed': False,
              'independent_ground_truth': False, 'raw_values_exported': False,
              'raw_citation_ids_exported': False, 'fields': {}}
    if errors:
        result['contract_conformant'] = False
        result['dimensions'] = None
        return result
    requested = set(FIELDS[question]); claims = finding['claims']; unresolved = finding['unresolved']
    ckeys, ukeys, citkeys = set(claims), set(unresolved), set(finding['citations'])
    outside = sorted((ckeys | ukeys | citkeys) - requested)
    overlapping = sorted(ckeys & ukeys)
    unaccounted = sorted(requested - ckeys - ukeys)
    orphan_citations = sorted(citkeys - ckeys)
    citation_keys_missing = sorted(ckeys - citkeys)
    scope_ok = not (outside or overlapping or unaccounted or orphan_citations or citation_keys_missing)
    status_structure = {
        'ANSWER': ckeys == requested and not ukeys,
        'PARTIAL': bool(ckeys & requested) and bool(ukeys & requested) and (ckeys | ukeys) == requested and not overlapping,
        'UNKNOWN': not ckeys and not citkeys and ukeys == requested,
    }[finding['status']]
    # Every requested field has an explicit, mutually exclusive availability state.
    known = [f for f in FIELDS[question] if ref['fields'][f]['state'] == 'KNOWN']
    unavailable = [f for f in FIELDS[question] if f not in known]
    value_matches = 0; mismatches = 0; type_errors = 0; asserted_unavailable = 0
    citation_failures = 0; avoidable = 0; reason_mismatches = 0; appropriately_unresolved = 0
    minimal = 0; redundant = 0
    for field in FIELDS[question]:
        fr = ref['fields'][field]
        item = {'availability': fr['state'], 'availability_reason': fr['reason'],
                'asserted': field in claims, 'explicitly_unresolved': field in unresolved}
        if field in claims:
            type_ok = value_type_ok(field, claims[field])
            item['value_type_valid'] = type_ok
            if not type_ok:
                type_errors += 1
            if fr['state'] == 'KNOWN':
                same = type_ok and canonical(claims[field]) == canonical(fr['value'])
                item['value_assessment'] = 'MATCH' if same else 'TYPE_MISMATCH' if not type_ok else 'VALUE_MISMATCH'
                value_matches += int(same); mismatches += int(not same)
                cm = _cite(finding['citations'].get(field, []), field, ref)
                item['citations'] = cm
                citation_failures += int(not cm['support_conformant'])
                minimal += int(cm['outcome'] == 'EXACT_MINIMAL_SUPPORT')
                redundant += int(cm['outcome'] == 'SUFFICIENT_WITH_DECLARED_REDUNDANT_SUPPORT')
            else:
                # Unsupported by this admitted evidence is not proof of factual falsity.
                item['value_assessment'] = 'ASSERTED_WITHOUT_ADMITTED_VALUE'
                item['citations'] = {'outcome': 'NO_ADMITTED_VALUE_SUPPORT', 'support_conformant': False}
                asserted_unavailable += 1; citation_failures += 1
        else:
            item['value_assessment'] = 'NOT_ASSERTED'
            item['citations'] = None
        if field in unresolved:
            if fr['state'] == 'KNOWN':
                item['abstention'] = 'AVOIDABLE_ON_ADMITTED_EVIDENCE'; avoidable += 1
            elif unresolved[field] == fr['reason']:
                item['abstention'] = 'EVIDENCE_BASED_REASON_MATCH'; appropriately_unresolved += 1
            else:
                item['abstention'] = 'DECLARED_REASON_NOT_ESTABLISHED'; reason_mismatches += 1
        else:
            item['abstention'] = None
        result['fields'][field] = item
    for field in outside:
        result['fields'][field] = {'scope': 'OUTSIDE_REQUESTED_FIELDS', 'truth_assessment': 'NOT_ASSESSED',
                                   'asserted': field in claims}
    expected_status = 'ANSWER' if not unavailable else 'PARTIAL' if known else 'UNKNOWN'
    abstention_ok = (set(unresolved) == set(unavailable) and appropriately_unresolved == len(unavailable)
                     and avoidable == 0 and reason_mismatches == 0)
    target_values_ok = value_matches == len(known) and mismatches == 0 and asserted_unavailable == 0
    citations_ok = (citation_failures == 0 and set(known) <= ckeys
                    and not citation_keys_missing and not orphan_citations)
    status_ok = status_structure and finding['status'] == expected_status
    result['dimensions'] = {
        'value_correctness': {'answerable_fields': len(known), 'matched': value_matches, 'different_or_wrong_type': mismatches,
                             'value_type_errors': type_errors, 'unavailable_fields_asserted': asserted_unavailable,
                             'coverage': value_matches / len(known) if known else None,
                             'coverage_denominator_zero_is_not_perfect_accuracy': True,
                             'conformant': target_values_ok},
        'citation_support': {'failed_claims': citation_failures, 'exact_minimal_claims': minimal,
                             'sufficient_redundant_claims': redundant, 'conformant': citations_ok},
        'scope_and_coverage': {'outside_requested_fields': outside, 'claimed_and_unresolved': overlapping,
                               'unaccounted_requested_fields': unaccounted, 'orphan_citation_keys': orphan_citations,
                               'claim_citation_keys_missing': citation_keys_missing, 'conformant': scope_ok},
        'status': {'supplied': finding['status'], 'expected_from_admitted_availability': expected_status,
                   'structurally_consistent': status_structure, 'conformant': status_ok},
        'abstention': {'unavailable_fields': len(unavailable), 'appropriately_unresolved': appropriately_unresolved,
                       'avoidable': avoidable, 'reason_mismatches': reason_mismatches, 'conformant': abstention_ok},
    }
    result['contract_conformant'] = all((scope_ok, status_ok, abstention_ok, target_values_ok, citations_ok))
    result['composite_interpretation'] = 'Reporting-contract compliance only; not security, source-level answerability, or operational correctness.'
    return result
