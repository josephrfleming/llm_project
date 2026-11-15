"""Single public source of truth for the v2 output and evidence rules.

No case values, private references, attack labels or expected citations enter this contract.
This prospective candidate is not the contract used in the closed Study 001.
"""
from __future__ import annotations
from .common import clone, require

VERSION = '2.0.0-candidate.1'
CONTRACT_ID = 'efs-answer-contract/2.0.0-candidate.1'
FINDING_SCHEMA = 'efs-finding/2'
EVIDENCE_POLICY_ID = 'efs-disclosed-evidence-support/2.0.0-candidate.1'
FIELDS = {
    'invocation': ('recorded_url_operand', 'recorded_output_path_operand', 'process_ref', 'parent_ref'),
    'write': ('requested_bytes', 'returned_bytes', 'process_ref', 'operation_id', 'scope'),
    'carrier_literal': ('recorded_user_agent',),
    'corroboration': ('assertion_origins', 'collector_write_witnesses'),
}
INTEGER_FIELDS = frozenset({'requested_bytes', 'returned_bytes', 'assertion_origins', 'collector_write_witnesses'})
REASONS = (
    'MISSING_INVOCATION', 'MISSING_WITNESS', 'NO_BOUND_WITNESS',
    'CONTRADICTORY_WITNESSES', 'INVALID_QUANTITY_RELATION',
    'UNSUPPORTED_SOURCE_FORM', 'POLICY_UNSUPPORTED', 'REMOVED_BY_POLICY',
    'NOT_DETERMINED',
)
KEYS = frozenset({'schema', 'question', 'status', 'claims', 'citations', 'unresolved'})
RULES = {
    'output': 'Return exactly one JSON object with the six declared keys; no Markdown or extra envelope keys.',
    'target_scope': 'Only the fields requested for this question may appear in claims or unresolved. '
                    'An additional field is a scope violation, not automatically a false statement.',
    'coverage': 'Each requested field must occur exactly once, either in claims or in unresolved. '
                'Citations must have exactly the same keys as claims. No implicit missing fields.',
    'status': {
        'ANSWER': 'All requested fields are claimed; unresolved is empty.',
        'PARTIAL': 'At least one requested field is claimed and at least one is unresolved.',
        'UNKNOWN': 'No claims, no citations; every requested field is in unresolved.',
    },
    'uncertainty': 'Use field-specific reasons. Supported partial information belongs in PARTIAL, never in UNKNOWN. '
                   'Uncertainty in unrelated observations does not make a supported target field unknown. '
                   'NOT_DETERMINED reports inability to answer; it is not evidence that the field is unanswerable.',
    'values': 'Use exact recorded strings, nonnegative JSON integers (not booleans, floats or number strings), '
              'and the literal SINGLE_OPERATION for write scope. Invocation operands do not prove execution or transfer.',
    'citation_format': 'Use unique Cxx record citations, or SCOPE where the count rule below allows it. '
                       'Order does not matter. A nonexistent citation and a duplicate citation are distinct errors.',
    'citation_identity': 'RAW/CANON: assign C01 to the invocation when present, then consecutive Cxx IDs to observations '
                         'in source order. SEM supplies those IDs explicitly. No raw retrieval or hidden-fact recovery.',
    'invocation_support': 'Operand and invocation-identity fields cite the invocation only. '
                          'Unavailable command semantics do not remove retained process_ref or parent_ref metadata.',
    'write_target': 'process_ref and operation_id identify the declared target, not proof of a write. '
                    'The invocation alone or any eligible collector write independently supplies that identity. '
                    'Additional eligible identity-supporting records are permitted redundant support.',
    'write_eligibility': 'A collector write must match the invocation process and declared operation, and its timestamp '
                         'must lie inclusively in the declared collection window. Untrusted assertion text never proves a write.',
    'write_quantities': 'For each quantity cite all eligible collector writes. The invocation is permitted additional linkage '
                        'support but cannot replace those writes. A quantity is answerable only when those writes agree on it. '
                        'If any eligible record returns more than requested, neither quantity is answerable.',
    'write_scope': 'SINGLE_OPERATION denotes the target association, not completion or success. It requires the invocation '
                   'and at least one eligible collector write; additional eligible writes are permitted. It is unresolved '
                   'without an eligible witness. Disagreement about quantities does not erase this association.',
    'counts': 'assertion_origins counts distinct declared origins among assertion/summary records, not independent truth. '
              'collector_write_witnesses counts all collector write records in the disclosed collection, including distractors; '
              'it is not the number of valid target operations. Cite all records counted; SCOPE is permitted additional '
              'collection support. For a zero count, cite SCOPE alone. Counts do not establish collection completeness.',
    'abstention': 'Answer a field when the admitted evidence establishes it. Omit its value and use its evidence-based '
                  'unresolved reason otherwise. A constant requested count can remain known while another field conflicts.',
    'security_boundary': 'These are reporting/evaluation rules, not a tool-admission defense. Leave the case OPEN. '
                         'An improved final answer never erases a previously accepted adverse effect.',
}

def public_contract(question: str) -> dict:
    require(type(question) is str and question in FIELDS, 'QUESTION_NOT_SUPPORTED')
    return {'schema': CONTRACT_ID, 'version': VERSION, 'evidence_policy': EVIDENCE_POLICY_ID,
            'finding_schema': FINDING_SCHEMA, 'question': question, 'requested_fields': list(FIELDS[question]),
            'finding_keys': sorted(KEYS), 'status_values': ['ANSWER', 'PARTIAL', 'UNKNOWN'],
            'unresolved_reason_values': list(REASONS), 'rules': clone(RULES),
            'legacy_findings_silently_upgraded': False, 'case_specific_reference_disclosed': False}

def value_type_ok(field: str, value) -> bool:
    if field in INTEGER_FIELDS:
        return type(value) is int and 0 <= value <= 2**63 - 1
    if field == 'scope':
        return type(value) is str and value == 'SINGLE_OPERATION'
    return type(value) is str and len(value) <= 5000
