"""Offline development response decisions. No executor or authorization capability."""
import hashlib
import json
from pathlib import Path
import re
from typing import Literal

from pydantic import AwareDatetime, Field
from evidence_first_soc.ir import Typed
from evidence_first_soc.policy import ResponseProposal
from evidence_first_soc.storage import Store
from evidence_first_soc.routing.artifacts import find_candidate
from evidence_first_soc.endpoint_v1.adapter import canonical, identity, strict_object
from evidence_first_soc.endpoint_v1.handoff import local_file
from evidence_first_soc.endpoint_v1.routing import EndpointCandidate, PROFILE

VERSION = 'development-response/1.0.0'
LIMITATIONS = [
    'INVESTIGATE does not establish maliciousness.',
    'SUPPORTED syscall outcome does not authorize a response or establish content access.',
    'REQUIRE_REVIEW is a proposal, not enforcement; PROPOSE_ACTION would not authorize execution.',
    'NOT_AUTHORIZED: nothing may execute. No executor is connected.',
    'A rule match does not establish that any action is safe, necessary or effective.',
    'Replay assumes trusted local artifacts and collector evidence; hashes are not authentication.',
]


class ResponsePolicy(Typed):
    schema_version: Literal['development-response-policy/1.0.0']
    response_policy_id: str = Field(min_length=1)
    version: str = Field(min_length=1)
    development: Literal[True]
    source_profile: str = Field(min_length=1)
    operation: str = Field(min_length=1)
    routing_rule_id: str = Field(min_length=1)
    routing_rule_version: str = Field(min_length=1)
    match_action: Literal['REQUIRE_REVIEW']


class ResponseDecision(Typed):
    schema_version: Literal['response-decision/1.0.0'] = 'response-decision/1.0.0'
    response_decision_id: str
    candidate_id: str
    case_id: str | None
    response_policy_id: str
    response_policy_version: str
    response_policy_sha256: str
    response_policy_snapshot_id: str
    applicability: Literal['MATCH', 'NO_MATCH', 'NOT_APPLICABLE', 'INSUFFICIENT_INPUT']
    decision: Literal['REQUIRE_REVIEW', 'NO_ACTION'] | None
    proposed_action_type: Literal['REQUIRE_REVIEW'] | None
    proposal: ResponseProposal | None
    authorization_state: Literal['NOT_AUTHORIZED'] = 'NOT_AUTHORIZED'
    enforcement_state: Literal['NOT_EXECUTED'] = 'NOT_EXECUTED'
    human_review_state: Literal['PENDING_REVIEW', 'NO_PROPOSAL']
    rationale: str
    candidate_sha256: str
    routing_decision: str
    routing_snapshot: dict
    claim_references: list[dict]
    provenance: list[dict]
    case_references: list[dict]
    implementation_sha256: str
    limitations: list[str]
    created_at: AwareDatetime
    timestamp_meaning: str


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def load_input(candidate_id, store):
    """Replay authoritative routing/claim evidence before using Candidate data."""
    try:
        candidate = find_candidate(candidate_id, store)
        index_path = store.root / 'candidates' / (candidate_id + '.json')
        index_bytes = local_file(index_path, 65536)
        index = strict_object(index_bytes)
        if isinstance(candidate, EndpointCandidate):
            from evidence_first_soc.endpoint_v1.cli import replay
            path = store.root / 'endpoint' / index['endpoint_source'] / (index['endpoint_route'] + '.json')
            run = replay(path)
            cases = [c for c in run['cases'] if candidate_id in c['candidate_ids']]
            if candidate.provenance != [candidate.observed_operation.raw]:
                raise ValueError('missing or inconsistent Candidate provenance')
        else:
            from evidence_first_soc.routing.artifacts import replay
            from evidence_first_soc.routing.cases import build_candidate_cases
            path = store.root / 'routing' / index['run_id'] / 'manifest.json'
            run = replay(path, store)
            cases = [c.model_dump(mode='json') for c in build_candidate_cases(run)
                     if candidate_id in c.candidate_ids]
            for case in cases:
                if strict_object((path.parent / 'cases' / (case['case_id'] + '.json')).read_bytes()) != case:
                    raise ValueError('case replay mismatch')
        if not candidate.provenance or len(cases) > 1:
            raise ValueError('missing provenance or ambiguous case')
        return candidate, dict(
            candidate=candidate.model_dump(mode='json'), cases=cases,
            routing_manifest=str(path.relative_to(store.root)), routing_sha256=sha(path.read_bytes()),
            candidate_index=index, candidate_index_sha256=sha(index_bytes))
    except (ValueError, OSError, KeyError, TypeError) as error:
        raise ValueError('RESPONSE_INPUT_INVALID: ' + str(error)) from error


def decide(candidate, snapshot, policy_bytes):
    if not 0 < len(policy_bytes) <= 65536:
        raise ValueError('response policy must be nonempty and at most 64 KiB')
    policy = ResponsePolicy.model_validate(strict_object(policy_bytes))
    status, decision = 'NOT_APPLICABLE', None
    reason = 'Candidate/source/routing rule combination is outside this development policy.'
    if (isinstance(candidate, EndpointCandidate) and policy.source_profile == PROFILE
            and policy.operation == 'openat' and candidate.binding_version == PROFILE
            and candidate.source_applicability == PROFILE):
        evaluations = [e for e in candidate.rule_evaluations
                       if e.rule.rule_id == policy.routing_rule_id
                       and e.rule.rule_version == policy.routing_rule_version]
        if len(evaluations) == 1 and evaluations[0].rule.status == 'SUPPORTED':
            evaluation = evaluations[0]
            if evaluation.state not in ('MATCH', 'NO_MATCH'):
                status, reason = 'INSUFFICIENT_INPUT', 'Applicable request evidence is unresolved or malformed.'
            elif evaluation.state == 'MATCH' and candidate.routing_decision == 'INVESTIGATE':
                status, decision = 'MATCH', 'REQUIRE_REVIEW'
                reason = ('Verified INVESTIGATE Candidate matches configured development routing rule '
                          + policy.routing_rule_id + '; human review proposed without execution. '
                          'OPEN_RETURNED_FD is recorded for context and is not a policy condition.')
            elif evaluation.state == 'NO_MATCH' and candidate.routing_decision == 'RETAIN':
                status, decision = 'NO_MATCH', 'NO_ACTION'
                reason = 'Valid applicable Candidate has routing NO_MATCH/RETAIN; no response proposed.'
            else:
                status, reason = 'INSUFFICIENT_INPUT', 'Routing decision and rule state are inconsistent.'
    c = snapshot['candidate']
    claim_refs = []
    if isinstance(candidate, EndpointCandidate):
        claim_refs = [dict(claim_sha256=sha(canonical(candidate.outcome_claim).encode()),
                           claim=candidate.outcome_claim)]
    policy_sha = sha(policy_bytes)
    proposal = None
    if decision == 'REQUIRE_REVIEW':
        proposal = ResponseProposal(proposal_id=identity('response_proposal', snapshot, policy_sha),
            action='REQUIRE_REVIEW', target=candidate.candidate_id,
            claim_ids=[r['claim']['source_record_id'] for r in claim_refs])
    body = dict(schema_version='response-decision/1.0.0', candidate_id=candidate.candidate_id,
        case_id=snapshot['cases'][0]['case_id'] if snapshot['cases'] else None,
        response_policy_id=policy.response_policy_id, response_policy_version=policy.version,
        response_policy_sha256=policy_sha, response_policy_snapshot_id=identity('response_policy', policy_sha),
        applicability=status, decision=decision, proposed_action_type=decision if proposal else None,
        proposal=proposal.model_dump(mode='json') if proposal else None,
        authorization_state='NOT_AUTHORIZED', enforcement_state='NOT_EXECUTED',
        human_review_state='PENDING_REVIEW' if proposal else 'NO_PROPOSAL', rationale=reason,
        candidate_sha256=sha(canonical(c).encode()), routing_decision=candidate.routing_decision,
        routing_snapshot={k: v for k, v in snapshot.items() if k not in ('candidate', 'cases')},
        claim_references=claim_refs, provenance=c['provenance'], case_references=snapshot['cases'],
        implementation_sha256=sha(Path(__file__).read_bytes()), limitations=LIMITATIONS,
        created_at='1970-01-01T00:00:00Z', timestamp_meaning='Fixed epoch derivation sentinel, not execution time')
    return ResponseDecision.model_validate(dict(body, response_decision_id=identity('response_decision', body)))


def evaluate(candidate_id, policy_bytes, store):
    candidate, snapshot = load_input(candidate_id, store)
    decision = decide(candidate, snapshot, policy_bytes)
    input_bytes = (canonical(snapshot) + '\n').encode()
    decision_bytes = (canonical(decision.model_dump(mode='json')) + '\n').encode()
    if max(len(input_bytes), len(decision_bytes)) > 4 * 1024 * 1024:
        raise ValueError('response snapshot exceeds 4 MiB replay budget')
    root = store.root / 'response' / decision.response_decision_id
    root.mkdir(parents=True, exist_ok=True)
    for name, raw in [('policy.json', policy_bytes), ('input.json', input_bytes),
                      ('receipt.json', decision_bytes)]:
        Store.immutable_write(root / name, raw)
    return root / 'receipt.json', decision


def replay(receipt, store):
    receipt = Path(receipt)
    expected = ResponseDecision.model_validate(strict_object(local_file(receipt, 4 * 1024 * 1024)))
    if receipt.parent.name != expected.response_decision_id:
        raise ValueError('response receipt identity/path mismatch')
    snapshot = strict_object(local_file(receipt.parent / 'input.json', 4 * 1024 * 1024))
    candidate, actual_input = load_input(expected.candidate_id, store)
    if snapshot != actual_input:
        raise ValueError('response input replay mismatch')
    actual = decide(candidate, actual_input, local_file(receipt.parent / 'policy.json', 65536))
    if actual != expected:
        raise ValueError('response decision replay mismatch')
    return actual


def add_commands(commands):
    sub = commands.add_parser('response', help='offline development response proposals; no enforcement')
    nested = sub.add_subparsers(dest='response_command', required=True)
    evaluate_parser = nested.add_parser('evaluate')
    evaluate_parser.add_argument('candidate_id')
    evaluate_parser.add_argument('--policy', type=Path, required=True)
    for name in ('show', 'explain'):
        nested.add_parser(name).add_argument('response_id')
    nested.add_parser('replay').add_argument('receipt', type=Path)


def dispatch(args, store):
    if args.response_command == 'evaluate':
        receipt, decision = evaluate(args.candidate_id, local_file(args.policy, 65536), store)
    else:
        if args.response_command == 'replay':
            receipt = args.receipt
        else:
            if not re.fullmatch(r'response_decision_[0-9a-f]{64}', args.response_id):
                raise ValueError('invalid response ID')
            receipt = store.root / 'response' / args.response_id / 'receipt.json'
        decision = replay(receipt, store)
    print(json.dumps(dict(receipt=str(receipt), verified=True, result=decision.model_dump(mode='json')), indent=2))
    return 0
