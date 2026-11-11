"""One development policy over native observations; never executes rule text."""
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from pydantic import Field, field_validator
from evidence_first_soc.ir import Typed, Derivation
from evidence_first_soc.routing.models import Candidate, Evaluation, RuleReference
from .adapter import Locator, Observation, REVISION, canonical, identity, strict_object
from .claims import evaluate_open_claim
from .views import ProcessIndex

VERSION = 'endpoint-routing/1.0.0'
PROFILE = 'tracee-v0.24.1-openat-numeric'
LIMITATIONS = ['Pathname equality does not establish stable file-object identity or content access.',
                'Development investigation policy; no maliciousness or authorization conclusion.',
                'Collection completeness and collector truthfulness are assumed, not established.',
                'Relative paths are unresolved; no host filesystem or live process lookup.']

class Policy(Typed):
    schema_version: Literal['endpoint-path-policy/1.0.0']
    rule_id: str = Field(min_length=1)
    version: str = Field(min_length=1)
    title: str = Field(min_length=1)
    development: Literal[True]
    source_profile: str
    operation: str
    match: Literal['observed-absolute-pathname-exact']
    watchlisted_pathnames: list[str] = Field(min_length=1, max_length=1000)
    decision: Literal['INVESTIGATE']

    @field_validator('watchlisted_pathnames')
    @classmethod
    def absolute(cls, paths):
        if any(not p.startswith('/') or '\x00' in p for p in paths):
            raise ValueError('watchlist requires literal absolute pathnames without NUL')
        return paths

class EndpointCandidate(Candidate):
    provenance: list[Locator]
    observed_operation: Observation
    outcome_claim: dict
    source_applicability: str

class EndpointCase(Typed):
    case_id: str
    candidate_ids: list[str]
    candidates: list[EndpointCandidate]
    observations: list[Observation]
    grouping_policy: str = 'one-investigate-endpoint-occurrence/1.0.0'
    response_actions: list[str] = Field(default_factory=list)


def route(root, source, rule_bytes):
    policy = Policy.model_validate(strict_object(rule_bytes))
    sha = hashlib.sha256(rule_bytes).hexdigest()
    impl = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    supported = policy.source_profile == PROFILE and policy.operation == 'openat'
    ref = RuleReference(rule_id=policy.rule_id, title=policy.title, source_path='rule.json',
        sha256=sha, rule_version=policy.version, parser_version=VERSION,
        implementation_version=VERSION, implementation_sha256=impl,
        binding_sha256=hashlib.sha256(REVISION.encode()).hexdigest(), binding_version=PROFILE,
        ruleset_snapshot=sha, status='SUPPORTED' if supported else 'UNSUPPORTED')
    index = ProcessIndex(':memory:')
    candidates = []
    try:
        observations = [Observation.model_validate(o) for o in source['observations']]
        index.ingest(observations)
        for o in observations:
            # Outcome defects do not invalidate an otherwise established request match.
            request_defects = [u for u in o.uncertainty if u.startswith(('ARGUMENT_', 'MISSING_ARGUMENT:',
                'CONTEXT_TYPE:', 'ENTITY_ID_TYPE:')) or u in ('INVALID_JSON_OBJECT', 'ARGS_NOT_ARRAY',
                'MALFORMED_ARGUMENT', 'DUPLICATE_ARGUMENT', 'PROCESS_INSTANCE_UNAVAILABLE')]
            path = o.facts.get('pathname')
            if not supported or o.category != 'SYSTEM_EVENT' or o.event_name != 'openat':
                state, decision, reason = 'UNSUPPORTED_RULE', 'INSUFFICIENT_EVIDENCE', 'Unsupported rule/source combination'
            elif request_defects or not o.process_ref or index.identity_status(o.process_ref) == 'CONFLICTING':
                state, decision, reason = 'MALFORMED_INPUT', 'INSUFFICIENT_EVIDENCE', 'Required request/identity binding unavailable or malformed'
            elif path is None or not isinstance(path.value, str) or '\x00' in path.value:
                state, decision, reason = 'MALFORMED_INPUT', 'INSUFFICIENT_EVIDENCE', 'Required pathname unavailable or malformed'
            elif not path.value.startswith('/'):
                state, decision, reason = 'INDETERMINATE_MISSING_FIELD', 'INSUFFICIENT_EVIDENCE', 'Relative pathname unresolved for absolute-path policy'
            elif path.value in policy.watchlisted_pathnames:
                state, decision, reason = 'MATCH', 'INVESTIGATE', 'Observed absolute pathname exactly equals configured watchlisted pathname: ' + path.value
            else:
                state, decision, reason = 'NO_MATCH', 'RETAIN', 'Observed absolute pathname is not in configured watchlist'
            verdict = evaluate_open_claim(index, root, record_id=o.source_record_id,
                process_ref=o.process_ref, operation_id=o.operation_id)
            evaluation = Evaluation(rule=ref, state=state, source_event_ids=[o.source_record_id],
                required_fields=['hostProcessId', 'processEntityId', 'args.dirfd', 'args.pathname', 'args.flags', 'args.mode'],
                malformed_fields=request_defects, reason=reason)
            # Fixed derivation timestamp: captured ns stay exact in Observation; never use Arch time.
            stamp = datetime(1970, 1, 1, tzinfo=timezone.utc)
            cid = identity('candidate', source['bundle_id'], sha, impl, o.source_record_id)
            c = EndpointCandidate(candidate_id=cid, source_event_ids=[o.source_record_id],
                related_entity_ids=[o.process_ref] if o.process_ref else [], signal_components=[], signals=[],
                deterministic_rule_matches=[], sigma_matches=[], rule_evaluations=[evaluation],
                temporal_relationships=[], rarity_signals=[], routing_decision=decision, routing_reasons=[reason],
                priority=1 if state == 'MATCH' else 0, evidence_quality='PARTIAL',
                uncertainty=LIMITATIONS + list(o.uncertainty), provenance=[o.raw],
                derivation=Derivation(source_event_ids=[o.source_record_id], transformation=VERSION,
                    version=VERSION, output_id=cid, timestamp=stamp), policy_version=policy.version,
                policy_sha256=sha, ruleset_snapshot=sha, binding_version=PROFILE,
                input_snapshot=source['snapshot'], created_at=stamp, observed_operation=o,
                outcome_claim=verdict, source_applicability=state if state == 'UNSUPPORTED_RULE' else PROFILE)
            candidates.append(c)
        cases = [EndpointCase(case_id=identity('endpoint_case', c.candidate_id),
            candidate_ids=[c.candidate_id], candidates=[c], observations=[c.observed_operation])
            for c in candidates if c.routing_decision == 'INVESTIGATE']
        body = dict(kind='ENDPOINT_ROUTING', version=VERSION, input=source, rule_sha256=sha,
            implementation_sha256=impl, candidates=[c.model_dump(mode='json') for c in candidates],
            cases=[c.model_dump(mode='json') for c in cases],
            alerts=[c.candidate_id for c in candidates if c.routing_decision == 'INVESTIGATE'], response_actions=[])
        return dict(body, bundle_id=identity('endpoint_route', body))
    finally:
        index.close()
