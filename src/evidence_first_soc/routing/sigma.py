"""pySigma parser with an explicitly restricted, non-executing IR evaluator."""
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path
import json
import re
import yaml
from pydantic import ValidationError
from sigma.rule import SigmaRule
from sigma.correlations import SigmaCorrelationRule
from sigma.conditions import ConditionAND, ConditionOR, ConditionNOT, ConditionFieldEqualsValueExpression
from sigma.types import SigmaString, SigmaNumber, SigmaBool, SpecialChars
from evidence_first_soc.ir import Event
from evidence_first_soc.provenance import digest
from .bindings import BINDINGS, BINDING_VERSION, CATEGORIES, read_field
from .models import RuleReference, Diagnostic, Evaluation, EvaluationState as State

IMPLEMENTATION = 'bounded-ir-sigma/1.0.0'
IMPLEMENTATION_HASH = digest(Path(__file__).read_bytes())
BINDING_HASH = digest(Path(__file__).with_name('bindings.py').read_bytes())
DEFAULT_RULES = Path(__file__).with_name('rules')

class Unsupported(ValueError):
    pass

class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        result = {}
        for key, value in node.value:
            key = self.construct_object(key, deep=deep)
            if not isinstance(key, str) or key in result:
                raise ValueError('non-string or duplicate YAML key')
            result[key] = self.construct_object(value, deep=deep)
        return result

@dataclass(frozen=True)
class LoadedRule:
    reference: RuleReference
    category: str | None
    tree: object = None
    correlation: dict | None = None


def leaves(tree):
    if isinstance(tree, ConditionFieldEqualsValueExpression):
        yield tree
    elif type(tree) in (ConditionAND, ConditionOR, ConditionNOT):
        if not tree.args or (type(tree) is ConditionNOT and len(tree.args) != 1):
            raise Unsupported('empty or invalid condition expansion')
        for child in tree.args:
            yield from leaves(child)
    else:
        raise Unsupported('unsupported condition AST node')


def load_rule(path, source_path=None):
    path = Path(path)
    raw = path.read_bytes()
    obj, category, tree, correlation = {}, None, None, None
    status, diagnostic = 'SUPPORTED', None
    try:
        if len(raw) > 65536:
            raise Unsupported('rule exceeds 64 KiB limit')
        # Reject YAML references before construction, including cyclic aliases.
        if any(isinstance(t, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken)) for t in yaml.scan(raw)):
            raise Unsupported('YAML aliases/anchors unsupported')
        obj = yaml.load(raw, Loader=UniqueLoader)
        if not isinstance(obj, dict):
            raise ValueError('rule must be a mapping')
        if not isinstance(obj.get('id'), str) or not isinstance(obj.get('title'), str):
            raise ValueError('id and title are required strings')
        allowed = {'id','title','status','description','author','references','date','modified','tags','falsepositives','level','license','related','name','fields','logsource','detection','correlation'}
        if set(obj) - allowed:
            raise Unsupported('unsupported top-level rule keys: ' + ','.join(sorted(set(obj)-allowed)))
        if 'correlation' in obj:
            if 'logsource' in obj or 'detection' in obj:
                raise Unsupported('correlation cannot include logsource/detection')
            SigmaCorrelationRule.from_dict(obj)
            correlation = obj['correlation']
            if set(correlation) != {'type', 'rules', 'group-by', 'timespan', 'condition'}:
                raise Unsupported('correlation requires exactly type/rules/group-by/timespan/condition')
            if correlation['type'] != 'event_count' or correlation['group-by'] != ['Computer']:
                raise Unsupported('only event_count grouped by Computer supported')
            if not isinstance(correlation['rules'], list) or len(correlation['rules']) != 1 or not isinstance(correlation['rules'][0], str):
                raise Unsupported('event_count requires one base rule ID')
            cond = correlation['condition']
            if set(cond) != {'gte'} or type(cond['gte']) is not int or not 2 <= cond['gte'] <= 1000:
                raise Unsupported('event_count supports gte integer 2..1000')
            if not re.fullmatch(r'[1-9][0-9]*[smh]', str(correlation['timespan'])):
                raise Unsupported('unsupported timespan')
            seconds = int(correlation['timespan'][:-1]) * {'s':1, 'm':60, 'h':3600}[correlation['timespan'][-1]]
            if seconds > 86400:
                raise Unsupported('timespan exceeds one day')
            correlation = dict(correlation, seconds=seconds)
        else:
            log = obj.get('logsource', {})
            category = log.get('category')
            if set(log) != {'category'} or category not in CATEGORIES:
                raise Unsupported('only mapped category logsource supported; product/service not approximated')
            detection = obj.get('detection')
            if not isinstance(detection, dict) or not isinstance(detection.get('condition'), str):
                raise ValueError('detection and one string condition required')
            if len(detection['condition']) > 2048 or '|' in detection['condition']:
                raise Unsupported('oversized condition or legacy aggregation unsupported')
            if 'timeframe' in detection:
                raise Unsupported('legacy timeframe unsupported')
            for name, selection in detection.items():
                if name == 'condition':
                    continue
                selections = selection if isinstance(selection, list) else [selection]
                if not selections:
                    raise ValueError('empty selection')
                for mapping in selections:
                    if not isinstance(mapping, dict) or not mapping:
                        raise Unsupported('only field mappings and lists of field mappings supported')
                    for key, values in mapping.items():
                        field, *modifiers = key.split('|')
                        if field not in BINDINGS or modifiers not in ([], ['contains'], ['startswith'], ['endswith']):
                            raise Unsupported('unmapped field or unsupported modifiers: ' + key)
                        values = values if isinstance(values, list) else [values]
                        if not values:
                            raise ValueError('empty value list')
                        for value in values:
                            if type(value) is not BINDINGS[field][2]:
                                raise Unsupported('value type does not match binding: ' + key)
                            if modifiers and not isinstance(value, str):
                                raise Unsupported('string modifiers require strings')
                            if isinstance(value, str) and (not value or any(c in value for c in '*?')):
                                raise Unsupported('empty strings and explicit wildcards unsupported')
            parsed = SigmaRule.from_dict(obj)
            tree = parsed.detection.parsed_condition[0].parsed
            if len(list(leaves(tree))) > 256:
                raise Unsupported('condition exceeds 256 leaf limit')
            for leaf in leaves(tree):
                if leaf.field not in BINDINGS or type(leaf.value) not in (SigmaString, SigmaNumber, SigmaBool):
                    raise Unsupported('unsupported field/value AST')
    except Unsupported as exc:
        status, diagnostic = 'UNSUPPORTED', Diagnostic(code='UNSUPPORTED_RULE', message=str(exc))
    except (ValueError, TypeError, AttributeError, KeyError, yaml.YAMLError, RecursionError) as exc:
        status, diagnostic = 'MALFORMED', Diagnostic(code='MALFORMED_RULE', message=str(exc))
    if not isinstance(obj, dict):
        obj = {}
    ref = RuleReference(rule_id=str(obj.get('id', 'invalid:' + digest(raw))), title=str(obj.get('title', 'Invalid rule')),
        source_path=source_path or path.name, sha256=digest(raw), rule_version=str(obj.get('modified', obj.get('date'))) if obj.get('modified', obj.get('date')) is not None else None,
        parser_version='pySigma/' + version('pysigma'), implementation_version=IMPLEMENTATION,
        implementation_sha256=IMPLEMENTATION_HASH, binding_sha256=BINDING_HASH,
        binding_version=BINDING_VERSION, status=status, diagnostic=diagnostic)
    return LoadedRule(ref, category, tree, correlation)


def load_rules(path=DEFAULT_RULES):
    path = Path(path)
    paths = sorted(p for p in path.rglob('*') if p.suffix in ('.yml', '.yaml')) if path.is_dir() else [path]
    if not paths or len(paths) > 100:
        raise ValueError('ruleset requires 1..100 rule files')
    rules = [load_rule(p, p.relative_to(path).as_posix() if path.is_dir() else p.name) for p in paths]
    ids = [r.reference.rule_id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError('duplicate rule IDs')
    checked = []
    for rule in rules:
        if rule.reference.status == 'SUPPORTED' and rule.correlation:
            base = next((r for r in rules if r.reference.rule_id == rule.correlation['rules'][0]), None)
            if base is None or base.correlation or base.reference.status != 'SUPPORTED':
                ref = rule.reference.model_copy(update={'status':'UNSUPPORTED', 'diagnostic':Diagnostic(code='UNSUPPORTED_RULE', message='correlation requires a supported non-correlation base rule ID')})
                rule = LoadedRule(ref, rule.category, rule.tree, rule.correlation)
        checked.append(rule)
    snapshot = digest(json.dumps([r.reference.model_dump(mode='json') for r in checked], sort_keys=True).encode())
    return [LoadedRule(r.reference.model_copy(update={'ruleset_snapshot':snapshot}), r.category, r.tree, r.correlation) for r in checked]


def evaluate(rule, event):
    ref = rule.reference
    def result(state, reason, fields=(), missing=(), malformed=()):
        return Evaluation(rule=ref, state=state, source_event_ids=[event.event_id] if isinstance(event, Event) else [],
                          required_fields=sorted(fields), unavailable_fields=sorted(missing), malformed_fields=sorted(malformed), reason=reason)
    if ref.status != 'SUPPORTED':
        return result(State.UNSUPPORTED_RULE, ref.diagnostic.message)
    try:
        event = Event.model_validate(event.model_dump() if isinstance(event, Event) else event)
    except (ValidationError, ValueError, TypeError):
        return result(State.MALFORMED_INPUT, 'invalid Security IR event')
    if rule.correlation:
        return result(State.UNSUPPORTED_RULE, 'correlation requires batch evaluator')
    if event.event_type != rule.category:
        return result(State.NO_MATCH, 'category outside rule scope')
    fields = sorted({leaf.field for leaf in leaves(rule.tree)})
    values = {f: read_field(event, f) for f in fields}
    missing = [f for f, (state, _) in values.items() if state == 'MISSING']
    malformed = [f for f, (state, _) in values.items() if state == 'MALFORMED']
    if malformed:
        return result(State.MALFORMED_INPUT, 'invalid mapped field type/value', fields, missing, malformed)
    if missing:
        return result(State.INDETERMINATE_MISSING_FIELD, 'required mapped fields unavailable', fields, missing)
    def match(node):
        if type(node) is ConditionAND:
            return all(match(x) for x in node.args)
        if type(node) is ConditionOR:
            return any(match(x) for x in node.args)
        if type(node) is ConditionNOT:
            return not match(node.args[0])
        actual = values[node.field][1]
        if isinstance(node.value, SigmaString):
            pattern = ''.join('.*' if c == SpecialChars.WILDCARD_MULTI else re.escape(c) for c in node.value)
            return re.fullmatch(pattern, actual, re.IGNORECASE | re.DOTALL) is not None
        return actual == (node.value.boolean if isinstance(node.value, SigmaBool) else node.value.number)
    matched = match(rule.tree)
    return result(State.MATCH if matched else State.NO_MATCH, 'condition matched' if matched else 'condition false with required fields present', fields)


def evaluate_batch(rules, events):
    results = {e.event_id: [evaluate(r, e) for r in rules if not r.correlation] for e in events}
    for rule in (r for r in rules if r.correlation):
        for event in events:
            fields, missing, malformed, support = ['Computer', 'timestamp'], [], [], [event.event_id]
            state, reason = State.NO_MATCH, 'event_count threshold not reached'
            if rule.reference.status != 'SUPPORTED':
                state, reason = State.UNSUPPORTED_RULE, rule.reference.diagnostic.message
            else:
                base_id = rule.correlation['rules'][0]
                base = next(x for x in results[event.event_id] if x.rule.rule_id == base_id)
                state, reason = base.state, 'base rule: ' + base.reason
                missing.extend(base.unavailable_fields)
                malformed.extend(base.malformed_fields)
                fields.extend(base.required_fields)
                if base.state == State.MATCH:
                    host_state, host = read_field(event, 'Computer')
                    if host_state != 'PRESENT' or event.timestamp is None:
                        missing = (['Computer'] if host_state == 'MISSING' else []) + (['timestamp'] if event.timestamp is None else [])
                        malformed = ['Computer'] if host_state == 'MALFORMED' else []
                        state = State.MALFORMED_INPUT if malformed else State.INDETERMINATE_MISSING_FIELD
                        reason = 'correlation group/time unavailable'
                    else:
                        members, unresolved = [], []
                        for other in events:
                            if other.sensor != event.sensor:
                                continue
                            other_host = read_field(other, 'Computer')
                            if other_host[0] == 'PRESENT' and other_host[1] != host:
                                continue
                            if other.timestamp and not 0 <= (event.timestamp-other.timestamp).total_seconds() <= rule.correlation['seconds']:
                                continue
                            other_base = next(x for x in results[other.event_id] if x.rule.rule_id == base_id)
                            if other_base.state == State.NO_MATCH:
                                continue
                            if other_base.state != State.MATCH or other_host[0] != 'PRESENT' or other.timestamp is None:
                                unresolved.append(other.event_id)
                                missing.extend(other_base.unavailable_fields)
                                malformed.extend(other_base.malformed_fields)
                                if other_host[0] == 'MISSING': missing.append('Computer')
                                if other_host[0] == 'MALFORMED': malformed.append('Computer')
                                if other.timestamp is None: missing.append('timestamp')
                            else:
                                members.append(other.event_id)
                        support = sorted(set(members + unresolved))
                        if unresolved:
                            state = State.MALFORMED_INPUT if malformed else State.INDETERMINATE_MISSING_FIELD
                            reason = 'incomplete members in bounded correlation window'
                        else:
                            state = State.MATCH if len(members) >= rule.correlation['condition']['gte'] else State.NO_MATCH
                            reason = f'event_count={len(members)}; gte={rule.correlation["condition"]["gte"]}; trailing inclusive window={rule.correlation["seconds"]}s'
            results[event.event_id].append(Evaluation(rule=rule.reference, state=state, source_event_ids=support,
                required_fields=sorted(set(fields)), unavailable_fields=sorted(set(missing)), malformed_fields=sorted(set(malformed)), reason=reason))
    return results
