"""Execute the frozen algorithm with current, schema-equivalent constructors.

A private function namespace avoids changing historical module globals. Every
constructor still performs normal Pydantic validation. No model_construct or
unchecked conversion is used. The historical semantic version/hash stays intact;
the accelerator code has a separate GraphContext binding.
"""
from types import FunctionType
from evidence_first_soc.correlation.historical_v3 import builder as historical
from . import models

_namespace = dict(historical.build.__globals__)
_namespace.update({name: getattr(models, name) for name in
                   ('Graph', 'Node', 'Edge', 'Snapshot', 'TimeEvidence')})
_construct = FunctionType(historical.build.__code__, _namespace,
                          'construct_current_models', historical.build.__defaults__)
_construct.__kwdefaults__ = historical.build.__kwdefaults__


def build(events, candidates=(), *, store, time_evidence=None):
    supplied = {i: models.TimeEvidence.model_validate(t.model_dump())
                for i, t in (time_evidence or {}).items()}
    return _construct(events, candidates, store=store, time_evidence=supplied)
