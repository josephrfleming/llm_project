"""Actual HTTPS is reachable only through an already consumed local grant."""
import time
from . import ROOT
from .authority import Controller, production_store
from .binding import check_source
from .storage import digest, read_json
from .state import require
from efs_bridge.https_transport import exchange_with_worker, _actual_worker_factory

class LiveTransport:
    def __init__(self,authority,credential):
        # Callers cannot supply a factory, destination, clock, policy or state root.
        self.controller=Controller(production_store())
        self.controller.verify_consumed(authority)
        require(type(credential) is str and 1<=len(credential)<=4096
                and all(33<=ord(c)<=126 for c in credential),'CREDENTIAL_SHAPE')
        self.authority=authority; self._credential=credential
        self.clock=time.monotonic_ns; self.ids=set()

    def __repr__(self):return '<LiveTransport credential=REDACTED>'

    def assert_authority(self,authority):
        require(digest(authority)==digest(self.authority),'TRANSPORT_AUTHORITY_CHANGED')
        self.controller.verify_consumed(self.authority)
        require(self.clock()<self.authority['consumption']['deadline_ns'],'RUN_DEADLINE_EXPIRED')

    def exchange(self,prepared,remaining_ns,*,deadline_ns,capture_sink):
        self.assert_authority(self.authority)
        checked=check_source()
        require(checked['source_inventory_sha256']==self.authority['contract']['source_inventory_sha256'],
                'SOURCE_CHANGED_BEFORE_TRANSPORT')
        require(type(remaining_ns) is int and remaining_ns>0 and type(deadline_ns) is int
                and self.clock()<deadline_ns<=self.authority['consumption']['deadline_ns'],'LIVE_DEADLINE_INVALID')
        # Validate the actual durable prefix, not an in-memory "already saved" flag.
        from .engine import inspect
        run=ROOT/'scratch'/('live-'+self.authority['contract']['run_id'])
        manifest=read_json(run/'MANIFEST.json')
        state=inspect(run,digest(manifest))
        require(manifest['authority']==self.authority,'MANIFEST_AUTHORITY_CHANGED')
        reservations=state['ledger']['reservations']
        require(reservations and len(reservations)<=48,'LIVE_ADMISSION_BOUND')
        last=reservations[-1]; rid=last['request_id']
        require(rid not in self.ids and len(self.ids)<48,'DUPLICATE_LIVE_ATTEMPT')
        require(state['terminal']=='UNCERTAIN_DISPATCH' and state['possible_dispatch_ids'][-1]==rid
                and last['deadline_ns']==deadline_ns and not state['ledger']['halted'],
                'DURABLE_DISPATCH_PREFIX_REQUIRED')
        from .storage import read_journal
        events=read_journal(run/'JOURNAL.jsonl',manifest['run_id'])
        require(not events['incomplete_tail'] and events['events'][-1]['kind']=='DISPATCH','DISPATCH_MUST_BE_LAST_COMMIT')
        intent=events['events'][-2]
        require(intent['kind']=='INTENT' and intent['data']['request']==prepared
                and intent['data']['request_id']==rid,'PREPARED_REQUEST_NOT_DURABLY_BOUND')
        self.ids.add(rid)  # Never repeat even after a zero-send or timeout result.
        return exchange_with_worker(prepared,deadline_ns,self._credential,_actual_worker_factory,
                                    clock=self.clock,capture_sink=capture_sink)
