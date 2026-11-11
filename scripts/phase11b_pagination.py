"""Exercise existing history pagination on real disclosure reference lists."""
import json
from pathlib import Path
from time import perf_counter
from evidence_first_soc.history.navigation import page
from phase11b_replay import OUT, WORK, report


def main():
    start=perf_counter(); rows=[]
    for path in sorted((WORK/'parallel').glob('*/samples/*.json')):
        sample=json.loads(path.read_text()); views=sample['views']; case=sample['case']
        for kind,items in [('core',views['1']['event_references']),('selected_context',views['2']['entries']),('context_and_deferred_references',views['2']['next_references'])]:
            binding=dict(snapshot=case['created_from_snapshot']['snapshot_id'],case_id=case['case_id'],kind=kind)
            cursor=None; seen=[]; pages=0
            while True:
                result=page(items,binding=binding,cursor=cursor,limit=7)
                assert result==page(items,binding=binding,cursor=cursor,limit=7)
                seen.extend(result['items']); pages+=1; cursor=result['next_cursor']
                if cursor is None: break
            assert seen==items
            first=page(items,binding=binding,limit=7)
            stale_checked=False
            if first['next_cursor']:
                try: page(items,binding=dict(binding,case_id='changed-binding'),cursor=first['next_cursor'],limit=7)
                except ValueError: stale_checked=True
                else: raise AssertionError('stale cursor accepted')
            rows.append(dict(sample_id=path.parent.parent.name+'_'+path.stem,case_id=case['case_id'],kind=kind,items=len(items),pages=pages,exact_roundtrip=True,stale_cursor_rejected=stale_checked))
    assert rows
    result=json.loads((OUT/'progressive_disclosure_results.json').read_text())
    result['reference_list_pagination']=dict(status='PASS',implementation='history.navigation.page',lists=len(rows),items=sum(r['items'] for r in rows),pages=sum(r['pages'] for r in rows),stale_cursor_rejections=sum(r['stale_cursor_rejected'] for r in rows),checks=rows)
    result['pagination']='Existing history page helper round-trips core/context/deferred reference lists and rejects stale cursors. The disclose/retrieve API itself has no raw-record byte pagination.'
    result['raw_record_byte_pagination']='NOT_SUPPORTED_BY_CURRENT_DISCLOSURE_API'
    report('progressive_disclosure_results',result)
    perf=json.loads((OUT/'performance_results.json').read_text())
    perf['post_replay_pagination_audit_seconds']=perf_counter()-start
    report('performance_results',perf)


if __name__=='__main__': main()
