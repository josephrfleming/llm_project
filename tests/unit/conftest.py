"""Run frozen Phase-4 custody tests against their historical repository view.

Those tests deliberately require an old branch, tag set and every preflight-era
tracked byte (including roadmap/CLI). A disposable local clone keeps those real
checks intact while the current branch develops. No live transport is enabled.
"""
import json
import os
from pathlib import Path
import subprocess
import shutil
import pytest

HISTORICAL_MODULES = {
    'test_local_pilot', 'test_input_budget_v2', 'test_tokenizer_preflight_v3',
    'test_custody_preflight_v4', 'test_output_repair_v5',
}
START = '8eb3f8815a5bd40d63bfd8d3ded566dfa7f663d2'  # V5 preflight, before the subsequent live-results directory existed


@pytest.fixture(scope='module', autouse=True)
def historical_custody_workspace(request, tmp_path_factory):
    if request.module.__name__.split('.')[-1] not in HISTORICAL_MODULES:
        yield
        return
    original = Path.cwd()
    root = Path(__file__).resolve().parents[2]
    target = tmp_path_factory.mktemp('historical-custody') / 'repo'
    subprocess.run(['git', 'clone', '--quiet', '--shared', '--no-checkout', str(root), str(target)], check=True)
    def git(*args):
        return subprocess.check_output(['git', '-C', str(target), *args], text=True).strip()
    git('checkout', '--quiet', '-b', 'phase4b/local-model-pilot', START)
    # Preserve exactly the reviewed V5 tag objects, including the V4 anchor.
    manifest = json.loads((target / 'experiments/phase4b/output_budget_repair_preflight_v5/manifest.json').read_bytes())
    pinned = manifest['BASELINE_TAG_SNAPSHOT']
    for tag in git('tag', '--list').splitlines():
        if tag not in pinned:
            git('update-ref', '-d', 'refs/tags/' + tag)
    for tag, ref in pinned.items():
        assert git('rev-parse', tag) == ref['object_id']
    # Raw IDs include absolute source filenames. Keep the original, unchanged fixture
    # namespace while all historical code/document custody reads use the clone.
    shutil.rmtree(target / 'tests/fixtures')
    (target / 'tests/fixtures').symlink_to(root / 'tests/fixtures', target_is_directory=True)
    for directory in ('phase4b_execution_v2',):
        shutil.copytree(root / 'build' / directory, target / 'build' / directory)
    tokenizer = target / 'build/phase4b/tekken.json'
    tokenizer.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(root / 'build/phase4b/tekken.json', tokenizer)
    from evidence_first_soc.local_pilot import preflight
    from evidence_first_soc.input_budget_v2 import revision
    original_trace = revision.trace_fact
    def trace_original_namespace(*args, **kwargs):
        preflight.ROOT = root
        try:
            return original_trace(*args, **kwargs)
        finally:
            preflight.ROOT = target
    revision.trace_fact = trace_original_namespace
    prior_root = preflight.ROOT
    preflight.ROOT = target  # Relocate only the frozen checkout's allowlisted fixture root.
    os.chdir(target)
    try:
        yield
    finally:
        os.chdir(original)
        preflight.ROOT = prior_root
        revision.trace_fact = original_trace
