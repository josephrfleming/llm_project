"""Reproducible staged bundle, from explicit source and installed RECORD pins only."""
import ast
import importlib.metadata
import json
from pathlib import Path
import platform
import sys
import sysconfig

from .integrity import directory, encoded, inventory, name, read, sha, verify

PACKAGE = Path(__file__).absolute().parent
INPUTS_SHA256 = '224dc8c3159c000516a9fe09a7f5ded74b495ebeea5c2a568f6ef1cff4b4a488'


def build(source, output):
    source = directory(source)
    output = Path(output).absolute()
    directory(output.parent)
    if output.exists() or output.is_symlink():
        raise ValueError('new output directory required')
    raw = read(PACKAGE, 'inputs.json', INPUTS_SHA256)
    lock = json.loads(raw)
    actual = dict(implementation=platform.python_implementation(), version=platform.python_version(),
                  cache_tag=sys.implementation.cache_tag, soabi=sysconfig.get_config_var('SOABI'),
                  architecture=platform.machine(), system=platform.system())
    if lock['python'] != actual:
        raise ValueError('interpreter/architecture ABI mismatch; no substitution')
    site = directory(sysconfig.get_path('purelib'))
    for distribution, record in lock['dependencies'].items():
        d = importlib.metadata.distribution(distribution)
        if d.version != record['version'] or sha(d.read_text('METADATA').encode()) != record['metadata_sha256']:
            raise ValueError('dependency version/metadata mismatch')
    # Resolve and verify the entire bounded plan before producing any output.
    plan = {}
    bases = {}
    def add(destination, content, basis):
        name(destination)
        if destination in plan:
            raise ValueError('duplicate destination')
        plan[destination] = content
        bases[destination] = basis
    for rel, expected in lock['application'].items():
        add('python/' + rel[4:] if rel.startswith('src/') else rel,
            read(source, rel, expected), dict(source=rel, source_sha256=expected))
    for rel, record in lock['vendor'].items():
        add('dependencies/' + rel, read(site, rel, record['sha256']),
            dict(source='installed-RECORD:' + rel, **record))
    for dest, origin in [('lab_tcp_helper.py', 'entry.py'), ('package_integrity.py', 'integrity.py')]:
        content = read(PACKAGE, origin)
        add(dest, content, dict(source='scripts/efs_helper_package_v1/' + origin, source_sha256=sha(content)))
    for rel, expected in lock['generated_schemas']['files'].items():
        add('schemas/' + rel, read(PACKAGE, 'generated-schemas/' + rel, expected),
            dict(generation=lock['generated_schemas']['basis'], source_sha256=expected))
    adapter = ast.parse(plan['python/evidence_first_soc/policy/lab_tcp_nftables.py'])
    api = next(n.value for n in ast.walk(adapter) if isinstance(n, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == 'signatures' for t in n.targets))
    api_contract = {ast.literal_eval(k): ast.unparse(v) for k, v in zip(api.keys, api.values)}
    compatibility = dict(schema_version='lab-tcp-package-compatibility/1', qualification='OFFLINE_ONLY',
        action='LAB_DENY_NEW_TCP_ENDPOINT_V1', ipv4_target='127.0.0.1:18080', control='127.0.0.1:18081',
        timeout_seconds=10, python=lock['python'], dependencies=lock['dependencies'],
        native=dict(version='1.1.3', soname='libnftables.so.1', json_schema=1, ctypes_api=api_contract,
                    status='UNQUALIFIED_NOT_BUNDLED', transitive_shared_libraries='UNQUALIFIED: obtain exact 1.1.3 DT_NEEDED closure on separately approved guest',
                    contract='ctypes C API signatures are pinned by exact lab_tcp_nftables.py bytes; inspect/create/delete only; JSON input timeout=10 seconds; output coarse integer seconds; no fallback'),
        runtime=dict(prefix='/usr/libexec/evidence-first-soc-lab-tcp', interpreter='runtime/bin/python3',
                     invocation=['runtime/bin/python3', '-I', '-S', '-B', 'lab_tcp_helper.py'],
                     interpreter_stdlib='NOT_BUNDLED: future complete protected CPython/stdlib/ELF closure required',
                     imports=['python', 'dependencies'], privileged_runtime='UNAVAILABLE'),
        reproducibility='Byte-identical for these source/input/controller/interpreter/dependency bytes. No timestamp/output paths. Not a portable guest runtime or signed release.')
    add('compatibility.json', encoded(compatibility), dict(generation='canonical compatibility contract from pinned inputs and fixed native contract'))
    add('DEPLOYMENT-READINESS.md', read(PACKAGE, 'DEPLOYMENT-READINESS.md'),
        dict(source='scripts/efs_helper_package_v1/DEPLOYMENT-READINESS.md', source_sha256=sha(read(PACKAGE, 'DEPLOYMENT-READINESS.md'))))
    if len(plan) > 8192 or sum(map(len, plan.values())) > 256 * 1024**2:
        raise ValueError('package closure exceeds bounds')
    # Recheck sources to close the preflight/copy interval. Plan uses verified bytes.
    for rel, expected in lock['application'].items():
        read(source, rel, expected)
    output.mkdir(mode=0o755)
    payload = output / 'payload'
    payload.mkdir(mode=0o755)
    for rel, content in sorted(plan.items()):
        dest = payload / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        for p in [dest.parent, *dest.parent.parents]:
            if p == payload.parent:
                break
            p.chmod(0o755)
        dest.write_bytes(content)
        dest.chmod(0o644)
    records = []
    for rel, record in sorted(inventory(payload).items()):
        records.append(dict(destination=rel, owner='root', group='root', **record,
                            basis=bases.get(rel, dict(generation='required parent directory'))))
    manifest = dict(schema_version='efs-helper-package-manifest/1', qualification='OFFLINE_ONLY',
                    inputs_sha256=INPUTS_SHA256, files=records,
                    manifest_placement='Detached from payload to avoid self-hash recursion; independently pin this manifest. It is not a trusted production signature.')
    path = output / 'integrity-manifest.json'
    path.write_bytes(encoded(manifest))
    digest = sha(path.read_bytes())
    verify(payload, path, digest)
    (output / 'artifact-identity.json').write_bytes(encoded(dict(manifest_sha256=digest,
        file_count=len(plan), payload_bytes=sum(map(len, plan.values())), qualification='OFFLINE_ONLY')))
    return dict(payload=str(payload), manifest=str(path), manifest_sha256=digest,
                file_count=len(plan), payload_bytes=sum(map(len, plan.values())))
