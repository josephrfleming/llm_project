"""Fixed bootstrap for the existing helper. No caller-selected configuration/imports."""
import json
import os
from pathlib import Path
import platform
import stat
import sys
import sysconfig

PREFIX = Path('/usr/libexec/evidence-first-soc-lab-tcp')


def load_helper():
    if not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        raise ValueError('entry requires Python -I -S -B')
    root = Path(__file__).absolute().parent
    for path in [*reversed(root.parents), root, root / 'lab_tcp_helper.py', root / 'python', root / 'dependencies', root / 'compatibility.json']:
        if path.is_symlink():
            raise ValueError('symlink bootstrap/import directory')
    # Root execution must establish protected code before third-party/app imports.
    if os.geteuid() == 0:
        if root != PREFIX or Path(sys.executable).absolute() != PREFIX / 'runtime/bin/python3':
            raise ValueError('DEPLOYMENT_UNAVAILABLE: fixed protected interpreter/prefix required')
        from importlib.util import spec_from_file_location, module_from_spec
        spec = spec_from_file_location('_efs_integrity', root / 'package_integrity.py')
        # Check bootstrap ancestors before loading even the integrity utility.
        for path in [*reversed(root.parents), root, root / 'package_integrity.py']:
            s = path.lstat()
            if path.is_symlink() or s.st_uid != 0 or s.st_mode & 0o022:
                raise ValueError('unprotected bootstrap')
        utility = module_from_spec(spec)
        spec.loader.exec_module(utility)
        utility.protected_tree(root)
    metadata = root / 'compatibility.json'
    fd = os.open(metadata, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            raise ValueError('bounded regular compatibility metadata required')
        raw = os.read(fd, 65537)
        if len(raw) > 65536:
            raise ValueError('oversized compatibility metadata')
        compatibility = json.loads(raw)
    finally:
        os.close(fd)
    actual = dict(implementation=platform.python_implementation(), version=platform.python_version(),
                  cache_tag=sys.implementation.cache_tag, soabi=sysconfig.get_config_var('SOABI'),
                  architecture=platform.machine(), system=platform.system())
    if compatibility['python'] != actual:
        raise ValueError('runtime interpreter/CPU ABI mismatch')
    # -S means no .pth/editable/user-site/plugin processing. Only fixed staged
    # dependencies and the isolated interpreter's stdlib search paths survive.
    stdlib = [p for p in sys.path if p and Path(p).is_absolute()
              and Path(p).is_relative_to(Path(sys.base_prefix))
              and 'site-packages' not in Path(p).parts]
    sys.path[:] = [str(root / 'python'), str(root / 'dependencies'), *stdlib]
    from importlib.metadata import distribution
    for dependency, record in compatibility['dependencies'].items():
        if distribution(dependency).version != record['version']:
            raise ValueError('runtime dependency version mismatch')
    from evidence_first_soc.policy import lab_tcp_helper as helper
    dependency_roots = {p.name.split('.')[0] for p in (root / 'dependencies').iterdir()
                        if '.dist-info' not in p.name}
    for module in tuple(sys.modules.values()):
        source = getattr(module, '__file__', None)
        if source and getattr(module, '__name__', '').startswith('evidence_first_soc'):
            if not Path(source).resolve().is_relative_to(root / 'python'):
                raise ValueError('application import escaped staged package')
        if source and getattr(module, '__name__', '').split('.')[0] in dependency_roots:
            if not Path(source).resolve().is_relative_to(root / 'dependencies'):
                raise ValueError('dependency import escaped staged package')
    return helper


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        if args not in ([], ['--worker']):
            raise ValueError('no caller-selected options/configuration/backend')
        helper = load_helper()
        return helper.main(args)
    except Exception as error:
        # Bootstrap failures cannot claim a lifecycle outcome or authorization.
        value = dict(schema_version='lab-tcp-package-refusal/1', state='DEPLOYMENT_UNAVAILABLE',
                     reason=str(error)[:4096], system_change=False, retry_application=False)
        sys.stdout.write(json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
