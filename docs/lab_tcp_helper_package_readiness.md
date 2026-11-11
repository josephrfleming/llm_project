# Build-only protected helper package readiness

The reusable builder is `scripts/build_efs_helper_package_v1.py`. It consumes the
reviewed SHA-256-pinned `scripts/efs_helper_package_v1/inputs.json` and the ordinary
project venv's exact installed distribution bytes, without downloading/installing
anything. A dependency/source/ABI change fails; revise pins only after separate review.

```
.venv/bin/python -I -B scripts/build_efs_helper_package_v1.py build --source /home/whitehat/Desktop/evidence-first-soc --output /home/whitehat/Desktop/evidence-first-soc/build/NEW_HELPER_BUNDLE
```

The result is a reproducible **payload directory**, detached integrity manifest and
artifact-identity record. Every payload file is enumerated with size/hash/type/mode,
root/root intended ownership and source/generation identity. Directories are enumerated
with type/mode and no content hash. The detached manifest has its own SHA-256 outside
the payload (avoiding a self-hash cycle). Build artifacts and staging files are owned
by the unprivileged builder; they are **not** protected installations. A successful
hash comparison cannot qualify their ownership or make a caller a trusted administrator.

```
.venv/bin/python -I -B scripts/build_efs_helper_package_v1.py verify --payload /path/to/bundle/payload --manifest /path/to/bundle/integrity-manifest.json --identity INDEPENDENTLY_PINNED_MANIFEST_SHA256
```

The builder has no installer, supervisor, worker dispatch or native test command.
The package's `DEPLOYMENT-READINESS.md` is the complete fixed-path installation,
trust/enrollment, journal/disable, recovery and finite guest-preflight contract.
Its `compatibility.json` records the exact dependency versions/CPython ABI and
existing libnftables **1.1.3** C API signatures/JSON schema **1**. The privileged
runtime is unavailable: interpreter/stdlib and selected native library/dependency
closure are not supplied. The current Arch binary dependency payload is for offline
CPython 3.14/x86-64 tests; it is not a qualified Ubuntu guest dependency build.

Later installation verification would compare the independent trusted release
manifest with all destination bytes, then inspect every ancestor/file owner, mode,
type, import path and complete ELF interpreter/dependency resolution. Installation
must not follow symlinks, accept extra executable files, reuse editable installations
or accept caller-selected configuration. The future privileged launcher must use
fixed argv/cwd and a minimal independently reviewed environment **before starting
the interpreter**: no LD_PRELOAD, LD_LIBRARY_PATH, Python path/home/user-site overrides
or caller-selected native search paths. Python checks cannot undo ELF preloading.
Every loader-resolved native dependency must itself be root-controlled and pinned;
no code/dependency may resolve from a user-writable directory. The existing helper
already gives its child a fixed environment; that does not qualify a future parent
launcher. A production-trusted signature, protected deployment and native/guest
qualification require separate work and explicit approval.

The build's offline tests exercise the actual staged entry point, existing
supervision/HelperEngine, fake trusted providers and test-owned fake process/namespace
boundaries. Temporary TEST-ONLY keys are generated in memory; no private key is
packaged or persisted. Review/simulation approvals stay insufficient, consumed
episodes are not reused, uncertain insertion is not retried, and recovery/disable
stay remove-only. The v3 independent original acceptance/regression selection also
checks the preserved source implementation; its records are new, not rewritten history.

See `build/dev-efs-helper-package-001/CLOSEOUT.md` for the selected artifact identity,
exact measured counts, import/effect inventories and preservation evidence. Offline
success makes no claim about kernel packet effects, timeout reliability, independent
target/control restoration, guest isolation, capabilities, native ABI compatibility
or safety under a compromised kernel/administrator. Stop before any installation or
live test. The package contract's finite guest preflight requires separate approval.
