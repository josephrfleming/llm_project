# Narrow repair and assurance boundaries

## Scope
The original supplementary AI review found F01 worker dumpability, F02 prompt
SIGTERM cleanup, and F03 aggregate vocabulary mismatch. This candidate corrects
those findings and adds tests; it is not a general redesign or an efficacy study.
The original reviewer report and failed observations remain in the preserved ZIP.
No prior report, receipt, baseline or Git checkpoint was changed in place.

## F01
Worker hardening occurs inside the newly executed worker, after parent-death
setup and absolute timer installation but before READY and read_config. Both
core-size limits and PR_GET_DUMPABLE are checked. Failure reaches the existing
fixed worker error path without reading configuration or performing an exchange.
The supervisor may have queued configuration into a kernel pipe before READY;
this repair guarantees the worker does not read it before its protections, not
that the supervisor never writes the pipe before READY. No retry was added.
Parent hardening now checks readback too. Ordinary Linux exec resets dumpability;
the generic-exec P01 observation remains a diagnostic, not a requirement that
Linux change its semantics. Actual-worker entry and exact worker script tests
run with no real credential; when hosted tests start as root, the relevant helper
drops UID/GID before executing the worker. No memory extraction or crash is tried.

## F02
The controlling-terminal prompt temporarily handles SIGINT, SIGTERM and SIGHUP.
These signals are blocked during setup and cleanup, then original handlers/mask
are restored. The terminal descriptor closes even if attribute restoration fails.
A second ordinary termination cannot interrupt the masked restore section.
Tests use a fresh synthetic PTY, never an owner's terminal or secret, and retain
a synthetic consumed marker to demonstrate no consumption reset.
This is not a hard real-time signal guarantee. SIGKILL, host loss, permanently
failed terminal I/O and arbitrary native-code stalls remain outside cleanup
assurance. If a real terminal is stranded, restore it manually with `stty echo`
in that terminal or open a new terminal; never reset a consumed grant.

## F03
The mapper is byte-identical. The reporter now recognizes its emitted
RETURNED_SETTINGS_MISMATCH, COMMENTARY_WITHOUT_FINAL and FINAL_SIZE_LIMIT labels.
Legacy known labels are retained. A source-AST test enumerates every literal
finish() classification and checks an explicit aggregate; a dynamic new producer
label fails the test rather than disappearing. An unknown label remains generic
and is not echoed into the public output. The one-attempt mismatch halt is tested.
These are new-source reports only, not a rescore or rewrite of historical runs.

## Preservation and verification
The original complete V001 and supplementary evidence ZIPs are retained byte for
byte in preserved/. Archived bridge V002, its original receipt, and all baseline
source files remain unchanged. Active dependency changes have an explicit diff,
new version and new digest. Historical vendor documents are retained as ancestor
documentation; this note governs claims about the active repair fork.
The original 219 test methods remain unchanged. New tests are supplementary,
not independent review. Repeated runs are not added to the unique-test count.
Kernel seccomp denial plus parent audit checks contain offline execution; missing
libseccomp is a block, not permission to install packages or fall back unguarded.
Host crash-policy strings are observed read-only in the receipt; their presence
is not a proof of crash-collector security or future delivery behavior.

## External documentation consulted for mechanism only
Linux man-pages PR_SET_DUMPABLE(2const), execve(2), core(5), and Python signal docs
explain process/exec and signal semantics. Provider pricing/model documentation
was not revalidated for this source-only correction; old tariff assumptions remain
conditional. References are listed in REPAIR_SOURCES.json.

## Review status
This is author implementation/testing, not independent review. Prior independent
assurance limitations remain open. Testing does not establish prompt-injection
resistance, general robustness, power-loss durability, real-provider compatibility
or credential secrecy against privileged attackers. Local scenarios retain
expected-answer scripts; tested request construction excludes them. No universal
noninterference claim is made.
