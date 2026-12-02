# macOS oracle

Small C programs that record **how real macOS behaves**, so the Linux
implementation can be checked against facts instead of guesses. Results are
committed under `tests/golden/<scenario>/darwin.json`.

```bash
./tools/oracle/run.sh          # all scenarios (macOS only)
./tools/oracle/run.sh errno    # one scenario
git diff tests/golden/         # review what changed
```

Rules: scenarios observe behaviour only (return values, errno, struct fields);
no Apple code is read or copied. Regenerate goldens deliberately and note the
macOS version (the script prints it). See [`docs/legal-method.md`](../../docs/legal-method.md).

| Scenario | Golden | Checked by |
| --- | --- | --- |
| `errno` | Darwin errno constants + 15 failing-call scenarios | `kh_runtime::errno` unit test (constants). Scenario replay on Linux: not yet |
| `spawn` | `posix_spawn` file actions, process group, signal mask/default, failure return | Host plumbing: `host::spawn_plan_tests`, `spawn_args::tests`. Guest end-to-end replay: see below |

## Replaying a scenario under `kh` (end to end)

The scenario programs are ordinary Mach-O executables, so the same binary can be
run in the Linux guest and its output diffed against the golden file. This needs
a bottle with the macOS prefix (`/bin/echo`, `/bin/sh`, `/bin/cat`, `/bin/sleep`):

```bash
# on the Mac
clang -o /tmp/spawn_probe tools/oracle/spawn.c
# on Linux aarch64 (Docker/UTM), with the binary copied over
kh run /path/to/spawn_probe > spawn.json
diff <(jq -S . spawn.json) <(jq -S . tests/golden/spawn/darwin.json)
```

Not automated yet: CI has no macOS prefix in the bottle.
