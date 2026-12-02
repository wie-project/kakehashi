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
