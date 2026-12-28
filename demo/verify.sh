#!/usr/bin/env bash
# Shared offline verification path: the first argument labels the real executor.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export PYTHONDONTWRITEBYTECODE=1
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || {
    printf 'This kit needs Python 3.11 or newer. python3 on your PATH is %s.\n' "$(python3 -V 2>&1)" >&2; exit 2; }
printf 'Fake-data verification | executor: %s\n' "${1:-direct-shell}"
printf 'No model login, bot token, Google/ClickUp/Discord calls or sends.\n\n'
python3 scripts/rundown.py --fixtures demo/fixtures --now 2026-11-10T08:00:00-06:00
printf '\nOffline test suites\n'
printf '\nRunning required tests/test_grok_send_lock.py suite\n'
python3 -c '
import importlib.util
import unittest
from pathlib import Path
path = Path("tests/test_grok_send_lock.py")
if not path.is_file():
    raise SystemExit("Missing Grok Send-Lock suite")
spec = importlib.util.spec_from_file_location("test_grok_send_lock", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
suite = unittest.defaultTestLoader.loadTestsFromModule(module)
if not suite.countTestCases():
    raise SystemExit("Empty Grok Send-Lock suite")
raise SystemExit(not unittest.TextTestRunner().run(suite).wasSuccessful())
'
for suite in tests/test_*.py; do
    [[ "$suite" == tests/test_grok_send_lock.py ]] && continue
    printf '\n$ python3 %s\n' "$suite"
    python3 "$suite"
done
printf '\n$ bash -n (all kit shell scripts)\n'
shopt -s nullglob
scripts=(deploy/*.sh deploy/one_door/*.sh demo/*.sh)
for script in "${scripts[@]}"; do bash -n "$script"; printf 'bash -n %s: PASS\n' "$script"; done
if command -v shellcheck >/dev/null; then
    shellcheck "${scripts[@]}"
    printf 'shellcheck: PASS\n'
else
    printf 'shellcheck: unavailable (not run)\n'
fi
printf 'Offline verification: PASS\n'
