#!/bin/sh
# Usage: sh after_deploy.sh <test-exit> --project ... --release ... --state ... --out ...
# Run from the CI step that captured the application test result, even on failure.
set -u
test_exit=${1:-}
case "$test_exit" in
    ''|*[!0-9]*|????*) echo "Expected a test exit code in 0..255" >&2; exit 2 ;;
esac
if [ "$test_exit" -gt 255 ]; then
    echo "Expected a test exit code in 0..255" >&2
    exit 2
fi
shift
report_exit=0
"${PYTHON:-python3}" -m panicless check "$@" --format dotenv || report_exit=$?
if [ "$report_exit" -ne 0 ]; then
    echo "Panicless returned $report_exit. Review the current report and diagnostics." >&2
fi
if [ "$test_exit" -ne 0 ]; then
    exit "$test_exit"
fi
exit "$report_exit"
