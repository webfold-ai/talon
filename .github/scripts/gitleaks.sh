#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 3 || ! -x "$1" || ! -d "$2" ]]; then
  echo 'gitleaks gate requires an executable, Git source directory and report directory' >&2
  exit 2
fi
scanner="$1"
source_dir="$2"
report_dir="$3"
mkdir -p "$report_dir"
raw_report="$report_dir/redacted.json"
diagnostics="$report_dir/redacted.log"
# A stale clean report cannot substitute for this invocation's output.
: >"$raw_report"
: >"$report_dir/summary.json"

# Keep upstream defaults/repository rules; --all includes every fetched ref.
# Never print scanner diagnostics or matching source text, even on tool failure.
cd "$source_dir"
set +e
"$scanner" git --log-opts=--all --redact=100 --no-banner --no-color \
  --exit-code=1 --report-format=json --report-path="$raw_report" . \
  >"$diagnostics" 2>&1
scan_status=$?
set -e

if [[ ! -s "$raw_report" ]] || ! jq -e '
  type == "array" and all(.[];
    (.RuleID | type == "string") and (.File | type == "string"))
' "$raw_report" >/dev/null 2>&1; then
  echo "gitleaks tool/report error (scanner exit $scan_status); no clean result" >&2
  exit 2
fi

jq 'group_by([.RuleID, .File]) | map({
  rule: .[0].RuleID, path: .[0].File, count: length
})' "$raw_report" >"$report_dir/summary.json"
cat "$report_dir/summary.json"
finding_count=$(jq '[.[].count] | add // 0' "$report_dir/summary.json")
echo "gitleaks findings=$finding_count scanner_exit=$scan_status"

if (( finding_count > 0 )); then
  exit 1
fi
if (( scan_status != 0 )); then
  echo 'gitleaks tool failed; zero reported findings does not establish a clean scan' >&2
  exit "$scan_status"
fi
exit 0
