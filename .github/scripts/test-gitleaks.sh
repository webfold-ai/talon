#!/usr/bin/env bash
set -euo pipefail

scanner="$1"
mkdir -p "$2"
control_dir=$(mktemp -d "$2/run.XXXXXX")
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
gate="$script_dir/gitleaks.sh"

commit_control() {
  git -C "$1" add -A
  git -C "$1" -c user.name='Synthetic control' \
    -c user.email=synthetic@example.invalid commit --quiet -m "$2"
}

for name in negative positive; do
  git init --quiet --initial-branch=main "$control_dir/$name"
  printf '%s\n' 'Original synthetic scanner control.' >"$control_dir/$name/clean.txt"
  commit_control "$control_dir/$name" 'clean control'
done

# Deliberately unissued, constructed data. It exists only in another branch's
# history and is removed from that branch tip, so a tree/HEAD-only scan fails.
synthetic_body=$(printf '%s' 'webfold-unissued-gitleaks-history-control' | sha256sum)
synthetic_token="ghp_${synthetic_body:0:36}"
git -C "$control_dir/positive" switch --quiet -c synthetic-history
printf 'credential = "%s"\n' "$synthetic_token" >"$control_dir/positive/positive.txt"
commit_control "$control_dir/positive" 'constructed history finding'
git -C "$control_dir/positive" rm --quiet positive.txt
commit_control "$control_dir/positive" 'remove constructed value from tip'
git -C "$control_dir/positive" switch --quiet main

set +e
bash "$gate" "$scanner" "$control_dir/positive" "$control_dir/positive-report" \
  >"$control_dir/positive-output.log" 2>&1
positive_status=$?
set -e
[[ $positive_status == 1 ]]
jq -e 'any(.[]; .rule == "github-pat" and .path == "positive.txt" and .count > 0)' \
  "$control_dir/positive-report/summary.json" >/dev/null
jq -e '.shallow == false and .log_opts == "--all" and .fetched_ref_count >= 2' \
  "$control_dir/positive-report/scope.json" >/dev/null
jq -e 'length > 0 and all(.[]; .Secret == "REDACTED")' \
  "$control_dir/positive-report/redacted.json" >/dev/null
if grep -Fq "$synthetic_token" "$control_dir/positive-output.log" \
    "$control_dir/positive-report/redacted.json" "$control_dir/positive-report/redacted.log"; then
  echo 'synthetic output redaction control failed' >&2
  exit 1
fi

bash "$gate" "$scanner" "$control_dir/negative" "$control_dir/negative-report" \
  >"$control_dir/negative-output.log" 2>&1
jq -e 'length == 0' "$control_dir/negative-report/summary.json" >/dev/null

# A tool that exits successfully without a fresh report cannot reuse an old clean result.
mkdir -p "$control_dir/error-report"
printf '[]\n' >"$control_dir/error-report/redacted.json"
printf '#!/usr/bin/env bash\nexit 0\n' >"$control_dir/no-report"
chmod +x "$control_dir/no-report"
set +e
bash "$gate" "$control_dir/no-report" "$control_dir/negative" "$control_dir/error-report" \
  >"$control_dir/error-output.log" 2>&1
error_status=$?
set -e
[[ $error_status == 2 ]]

fake_report_scanner() {
  for argument in "$@"; do
    case "$argument" in --report-path=*) report_path="${argument#*=}" ;; esac
  done
  printf '%s\n' "$GITLEAKS_CONTROL_REPORT" >"$report_path"
  exit "$GITLEAKS_CONTROL_EXIT"
}
{
  printf '#!/usr/bin/env bash\nset -eu\n'
  declare -f fake_report_scanner
  printf 'fake_report_scanner "$@"\n'
} >"$control_dir/fake-report"
chmod +x "$control_dir/fake-report"

multiple_documents=$(printf '%s\n' '[{"RuleID":"constructed-control","File":"control.txt"}]' '[]')
set +e
GITLEAKS_CONTROL_REPORT="$multiple_documents" GITLEAKS_CONTROL_EXIT=0 \
  bash "$gate" "$control_dir/fake-report" "$control_dir/negative" "$control_dir/multiple-report" \
  >"$control_dir/multiple-output.log" 2>&1
multiple_status=$?
GITLEAKS_CONTROL_REPORT='[]' GITLEAKS_CONTROL_EXIT=7 \
  bash "$gate" "$control_dir/fake-report" "$control_dir/negative" "$control_dir/tool-error-report" \
  >"$control_dir/tool-error-output.log" 2>&1
tool_error_status=$?
printf '%s\n' 'invalid = [ incomplete' >"$control_dir/invalid.toml"
GITLEAKS_CONFIG="$control_dir/invalid.toml" \
  bash "$gate" "$scanner" "$control_dir/negative" "$control_dir/real-tool-error-report" \
  >"$control_dir/real-tool-error-output.log" 2>&1
real_tool_error_status=$?
set -e
[[ $multiple_status == 2 && $tool_error_status == 2 && $real_tool_error_status == 2 ]]
if grep -Fq 'gitleaks findings=' "$control_dir/multiple-output.log" \
    "$control_dir/tool-error-output.log" "$control_dir/real-tool-error-output.log"; then
  echo 'tool/report error was presented as a completed scan' >&2
  exit 1
fi

echo 'synthetic positive=1 negative=0 missing-report=2 multiple-documents=2 clean-tool-error=2 real-tool-error=2 redaction=verified'
cat "$control_dir/positive-report/summary.json"
