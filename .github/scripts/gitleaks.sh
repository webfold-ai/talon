#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 3 || ! -x "$1" || ! -d "$2" ]]; then
  echo 'gitleaks gate requires an executable, Git source directory and report directory' >&2
  exit 2
fi
scanner="$1"
source_dir="$2"
report_dir="$3"
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
wrapper_sha=$(sha256sum "$script_dir/gitleaks.sh")
wrapper_sha=${wrapper_sha%% *}
workflow_sha=$(sha256sum "$script_dir/../workflows/gitleaks.yml")
workflow_sha=${workflow_sha%% *}
scanner_sha=$(sha256sum "$scanner")
scanner_sha=${scanner_sha%% *}
archive_sha=''
if [[ -n "${GITLEAKS_ARCHIVE_PATH:-}" ]]; then
  archive_sha=$(sha256sum "$GITLEAKS_ARCHIVE_PATH")
  archive_sha=${archive_sha%% *}
  if [[ "$archive_sha" != "${GITLEAKS_SHA256:-}" ]]; then
    echo 'gitleaks archive integrity error; no scan' >&2
    exit 2
  fi
fi
mkdir -p "$report_dir"
raw_report="$report_dir/redacted.json"
diagnostics="$report_dir/redacted.log"
# A stale clean report cannot substitute for this invocation's output.
: >"$raw_report"
: >"$report_dir/summary.json"

# Keep upstream defaults/repository rules; --all includes every fetched ref.
# Never print scanner diagnostics or matching source text, even on tool failure.
cd "$source_dir"
if ! scan_head=$(git rev-parse --verify HEAD 2>/dev/null) || \
    ! shallow=$(git rev-parse --is-shallow-repository 2>/dev/null) || [[ "$shallow" != false ]]; then
  echo 'gitleaks scope error; complete Git history is required' >&2
  exit 2
fi
if ! ref_tips=$(git for-each-ref --format='%(objectname)' 2>/dev/null | \
    LC_ALL=C sort | jq -Rsc 'split("\n") | map(select(length > 0))'); then
  echo 'gitleaks scope error; fetched ref tips could not be recorded' >&2
  exit 2
fi
ref_scope_sha=$(git for-each-ref --format='%(refname) %(objectname)' 2>/dev/null | \
  LC_ALL=C sort | sha256sum)
ref_scope_sha=${ref_scope_sha%% *}
jq -n --arg head "$scan_head" --argjson tips "$ref_tips" --arg scope "$ref_scope_sha" \
  --arg wrapper "$wrapper_sha" --arg workflow "$workflow_sha" \
  --arg scanner "$scanner_sha" --arg archive "$archive_sha" '
  {head: $head, shallow: false, log_opts: "--all",
   fetched_ref_tip_objects: $tips, fetched_ref_count: ($tips | length), ref_scope_sha256: $scope,
   wrapper_sha256: $wrapper, workflow_sha256: $workflow, scanner_sha256: $scanner,
   scanner_archive_sha256: (if $archive == "" then null else $archive end)}' \
  >"$report_dir/scope.json"
set +e
"$scanner" git --log-opts=--all --redact=100 --no-banner --no-color \
  --exit-code=1 --report-format=json --report-path="$raw_report" . \
  >"$diagnostics" 2>&1
scan_status=$?
set -e

if [[ ! -s "$raw_report" ]] || ! jq --slurp -e '
  if length != 1 then error("one report document required") else .[0] end |
  if type != "array" then error("report array required") else . end |
  if all(.[]; (.RuleID | type == "string") and (.File | type == "string"))
  then group_by([.RuleID, .File]) | map({rule: .[0].RuleID, path: .[0].File, count: length})
  else error("report fields required") end
' "$raw_report" >"$report_dir/summary.json" 2>/dev/null; then
  echo "gitleaks tool/report error (scanner exit $scan_status); no clean result" >&2
  exit 2
fi

if ! finding_count=$(jq -er '[.[].count] | add // 0' "$report_dir/summary.json") || \
    [[ ! "$finding_count" =~ ^[0-9]+$ ]]; then
  echo 'gitleaks report error; scalar finding count required' >&2
  exit 2
fi
if (( scan_status != 0 && scan_status != 1 )) || \
    (( scan_status == 0 && finding_count != 0 )) || \
    (( scan_status == 1 && finding_count == 0 )); then
  echo "gitleaks tool/report error (scanner exit $scan_status); no completed scan" >&2
  exit 2
fi
cat "$report_dir/scope.json" "$report_dir/summary.json"
echo "gitleaks findings=$finding_count scanner_exit=$scan_status"
if (( finding_count > 0 )); then exit 1; fi
exit 0
