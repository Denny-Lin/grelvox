#!/bin/bash
# Names the jobs of this run that failed, where everybody can see it. The run itself stays green, so that it sends no mail.
set -euo pipefail
failed=$(gh api --paginate "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT/jobs" --jq '.jobs[] | select(.conclusion == "failure" or .conclusion == "cancelled" or .conclusion == "timed_out") | .name')
if [ -z "$failed" ]; then
  echo "All jobs are good"
  echo "All jobs are good" >> "$GITHUB_STEP_SUMMARY"
  exit
fi
while read -r name; do
  echo "::warning title=Failed::$name"
  echo "- failed: $name" >> "$GITHUB_STEP_SUMMARY"
done <<< "$failed"
