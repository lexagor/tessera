#!/usr/bin/env bash
# Verify Tessera records with the independent verifier and fail the build on any tamper.
#
# Exit codes from the verifier CLI:
#   0 valid (and matching the expected signer)
#   1 invalid
#   2 usage / IO error (treated as a failure: a misconfigured file must not pass silently)
set -uo pipefail

path_input="${INPUT_PATH:-}"
chain_id="${INPUT_CHAIN_ID:-}"
contract="${INPUT_CONTRACT:-}"
expected_signer="${INPUT_EXPECTED_SIGNER:-}"
fail_on_empty="${INPUT_FAIL_ON_EMPTY:-true}"
write_summary="${INPUT_SUMMARY:-true}"
bin="${TESSERA_VERIFY_BIN:?TESSERA_VERIFY_BIN is not set}"

if [[ -z "${path_input//[[:space:]]/}" ]]; then
  echo "::error::tessera-verify: no 'path' input was provided"
  exit 2
fi

# Accept newline-, comma-, or space-separated patterns. Expansion happens in Node so that
# `**` works on every platform and old macOS bash 3.2 as well as GitHub runners.
patterns=()
while IFS= read -r token; do
  [[ -n "$token" ]] && patterns+=("$token")
done < <(printf '%s\n' "$path_input" | tr ',;' '\n' | tr -s '[:space:]' '\n')

matches_raw="$(node -e '
  const { globSync } = require("node:fs");
  const seen = new Set();
  for (const pattern of process.argv.slice(1)) {
    try {
      for (const match of globSync(pattern)) seen.add(match);
    } catch (error) {
      console.error(`invalid pattern ${pattern}: ${error.message}`);
    }
  }
  process.stdout.write([...seen].sort().join("\n"));
' "${patterns[@]+"${patterns[@]}"}")"

files=()
while IFS= read -r match; do
  [[ -n "$match" && -f "$match" ]] && files+=("$match")
done <<< "$matches_raw"

if [[ ${#files[@]} -eq 0 ]]; then
  message="tessera-verify: no files matched '$path_input'"
  if [[ "$fail_on_empty" == "true" ]]; then
    echo "::error::$message"
    exit 1
  fi
  echo "::warning::$message"
  echo "verified=0" >> "${GITHUB_OUTPUT:-/dev/null}"
  echo "failed=0" >> "${GITHUB_OUTPUT:-/dev/null}"
  exit 0
fi

verified=0
failed=0
failed_files=()

if [[ "$write_summary" == "true" && -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "### Tessera receipt verification"
    echo
    echo "| Record | Result | Signer |"
    echo "|---|---|---|"
  } >> "$GITHUB_STEP_SUMMARY"
fi

for file in "${files[@]}"; do
  args=("$file")
  [[ -n "$chain_id" ]] && args+=("--chain-id" "$chain_id")
  [[ -n "$contract" ]] && args+=("--contract" "$contract")
  [[ -n "$expected_signer" ]] && args+=("--expected-signer" "$expected_signer")

  output="$("$bin" "${args[@]}" 2>&1)"  status=$?

  recovered="$(printf '%s' "$output" | tr -d '\n' | sed -n 's/.*"recovered":[[:space:]]*"\([^"]*\)".*/\1/p')"

  if [[ $status -eq 0 ]]; then
    verified=$((verified + 1))
    echo "ok    $file"
    if [[ "$write_summary" == "true" && -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
      echo "| \`$file\` | ✅ valid | \`${recovered:-unknown}\` |" >> "$GITHUB_STEP_SUMMARY"
    fi
  else
    failed=$((failed + 1))
    failed_files+=("$file")
    echo "FAIL  $file (exit $status)"
    printf '%s\n' "$output"
    # Annotate the offending file in the PR diff.
    echo "::error file=${file}::tessera-verify rejected ${file}"
    if [[ "$write_summary" == "true" && -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
      echo "| \`$file\` | ❌ rejected (exit $status) | \`${recovered:-unknown}\` |" >> "$GITHUB_STEP_SUMMARY"
    fi
  fi
done

echo "verified=$verified" >> "${GITHUB_OUTPUT:-/dev/null}"
echo "failed=$failed" >> "${GITHUB_OUTPUT:-/dev/null}"

if [[ "$write_summary" == "true" && -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo
    echo "**$verified verified, $failed rejected.** Verified with the independent"
    echo "[\`@tessera-verify/verify\`](https://www.npmjs.com/package/@tessera-verify/verify) — no Tessera service trust required."
  } >> "$GITHUB_STEP_SUMMARY"
fi

if [[ $failed -gt 0 ]]; then
  echo "::error::tessera-verify: ${#failed_files[@]} record(s) failed verification"
  exit 1
fi

echo "tessera-verify: all $verified record(s) verified"
