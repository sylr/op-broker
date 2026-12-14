#!/usr/bin/env bash
# Use only with the synthetic Environment described in README.md.
set -euo pipefail
set +x
if [[ $# != 2 || ! $1 =~ ^(allow|deny)$ || ! $2 =~ ^[a-z2-7]{26}$ ]]; then
  echo 'Usage: bash docs/nix/check.sh allow|deny ENVIRONMENT_ID' >&2
  exit 1
fi

config=${XDG_CONFIG_HOME:-"$HOME/.config"}/op-broker/opb.yaml
client=(opb --config "$config" --context demo --account work)
read_args=(environment secret list "$2" --reveal --format=json)

if [[ $1 == deny ]]; then
  "${client[@]}" environment list --format=json | jq -e '. == []' >/dev/null
  if "${client[@]}" "${read_args[@]}" >/dev/null; then
    echo 'Unexpected access' >&2
    exit 1
  else
    status=$?
    if [[ $status != 2 ]]; then
      echo "Expected policy denial, got exit $status" >&2
      exit 1
    fi
  fi
  echo 'Empty inventory and policy denial verified.'
  exit 0
fi

"${client[@]}" environment list --format=json |
  jq -e --arg id "$2" '. == [{id: $id, name: "demo.example.sandbox.runtime"}]' >/dev/null
"${client[@]}" "${read_args[@]}" |
  jq -e '. == [{name: "DEMO_CHECK", value: "example-only", concealed: true}]' >/dev/null
echo 'Synthetic Environment verified.'
