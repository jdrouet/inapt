#!/usr/bin/env bash
# Compare each "name:tag@sha256:..." pin in the given files with the digest the
# tag resolves to now. On drift, open one issue per image when
# PIN_DRIFT_OPEN_ISSUES=true; otherwise only print.
set -euo pipefail

if [ "$#" -eq 0 ]; then
  echo "usage: $0 <file>..." >&2
  exit 2
fi

rc=0
found=$(grep -ohE '"[a-z0-9._/-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}"' "$@") || rc=$?
if [ "$rc" -eq 1 ]; then
  echo "no pins found in: $*" >&2
  exit 1
elif [ "$rc" -ne 0 ]; then
  echo "grep failed (status $rc) on: $*" >&2
  exit "$rc"
fi
pins=$(printf '%s\n' "$found" | tr -d '"' | sort -u)

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

while IFS= read -r pin; do
  ref=${pin%@*}
  pinned=${pin##*@}

  docker buildx imagetools inspect --raw "$ref" > "$tmp"
  if ! jq -e '.mediaType == "application/vnd.oci.image.index.v1+json" or .mediaType == "application/vnd.docker.distribution.manifest.list.v2+json"' "$tmp" > /dev/null; then
    echo "bad manifest for $ref" >&2
    exit 1
  fi
  hashed=$(sha256sum "$tmp")
  upstream="sha256:${hashed%% *}"

  if [ "$upstream" = "$pinned" ]; then
    echo "ok $ref $pinned"
    continue
  fi
  echo "drift $ref pinned $pinned upstream $upstream"
  if [ "${PIN_DRIFT_OPEN_ISSUES:-}" != "true" ]; then
    continue
  fi

  title="pin drift: $ref"
  issues=$(gh issue list --state open --limit 500 --json number,title)
  existing=$(printf '%s' "$issues" | jq -r --arg t "$title" '[.[] | select(.title == $t)] | first | .number // empty')
  if [ -n "$existing" ]; then
    echo "issue #$existing already open for $ref, skipping"
    continue
  fi

  body="The tag \`$ref\` no longer resolves to the digest pinned in the tests.

- image: \`$ref\`
- pinned digest: \`$pinned\`
- upstream digest: \`$upstream\` (as of filing)

The upstream digest can move again before you act. Re-resolve it (prefix the hash with sha256:), then replace the digest in tests/e2e_apt_repository.rs:

    docker buildx imagetools inspect --raw $ref | sha256sum"
  gh issue create --title "$title" --body "$body"
done <<< "$pins"
