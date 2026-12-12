#!/usr/bin/env bash
# Check that every relative Markdown link in the repo resolves to an existing file. Code, fenced or inline, has no
# links: Go's f[T](x) is no link.
set -euo pipefail

broken=0
while IFS= read -r md; do
  dir=$(dirname "$md")
  while IFS= read -r link; do
    link=$(echo "$link" | sed 's/#.*//')
    if [ -n "$link" ] && [ ! -e "$dir/$link" ]; then
      echo "::error file=$md::broken link: $link"
      broken=1
    fi
  done < <(awk '/^ *```/ { code = !code; next } !code' "$md" | sed -E "s/\`[^\`]*\`//g" | grep -oE '\]\([^)]+\)' |
    sed -E 's/^\]\(//;s/\)$//' | grep -v '^http' | grep -v '^#' || true)
done < <(find . -name '*.md' -not -path './.git/*')
exit $broken
