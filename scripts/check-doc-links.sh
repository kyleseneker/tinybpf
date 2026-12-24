#!/usr/bin/env bash
# Check that every Markdown link to a file in the repo resolves: a relative one, or a GitHub URL, which docs/ uses for
# files outside it. Code, fenced or inline, has no links: Go's f[T](x) is no link.
set -euo pipefail

repo=https://github.com/kyleseneker/tinybpf
broken=0
while IFS= read -r md; do
  dir=$(dirname "$md")
  while IFS= read -r link; do
    link=$(echo "$link" | sed 's/#.*//')
    case $link in
      "") continue ;;
      "$repo"/tree/main/* | "$repo"/blob/main/*) path=${link#"$repo"/*/main/} ;;
      http*) continue ;;
      *) path=$dir/$link ;;
    esac
    if [ ! -e "$path" ]; then
      echo "::error file=$md::broken link: $link"
      broken=1
    fi
  done < <(awk '/^ *```/ { code = !code; next } !code' "$md" | sed -E "s/\`[^\`]*\`//g" | grep -oE '\]\([^)]+\)' |
    sed -E 's/^\]\(//;s/\)$//' | grep -v '^#' || true)
done < <(find . -name '*.md' -not -path './.git/*')
exit $broken
