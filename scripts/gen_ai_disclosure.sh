#!/usr/bin/env bash
set -euo pipefail

REF="${1:-HEAD}"

cat <<'EOF'
| 提交 | 日期 | AI 工具 / 模型 | 参与范围 | 人工复核 | 验证结果 |
|---|---|---|---|---|---|
EOF

git log "$REF" --reverse \
  --format='%h%x09%as%x09%(trailers:key=AI-Assisted-By,valueonly,separator=%x2C )%x09%(trailers:key=AI-Scope,valueonly,separator=%x3B )%x09%(trailers:key=Human-Review,valueonly,separator=%x3B )%x09%(trailers:key=Verification,valueonly,separator=%x3B )' |
awk -F '\t' '$3 != "" {
  for (i = 1; i <= 6; i++) {
    gsub(/\|/, "\\|", $i)
    gsub(/\r|\n/, " ", $i)
  }
  printf "| `%s` | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5, $6
}'
