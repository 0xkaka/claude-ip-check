#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}" == "--full" ]]; then
  shift
  if command -v python3 >/dev/null 2>&1; then
    exec python3 <(curl -fsSL "https://raw.githubusercontent.com/0xkaka/claude-ip-check/main/claude_ip_check.py") "$@"
  else
    echo "需要 python3 运行 --full 深度本地校验；改用轻量 32 源检测..."
  fi
fi

TARGET="${1:-}"
if [[ -n "$TARGET" ]]; then
  exec curl -sL "https://vpsding.com/check/${TARGET}"
else
  exec curl -sL "https://vpsding.com/check"
fi
