#!/usr/bin/env bash
set -euo pipefail

export PYTHONUTF8=1
export PYTHONIOENCODING=utf-8

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALLER="${SCRIPT_DIR}/tools/install.py"

if [[ ! -f "${INSTALLER}" ]]; then
  echo "[ERROR] Could not find ${INSTALLER}. Please extract the full archive first."
  read -r -p "Press Enter to close..."
  exit 1
fi

PY_BIN=""
for cand in python3 python; do
  if command -v "${cand}" >/dev/null 2>&1; then
    if "${cand}" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)" >/dev/null 2>&1; then
      PY_BIN="${cand}"
      break
    fi
  fi
done

if [[ -z "${PY_BIN}" ]]; then
  echo "============================================================"
  echo "  Python 3.8+ is required to run skill-gatekeeper"
  echo "============================================================"
  echo ""
  echo "Install Python 3 on macOS via Homebrew (brew install python)"
  echo "or from https://www.python.org/downloads/ , then double-click again."
  echo ""
  read -r -p "Press Enter to close..."
  exit 1
fi

if [[ $# -eq 0 ]]; then
  set +e
  "${PY_BIN}" "${INSTALLER}" --interactive
  RC=$?
  set -e
  echo ""
  read -r -p "Press Enter to close..."
  exit "${RC}"
else
  exec "${PY_BIN}" "${INSTALLER}" "$@"
fi
