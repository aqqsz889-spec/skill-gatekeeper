#!/usr/bin/env bash
set -euo pipefail

export PYTHONUTF8=1
export PYTHONIOENCODING=utf-8

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALLER="${SCRIPT_DIR}/tools/install.py"

# If double-clicked from a Linux desktop file manager (no TTY), re-launch inside a terminal emulator.
if [[ $# -eq 0 && ! -t 0 && ! -t 1 && -z "${SGK_IN_TERMINAL:-}" ]]; then
  export SGK_IN_TERMINAL=1
  SELF_SCRIPT="${SCRIPT_DIR}/Install-Skill-Gatekeeper.sh"
  for term in x-terminal-emulator gnome-terminal konsole xfce4-terminal mate-terminal kitty alacritty xterm; do
    if command -v "${term}" >/dev/null 2>&1; then
      case "${term}" in
        gnome-terminal) exec "${term}" -- bash "${SELF_SCRIPT}" ;;
        xfce4-terminal|mate-terminal) exec "${term}" -x bash "${SELF_SCRIPT}" ;;
        *) exec "${term}" -e bash "${SELF_SCRIPT}" ;;
      esac
    fi
  done
fi

if [[ ! -f "${INSTALLER}" ]]; then
  echo "[ERROR] Could not find ${INSTALLER}. Please extract the full archive first."
  [[ -t 0 ]] && read -r -p "Press Enter to close..."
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
  echo "Install Python 3 with your package manager (e.g. sudo apt install python3)"
  echo "then run this launcher again."
  echo ""
  [[ -t 0 ]] && read -r -p "Press Enter to close..."
  exit 1
fi

if [[ $# -eq 0 ]]; then
  set +e
  "${PY_BIN}" "${INSTALLER}" --interactive
  RC=$?
  set -e
  echo ""
  [[ -t 0 ]] && read -r -p "Press Enter to close..."
  exit "${RC}"
else
  exec "${PY_BIN}" "${INSTALLER}" "$@"
fi
