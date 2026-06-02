#!/usr/bin/env bash
# ═══════════════════════════════════════════════════
# PyGoat Vulnerability Platform — Start Script
# ═══════════════════════════════════════════════════

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'; BOLD='\033[1m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_ROOT"

echo -e "${CYAN}${BOLD}"
cat << 'EOF'
  ____        ____            _     __     __     _ _
 |  _ \ _   _/ ___| ___   __ _| |_   \ \   / /   _| |_ __ ___
 | |_) | | | | |  _ / _ \ / _` | __|   \ \ / / | | | | '_ ` _ \
 |  __/| |_| | |_| | (_) | (_| | |_     \ V /| |_| | | | | | | |
 |_|    \__, |\____|\___/ \__,_|\__|     \_/  \__,_|_|_| |_| |_|
        |___/
EOF
echo -e "${NC}"
echo -e "${GREEN}PyGoat Vulnerability Platform v2.0${NC}"
echo ""

# Check Python
if ! command -v python3 &>/dev/null; then
  echo -e "${RED}Error: python3 not found${NC}"; exit 1
fi

# Check/install requirements
VENV="$PROJECT_ROOT/.venv"
if [ ! -d "$VENV" ]; then
  echo -e "${YELLOW}Creating virtual environment...${NC}"
  python3 -m venv "$VENV"
fi

source "$VENV/bin/activate"
echo -e "${YELLOW}Installing Python dependencies...${NC}"
pip install -q -r backend/requirements.txt

# Get local IP
LOCAL_IP=$(ip route get 1.1.1.1 2>/dev/null | grep -oP 'src \K\S+' || hostname -I 2>/dev/null | awk '{print $1}' || echo "localhost")

echo ""
echo -e "${GREEN}Starting backend API on port 8001...${NC}"
python -m uvicorn backend.app:app --host 0.0.0.0 --port 8001 --workers 1 &
BACKEND_PID=$!

sleep 2

echo -e "${GREEN}Starting frontend server on port 8080...${NC}"
cd frontend && python3 -m http.server 8080 --bind 0.0.0.0 &
FRONTEND_PID=$!
cd "$PROJECT_ROOT"

sleep 1

echo ""
echo -e "${CYAN}${BOLD}══════════════════════════════════════${NC}"
echo -e "${GREEN}  Platform is running!${NC}"
echo ""
echo -e "  ${BOLD}Local:${NC}   http://localhost:8080"
echo -e "  ${BOLD}LAN:${NC}     http://${LOCAL_IP}:8080"
echo -e "  ${BOLD}API:${NC}     http://${LOCAL_IP}:8001"
echo -e "  ${BOLD}API Docs:${NC} http://${LOCAL_IP}:8001/api/docs"
echo ""
echo -e "${YELLOW}  Press Ctrl+C to stop${NC}"
echo -e "${CYAN}${BOLD}══════════════════════════════════════${NC}"

cleanup() {
  echo ""
  echo -e "${YELLOW}Shutting down...${NC}"
  kill $BACKEND_PID $FRONTEND_PID 2>/dev/null || true
  echo -e "${GREEN}Stopped.${NC}"
}

trap cleanup SIGINT SIGTERM
wait
