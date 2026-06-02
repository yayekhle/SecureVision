#!/usr/bin/env bash
# ═══════════════════════════════════════════════════
# PyGoat Vulnerability Platform — Scan Automation
# Usage: bash scan_all.sh /path/to/target-project
# ═══════════════════════════════════════════════════

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

log()     { echo -e "${BLUE}[INFO]${NC}  $*"; }
success() { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*"; }
section() { echo -e "\n${CYAN}${BOLD}══════ $* ══════${NC}"; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLATFORM_DIR="$(dirname "$SCRIPT_DIR")"
REPORTS_DIR="$PLATFORM_DIR/reports"
API_BASE="http://localhost:8001"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
ERRORS=0

# ── Resolve target project ─────────────────────────
TARGET_DIR="${1:-}"

if [ -z "$TARGET_DIR" ]; then
  echo -e "${RED}ERROR: No target project path given.${NC}"
  echo ""
  echo "Usage:"
  echo "  bash scan_all.sh /absolute/path/to/project"
  echo ""
  echo "Example — scan PyGoat:"
  echo "  git clone https://github.com/adeyosemanputra/pygoat ~/pygoat"
  echo "  bash scan_all.sh ~/pygoat"
  exit 1
fi

TARGET_DIR="$(cd "$TARGET_DIR" 2>/dev/null && pwd)" || {
  error "Directory not found: $1"
  exit 1
}

REQUIREMENTS=""
for candidate in \
  "$TARGET_DIR/requirements.txt" \
  "$TARGET_DIR/requirements/base.txt" \
  "$TARGET_DIR/requirements/common.txt"
do
  if [ -f "$candidate" ]; then
    REQUIREMENTS="$candidate"
    break
  fi
done

section "Target Validation"
success "Project path : $TARGET_DIR"
if [ -n "$REQUIREMENTS" ]; then
  PKGCOUNT=$(grep -c . "$REQUIREMENTS" 2>/dev/null || echo "?")
  success "Requirements : $REQUIREMENTS ($PKGCOUNT packages)"
else
  warn "No requirements.txt found — pip-audit and safety will be skipped"
fi

mkdir -p "$REPORTS_DIR"/{pip-audit,trivy,safety,sbom}

# ── Check API ──────────────────────────────────────
section "Platform API"
if curl -sf "$API_BASE/health" > /dev/null 2>&1; then
  success "API reachable at $API_BASE"
  API_AVAILABLE=true
else
  warn "API offline — scan results saved to disk only (start platform with: make start)"
  API_AVAILABLE=false
fi

ENCODED_PATH=$(python3 -c "import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1]))" "$TARGET_DIR")

# ── pip-audit ──────────────────────────────────────
section "pip-audit"
if [ -z "$REQUIREMENTS" ]; then
  warn "Skipping pip-audit — no requirements.txt"
elif command -v pip-audit &>/dev/null; then
  OUT="$REPORTS_DIR/pip-audit/pip_audit_${TIMESTAMP}.json"
  log "Scanning: $REQUIREMENTS"
  START=$(date +%s)

  pip-audit \
    --requirement "$REQUIREMENTS" \
    --format json \
    --output "$OUT" \
    --no-deps \
    2>/dev/null || true

  END=$(date +%s)

  if [ -f "$OUT" ] && [ -s "$OUT" ]; then
    VULNS=$(python3 -c "
import json, sys
try:
    d = json.load(open('$OUT'))
    deps = d if isinstance(d, list) else d.get('dependencies', [])
    print(sum(len(x.get('vulns', [])) for x in deps))
except Exception as e:
    print('?')
" 2>/dev/null)
    success "pip-audit: $VULNS vulnerabilities found ($((END-START))s)"

    if [ "$API_AVAILABLE" = true ]; then
      HTTP=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST "$API_BASE/scan/pip-audit?target_path=$ENCODED_PATH" 2>/dev/null || echo "000")
      [ "$HTTP" = "200" ] \
        && success "Results imported into platform" \
        || warn "Could not sync to platform (HTTP $HTTP)"
    fi
  else
    warn "pip-audit produced no output"
  fi
else
  error "pip-audit not installed — run: pip install pip-audit"
  ((ERRORS++)) || true
fi

# ── Safety ─────────────────────────────────────────
section "Safety"
if [ -z "$REQUIREMENTS" ]; then
  warn "Skipping safety — no requirements.txt"
elif command -v safety &>/dev/null; then
  OUT="$REPORTS_DIR/safety/safety_${TIMESTAMP}.json"
  log "Scanning: $REQUIREMENTS"
  START=$(date +%s)

  safety check \
    --file "$REQUIREMENTS" \
    --json \
    --output "$OUT" \
    2>/dev/null || true

  END=$(date +%s)

  if [ -f "$OUT" ] && [ -s "$OUT" ]; then
    success "Safety completed ($((END-START))s) → $OUT"

    if [ "$API_AVAILABLE" = true ]; then
      HTTP=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST "$API_BASE/scan/safety?target_path=$ENCODED_PATH" 2>/dev/null || echo "000")
      [ "$HTTP" = "200" ] \
        && success "Results imported into platform" \
        || warn "Could not sync to platform (HTTP $HTTP)"
    fi
  else
    warn "Safety produced no output (may need API key for full DB access)"
  fi
else
  error "safety not installed — run: pip install safety"
  ((ERRORS++)) || true
fi

# ── Trivy ──────────────────────────────────────────
section "Trivy"
if command -v trivy &>/dev/null; then
  OUT="$REPORTS_DIR/trivy/trivy_${TIMESTAMP}.json"
  log "Scanning filesystem: $TARGET_DIR"
  START=$(date +%s)

  trivy fs "$TARGET_DIR" \
    --format json \
    --output "$OUT" \
    --quiet 2>/dev/null || true

  END=$(date +%s)

  if [ -f "$OUT" ] && [ -s "$OUT" ]; then
    VULNS=$(python3 -c "
import json
try:
    d = json.load(open('$OUT'))
    print(sum(len(r.get('Vulnerabilities') or []) for r in d.get('Results', [])))
except:
    print('?')
" 2>/dev/null)
    success "Trivy: $VULNS vulnerabilities found ($((END-START))s)"

    if [ "$API_AVAILABLE" = true ]; then
      HTTP=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST "$API_BASE/scan/trivy?target_path=$ENCODED_PATH" 2>/dev/null || echo "000")
      [ "$HTTP" = "200" ] \
        && success "Results imported into platform" \
        || warn "Could not sync to platform (HTTP $HTTP)"
    fi
  else
    warn "Trivy produced no output"
  fi
else
  warn "Trivy not installed — see: https://trivy.dev/latest/getting-started/installation/"
fi

# ── Summary ────────────────────────────────────────
section "Summary"
echo ""
[ $ERRORS -eq 0 ] \
  && success "All available scanners completed successfully" \
  || warn "$ERRORS scanner(s) not installed — see errors above"

echo ""
log "Reports   : $REPORTS_DIR"
log "Target    : $TARGET_DIR"
log "Platform  : http://localhost:8080"
log "API docs  : $API_BASE/api/docs"
echo ""
echo -e "${CYAN}Next steps:${NC}"
echo "  1. Open http://localhost:8080"
echo "  2. Go to Vulnerabilities → see every CVE found in the project"
echo "  3. Go to Scanners → Scan Log for details"
