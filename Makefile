.PHONY: install start backend frontend scan clean help

VENV = .venv
PYTHON = $(VENV)/bin/python
PIP = $(VENV)/bin/pip

help:
	@echo ""
	@echo "  PyGoat Vulnerability Platform"
	@echo "  ─────────────────────────────"
	@echo "  make install    Install all dependencies"
	@echo "  make start      Start backend + frontend"
	@echo "  make backend    Start backend API only (port 8001)"
	@echo "  make frontend   Start frontend server only (port 8080)"
	@echo "  make scan       Run all security scanners"
	@echo "  make clean      Remove database and reports"
	@echo ""

install:
	python3 -m venv $(VENV)
	$(PIP) install -q --upgrade pip
	$(PIP) install -r backend/requirements.txt
	$(PIP) install pip-audit safety 2>/dev/null || true
	@echo "✓ Installation complete"

start:
	@bash scripts/start_platform.sh

backend:
	@source $(VENV)/bin/activate 2>/dev/null || true; \
	python -m uvicorn backend.app:app --host 0.0.0.0 --port 8001 --reload

frontend:
	@cd frontend && python3 -m http.server 8080 --bind 0.0.0.0

scan:
	@bash scripts/scan_all.sh

clean:
	rm -f pygoat_vuln.db
	find reports/ -name "*.json" -delete 2>/dev/null || true
	@echo "✓ Database and reports cleared"
