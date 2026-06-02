import os
import sys
import logging
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
import time

# Fix imports when running as script
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.database import init_db
from backend.routes.vulnerabilities import router as vuln_router
from backend.routes.scanners import router as scanner_router
from backend.routes.sbom import router as sbom_router
from backend.routes.remediation import router as remediation_router
from backend.routes.features import router as features_router
from backend.routes.analytics import router as analytics_router

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="SecureVision Vulnerability Platform",
    description="Professional DevSecOps Vulnerability Management Platform",
    version="3.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

# CORS - allow all origins for LAN access
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def log_requests(request: Request, call_next):
    start = time.time()
    response = await call_next(request)
    duration = time.time() - start
    logger.info(f"{request.method} {request.url.path} → {response.status_code} ({duration:.3f}s)")
    return response


# Mount frontend static files
FRONTEND_DIR = os.path.join(os.path.dirname(__file__), "..", "frontend")
STATIC_DIR = os.path.join(FRONTEND_DIR, "static")

if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "SecureVision Vulnerability Platform",
        "version": "3.0.0",
    }


@app.get("/validate-path")
def validate_path(path: str = ""):
    """
    Lightweight directory probe — does NOT run any scanner.
    Used by the frontend Validate button so it can confirm the
    target path exists without triggering a scan.
    """
    if not path:
        return {"valid": False, "message": "No path provided"}

    abs_path = os.path.abspath(os.path.expanduser(path.strip()))

    if not os.path.isdir(abs_path):
        return {"valid": False, "message": f"Directory not found: {abs_path}"}

    # Look for requirements file
    candidates = [
        os.path.join(abs_path, "requirements.txt"),
        os.path.join(abs_path, "requirements", "base.txt"),
        os.path.join(abs_path, "requirements", "common.txt"),
    ]
    req_file = next((r for r in candidates if os.path.isfile(r)), None)

    # Count Python files as a sanity check
    py_files = sum(1 for _, _, files in os.walk(abs_path)
                   for f in files if f.endswith(".py"))

    return {
        "valid":            True,
        "path":             abs_path,
        "requirements_file": req_file,
        "python_files":     py_files,
        "message":          "Directory is valid",
    }


@app.get("/")
def root():
    index_path = os.path.join(FRONTEND_DIR, "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    return JSONResponse({"message": "SecureVision Vulnerability Platform API", "docs": "/api/docs"})


# Register routers
app.include_router(vuln_router, tags=["Vulnerabilities"])
app.include_router(scanner_router, tags=["Scanners"])
app.include_router(sbom_router, tags=["SBOM"])
app.include_router(remediation_router, tags=["Remediation"])
app.include_router(features_router, tags=["Features"])
app.include_router(analytics_router, tags=["Analytics"])


@app.on_event("startup")
def startup():
    init_db()
    logger.info("Database initialized")
    logger.info("SecureVision Vulnerability Platform v3.0 started on http://0.0.0.0:8001")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "backend.app:app",
        host="0.0.0.0",
        port=8001,
        reload=False,
        log_level="info",
    )
