from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app.parser import analyze_logs
from app.sample_logs import SAMPLE_API_LOG
from app.url_checker import UnsafeURLError, check_live_url

BASE_DIR = Path(__file__).resolve().parent.parent
INDEX_HTML_PATH = BASE_DIR / "static" / "index.html"

app = FastAPI(title="API Log Root Cause Analyzer")


class CheckURLRequest(BaseModel):
    """Request payload for probing a live HTTP/HTTPS endpoint."""

    url: str
    method: str = "GET"
    timeout_sec: float = Field(default=8.0, ge=1.0, le=15.0)


@app.get("/", include_in_schema=False)
def serve_index() -> FileResponse:
    """Serve the public dark-mode analyzer UI."""
    return FileResponse(INDEX_HTML_PATH)


@app.post("/api/analyze-sample")
def analyze_sample() -> dict:
    """Run log analysis against the built-in sample crash log."""
    return analyze_logs(SAMPLE_API_LOG)


@app.post("/api/analyze-file")
async def analyze_file(file: UploadFile = File(...)) -> dict:
    """Read an uploaded log file into memory and return root-cause analysis without saving to disk."""
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded log file is empty.")

    raw_text = raw_bytes.decode("utf-8", errors="replace")
    if not raw_text.strip():
        raise HTTPException(status_code=400, detail="Uploaded log file contains no readable log lines.")

    return analyze_logs(raw_text)


@app.post("/api/check-url")
def check_url(payload: CheckURLRequest) -> dict:
    """Probe a validated public HTTP/HTTPS API endpoint and return latency, status, and root-cause diagnosis."""
    try:
        return check_live_url(
            raw_url=payload.url,
            method=payload.method,
            timeout_sec=payload.timeout_sec,
        )
    except UnsafeURLError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
