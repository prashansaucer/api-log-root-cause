# API Root Cause & Log Analyzer

A debugging tool built with FastAPI and HTML/JS for live API health/latency checks and server log root-cause analysis.

## Features
- Live API URL Checker (/api/check-url)
- Server Log Analyzer (/api/analyze-sample, /api/analyze-file)

## Run Locally
1. pip install -r requirements.txt
2. uvicorn app.main:app --reload
3. Open http://127.0.0.1:8000
