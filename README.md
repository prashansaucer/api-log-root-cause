# API Root Cause & Log Analyzer

A debugging tool built with FastAPI and HTML/JS for live API health/latency checks and server log root-cause analysis with actionable fix steps.

Live App: https://api-log-root-cause.vercel.app
Repository: https://github.com/prashansaucer/api-log-root-cause

## Features

* Live API URL Checker (/api/check-url): Inspect live API endpoints for health, response behavior, and latency issues.
* Server Log Analyzer (/api/analyze-sample, /api/analyze-file): Analyze sample logs, pasted raw logs, or uploaded log files to identify root causes, failing lines, and log analysis charts/cards.
* Actionable Fix Guidance: View Technical Details, How to fix it, and Analyze Server Logs Instead workflows alongside Check API and Advanced Options.

## Project Structure

api-log-root-cause/
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── parser.py
│   ├── sample_logs.py
│   └── url_checker.py
├── static/
│   └── index.html
├── .gitignore
├── README.md
├── requirements.txt
└── vercel.json

## Run Locally

1. Install dependencies:
   pip install -r requirements.txt

2. Start the FastAPI server:
   uvicorn app.main:app --reload

3. Open in browser:
   http://127.0.0.1:8000

## Deployment

Configured for Vercel via vercel.json and pushed to the main branch (https://api-log-root-cause.vercel.app).
