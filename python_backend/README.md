# PHISHNET AI — VS Code Setup & Architecture Guide

## Active Full-Stack Runtime (Node.js + Express + SQLite + TypeScript ML)
1. Install dependencies: `npm install`
2. Start development server on port 3000: `npm run dev`
3. Type-check and build production bundle: `npm run lint && npm run build`

## Optional Standalone Python FastAPI + Scikit-learn Reference Backend
If running the Python reference service separately in VS Code on Windows 10/11:
```bash
cd python_backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
