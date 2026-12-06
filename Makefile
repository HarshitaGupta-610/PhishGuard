.PHONY: setup train test backend frontend build
setup:      ## install backend + frontend dependencies
	cd backend && python -m venv .venv && .venv/bin/pip install -r requirements.txt
	cd frontend && npm install
train:      ## train the phishing classifier and write metrics
	cd backend && .venv/bin/python -m scripts.train_model
test:       ## backend + ML tests
	cd backend && .venv/bin/python -m pytest -q
backend:    ## API on :8000 (docs at /docs)
	cd backend && .venv/bin/uvicorn app.main:app --reload --port 8000
frontend:   ## dev UI on :5173 (proxies /api to :8000)
	cd frontend && npm run dev
build:      ## production frontend build (served by FastAPI from frontend/dist)
	cd frontend && npm run build
