# PhishGuard AI Backend — Setup Guide

## Prerequisites
- Python 3.10+
- pip

## Installation

```bash
# 1. Create and activate virtual environment
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate    # macOS/Linux

# 2. Install all dependencies
pip install -r requirements.txt

# 3. Download spaCy language model
python -m spacy download en_core_web_sm

# 4. Configure environment variables
copy .env.example .env
# Edit .env and fill in: SUPABASE_URL, SUPABASE_KEY, GROQ_API_KEY

# 5. Download training datasets (requires internet)
python data/download_datasets.py

# 6. Train ML models (takes 5-15 minutes depending on hardware)
python train/train_sklearn.py

# 7. Start the Flask API server
python app.py
```

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | /api/health | Health check + model status |
| POST | /api/analyze/email | Analyze email/message text |
| POST | /api/analyze/url | Analyze a URL/domain |
| POST | /api/analyze/headers | Analyze raw email headers |
| POST | /api/analyze/full | Full composite analysis |
| GET | /api/history | Retrieve scan history |
| GET | /api/stats | Aggregate statistics |

## Example Requests

```bash
# Email analysis
curl -X POST http://localhost:5000/api/analyze/email \
  -H "Content-Type: application/json" \
  -d '{"text": "Your account has been suspended. Click here immediately.", "subject": "Urgent Notice"}'

# URL analysis
curl -X POST http://localhost:5000/api/analyze/url \
  -H "Content-Type: application/json" \
  -d '{"url": "http://paypa1-security-verify.com/account"}'
```

## Supabase Setup
Run the SQL in `SUPABASE_SCHEMA.md` in your Supabase SQL Editor before starting the server.

## Notes
- If ML models are not trained yet, the API will still work using rule-based local analysis.
- `USE_TRANSFORMER=false` in `.env` disables DistilBERT (faster startup, less memory).
- The frontend (phishguard-frontend) calls Groq API directly and does not require this backend.
  This backend provides an enhanced ML-powered alternative for production use.
