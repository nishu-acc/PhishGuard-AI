"""config.py — PhishGuard Backend Configuration"""
import os
from dotenv import load_dotenv

load_dotenv()

SUPABASE_URL = os.getenv("SUPABASE_URL", "")
SUPABASE_KEY = os.getenv("SUPABASE_KEY", "")
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
FLASK_PORT = int(os.getenv("FLASK_PORT", 5000))
MODEL_PATH = os.getenv("MODEL_PATH", "models/")
TRANSFORMER_MODEL = os.getenv("TRANSFORMER_MODEL", "distilbert-base-uncased")
USE_TRANSFORMER = os.getenv("USE_TRANSFORMER", "true").lower() == "true"
