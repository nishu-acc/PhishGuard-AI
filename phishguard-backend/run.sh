#!/bin/bash
# PhishGuard AI — One-Command Startup

echo "Checking for trained models..."
if [ ! -f "models/xgboost.joblib" ]; then
  echo "Downloading datasets (first run only)..."
  python data/download_datasets.py
  echo "Training ML models (approx 5-10 minutes)..."
  python train/train_sklearn.py
fi

echo "Starting Flask API on port 5000..."
python app.py &

echo "Starting React frontend on port 5173..."
cd ../phishguard-frontend && npm run dev &

echo "PhishGuard AI is running!"
echo "  Frontend : http://localhost:5173"
echo "  API      : http://localhost:5000"
echo "  Health   : http://localhost:5000/api/health"

wait
