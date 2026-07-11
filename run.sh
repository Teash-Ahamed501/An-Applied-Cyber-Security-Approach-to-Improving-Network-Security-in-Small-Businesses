#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

echo "========================================"
echo " AI-Powered Intrusion Detection System"
echo "========================================"

python3 -m pip install -r requirements.txt

if [[ ! -f "models/model.pkl" ]]; then
  echo "ERROR: models/model.pkl not found."
  echo "Place your trained model in the models/ folder."
  exit 1
fi

python3 -c "from src.utils.bootstrap import bootstrap_artifacts; bootstrap_artifacts('models')"

echo "Starting IDS (continuous mode + dashboard)..."
python3 main.py --continuous --dashboard
