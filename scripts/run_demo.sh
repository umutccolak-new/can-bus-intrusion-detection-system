#!/usr/bin/env bash
# Donanımsız tam demo: dashboard + simülatörlü IDS (saldırılar dashboard'dan seçilebilir).
# Tarayıcı: http://localhost:8000
set -euo pipefail
cd "$(dirname "$0")/.."
[ -d .venv ] && . .venv/bin/activate
if [ -f .env ]; then set -a; . ./.env; set +a; fi   # DASH_USER / DASH_PASS / DASH_ADMIN_TOKEN / DASH_TOKEN
# model yoksa ya da bu scikit-learn sürümüyle açılamazsa ids.realtime otomatik yeniden eğitir
uvicorn dashboard.server:app --host 0.0.0.0 --port 8000 --log-level warning &
DASH=$!
trap 'kill $DASH 2>/dev/null' EXIT
sleep 2
echo "Dashboard: http://localhost:8000"
python -m ids.realtime --demo "$@"
