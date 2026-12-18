#!/usr/bin/env bash
# Raspberry Pi üzerinde SANAL CAN (vcan0) ile tam sistem:
#   simülatör (normal ECU trafiği) -> vcan0 -> IDS (+ dashboard'dan seçilen saldırıları enjekte eder) -> dashboard
# Gerçek MCP2515 donanımı gerekmez; Linux SocketCAN yığını gerçek CAN ile aynıdır.
# Tarayıcı: http://<pi-ip>:8000  (internete açmak için ayrı terminalde: cloudflared tunnel --url http://localhost:8000)
set -euo pipefail
cd "$(dirname "$0")/.."
[ -d .venv ] && . .venv/bin/activate
if [ -f .env ]; then set -a; . ./.env; set +a; fi
bash scripts/can_up.sh vcan0 >/dev/null

uvicorn dashboard.server:app --host 0.0.0.0 --port 8000 --log-level warning &
DASH=$!
python -m ids.sim live --channel vcan0 --normal-only >/dev/null &
SIM=$!
trap 'kill $DASH $SIM 2>/dev/null' EXIT
sleep 2
echo "Dashboard: http://$(hostname -I | awk '{print $1}'):8000  (Ctrl+C ile durdur)"
python -m ids.realtime --interface socketcan --channel vcan0 --inject "$@"
