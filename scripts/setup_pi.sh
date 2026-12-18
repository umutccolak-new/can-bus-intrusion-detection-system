#!/usr/bin/env bash
# Raspberry Pi 5 kurulumu: SPI + MCP2515 overlay, can-utils, Python ortamı.
# Kullanım: bash scripts/setup_pi.sh   (sonra yeniden başlatın)
set -euo pipefail

CFG=/boot/firmware/config.txt
OSC=${OSC:-8000000}   # MCP2515 kristali: 8 MHz -> 8000000, 16 MHz -> 16000000
INT_GPIO=${INT_GPIO:-25}
SPI_HZ=${SPI_HZ:-1000000}  # seviye dönüştürücü yüzünden düşük SPI hızı (BSS138 ~1 MHz)

sudo apt-get update
sudo apt-get install -y can-utils python3-venv python3-dev

if ! grep -q "^dtparam=spi=on" "$CFG"; then
  echo "dtparam=spi=on" | sudo tee -a "$CFG"
fi
if ! grep -q "mcp2515-can0" "$CFG"; then
  echo "dtoverlay=mcp2515-can0,oscillator=${OSC},interrupt=${INT_GPIO},spimaxfrequency=${SPI_HZ}" | sudo tee -a "$CFG"
fi

cd "$(dirname "$0")/.."
python3 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

echo
echo "Tamam. Simdi 'sudo reboot' yapin. Acildiktan sonra:"
echo "  bash scripts/can_up.sh can0     # gercek CAN"
echo "  bash scripts/can_up.sh vcan0    # sanal CAN"
