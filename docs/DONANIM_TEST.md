# Donanım testi — adım adım

Her adımı sırayla yapın; bir adım geçmeden sonrakine geçmeyin. Toplam süre: ~1–1,5 saat.

## 0. Kablolamayı kontrol (güç kapalı)

| Pi 5 | Seviye dönüştürücü | MCP2515 (A) |
|---|---|---|
| 3V3 (pin 1) | LV | — |
| 5V (pin 2) | HV | VCC |
| GND (pin 6) | GND (iki taraf) | GND |
| GPIO11 SCLK (pin 23) | L1 → H1 | SCK |
| GPIO10 MOSI (pin 19) | L2 → H2 | SI |
| GPIO9 MISO (pin 21) | L3 ← H3 | SO |
| GPIO8 CE0 (pin 24) | L4 → H4 | CS |
| GPIO25 (pin 22) | 1,5 kΩ / 2,7 kΩ bölücü | INT |

Bölücü: `INT ── 1,5 kΩ ──●── 2,7 kΩ ── GND`, orta nokta (●) Pi GPIO25'e (≈3,2 V).

ESP32 tarafı aynı mantık: SCK=GPIO18, MOSI=GPIO23, MISO=GPIO19, CS=GPIO5, INT=GPIO21 (bölücüyle),
LV=ESP32 3V3, HV ve MCP2515 VCC=ESP32 VIN (USB 5V), GND ortak.

CAN: A.CANH ↔ B.CANH, A.CANL ↔ B.CANL. **İki uç sonlandırılmalı:** J1 yuvasına jumper başlığı (120 Ω) ya da jumper yoksa vida klemensinde CANH–CANL arasına direnç (bu kurulumda 1,5 kΩ). Sarı plastik yuva tek başına jumper değildir.
Pi ve ESP32 GND'leri ortak olmalı (ESP32'yi Pi'nin USB'sinden beslemek bunu sağlar).

## 1. Pi: sürücü yükleniyor mu?

```bash
bash scripts/setup_pi.sh && sudo reboot
dmesg | grep -i mcp251
```
Beklenen: `mcp251x spi0.0 can0: MCP2515 successfully initialized.`
Görmüyorsanız: SPI kabloları, seviye dönüştürücü LV/HV beslemesi, modül VCC'si, `config.txt` satırı.

## 2. Pi: arayüzü aç ve tek başına test et (loopback)

Loopback, CAN hattına çıkmadan SPI ↔ MCP2515 yolunu test eder.
```bash
sudo ip link set can0 down
sudo ip link set can0 up type can bitrate 500000 loopback on
candump can0 &
cansend can0 123#DEADBEEF        # candump'ta "can0 123 [4] DE AD BE EF" görünmeli
kill %1
sudo ip link set can0 down
bash scripts/can_up.sh can0      # loopback kapalı, normal mod
```
Kare görünmüyorsa: INT bağlantısı (bölücü) veya `interrupt=25` ayarı.

## 3. ESP32: firmware

1. Arduino IDE → Kart Yöneticisi → "esp32" (Espressif) kur, kart: **ESP32 Dev Module**.
2. Kütüphane Yöneticisi → **autowp-mcp2515** kur.
3. `firmware/esp32_ecu/esp32_ecu.ino` dosyasını yükle, Seri Monitör 115200 baud.
4. Beklenen: `CAN IDS ESP32 ECU hazir.` — `HATA: setBitrate basarisiz` görürseniz SPI kablolama / VCC.

## 4. İki düğüm haberleşiyor mu?

Pi'de `can0` açıkken (adım 2'nin son satırı):
```bash
candump can0 | head -20          # 0C0, 1A0, 2B0, 3C0, 4D0, 5E0 ID'leri akmalı
canbusload can0@500000 -r        # yaklaşık 205 kare/sn, düşük yük
ip -details -statistics link show can0   # state ERROR-ACTIVE olmalı
```
ESP32 seri monitöründe her 5 sn'de bir `hata=` sayısı artmamalı.

## 5. Saldırı modları

Seri monitörde `d` gönderin → `candump can0` çıktısında `000` ID'li sel görünmeli. Sonra `f`, `s`, `r`, `n`.

## 6. Canlı IDS + dashboard

```bash
uvicorn dashboard.server:app --host 0.0.0.0 --port 8000        # terminal 1
python -m ids.realtime --interface socketcan --channel can0     # terminal 2
```
Tarayıcı: `http://<pi-ip>:8000`. ESP32'den sırayla `d`, `n`, `f`, `n`, `s`, `n` gönderin; her saldırıda
dashboard kırmızıya dönmeli, `n` ile normale dönmeli.

## 7. (Rapor için) Gerçek donanım verisi

```bash
python -m ids.record --channel can0 --label normal --seconds 120 --out data/hw_normal.csv   # ESP32: n
python -m ids.record --channel can0 --label dos    --seconds 30  --out data/hw_dos.csv      # ESP32: d
python -m ids.record --channel can0 --label fuzzy  --seconds 30  --out data/hw_fuzzy.csv    # ESP32: f
python -m ids.record --channel can0 --label spoof  --seconds 30  --out data/hw_spoof.csv    # ESP32: s
python -m ids.record --channel can0 --label replay --seconds 30  --out data/hw_replay.csv   # ESP32: r
python -m ids.evaluate data/hw_*.csv          # simülasyonla eğitilmiş modelin gerçek donanımdaki başarımı
```
Normal kayıtta yanlış alarm yüksek çıkarsa (gerçek zamanlama simülasyondan farklıdır), modeli donanım
verisiyle de eğitin:
```bash
python -m ids.train --train data/train.csv,data/hw_normal.csv,data/hw_dos.csv,data/hw_fuzzy.csv,data/hw_spoof.csv
```
(replay'i eğitime koymayın; "görülmemiş saldırı" testi olarak kalsın.)

## Sorun giderme

| Belirti | Olası neden |
|---|---|
| `dmesg`'de MCP2515 yok / init hatası | SPI kablosu, seviye dönüştürücü beslemesi (LV/HV), modül VCC, CS pini |
| Loopback'te kare yok | INT hattı/bölücü, `interrupt=25` ayarı |
| ESP32 `hata` sayısı sürekli artıyor | Karşı düğüm ACK vermiyor: Pi'de can0 kapalı, CANH/CANL ters, bitrate veya kristal uyumsuz |
| Pi `ERROR-PASSIVE` / `BUS-OFF` | Sonlandırma (120 Ω jumper), CANH/CANL ters, kristal ayarı (8 MHz ↔ 16 MHz) |
| Kareler bozuk / rastgele hatalar | SPI hızı yüksek: `spimaxfrequency=1000000` (Pi) ve `MCP2515(5, 1000000)` (ESP32) olduğundan emin olun |
| DoS sırasında `ip -s link`'te `overrun`/`dropped` | 1 MHz SPI ile MCP2515 yüksek hızda kare kaçırabilir; beklenen bir durum, IDS yine yüksek trafiği görür |
| Modülde 16 MHz kristal var | Pi: `OSC=16000000 bash scripts/setup_pi.sh`; ESP32: `MCP_16MHZ` |

## Bağlantı şemaları

- Devre şeması: [img/baglanti_semasi.png](img/baglanti_semasi.png)
- 830 pinlik breadboard yerleşimi: [img/breadboard.png](img/breadboard.png). ESP32 düğümü 1–30. sütunlarda,
  Pi düğümü 31–63. sütunlarda. Cihazlar breadboard dışında, erkek-dişi jumper'larla bağlı. Raylar ortadan
  bölünmüşse Pi pin 4 → + sütun 1 ve pin 9 → − sütun 2 kablolarını da ekleyin.
- Seviye dönüştürücü yerine SO ve INT hatlarında 1,5 kΩ / 2,7 kΩ gerilim bölücü kullanılır (5 V → ≈3,2 V).
  SCK, SI ve CS hatları 3,3 V ile doğrudan bağlıdır.

## MCP2515 tanı çizimi

`firmware/esp32_tani/esp32_tani.ino` modülü asıl firmware ile aynı ayarlarla başlatır, ardından yazmaçları SPI
üzerinden geri okur (Seri Monitör 115200 baud):

| Değer | Anlamı |
|---|---|
| `CNF1=0x00 CNF2=0x90 CNF3=0x82` → `AYAR DOGRU` | SPI çalışıyor, 8 MHz / 500 kbps ayarı çipe yazıldı |
| Hepsi `0x00`, `setBitrate sonucu=1` | ESP32 modülden veri okuyamıyor: VCC/GND, CS, SCK veya SO bölücü hattı kopuk |
| `TEC` 128'e çıkar, `EFLG` içinde `0x10` (TXEP) | Kare gönderiliyor ama karşı düğüm ACK vermiyor |
| `TEC=0`, `EFLG=0x0B` (RXEP+RXWAR+EWARN) | Düğüm hatta sürekli bozuk bit görüyor, gönderemiyor |

## Çözülen sorun (18.12.2026)

**Sonuç: çözüldü.** İki neden vardı:

1. **Sonlandırma yoktu.** J1 yuvalarına jumper başlığı takılı değildi; yansımalar yüzünden iki düğüm de alma hatası görüyordu (EFLG 0x0B, Pi ERROR-PASSIVE). Her modülün vida klemensine CANH–CANL arası 1,5 kΩ takılınca Pi ERROR-ACTIVE oldu.
2. **ESP32 firmware açılışta kilitleniyordu** (`rst:0x10 RTCWDT_RTC_RESET` döngüsü). MCP2515 nesnesi artık `setup()` içinde, `SPI.begin()` sonrası oluşturuluyor; açılışta `[1]`–`[4]` adım satırları basılıyor.

Düzeltmeden sonra: ESP32 5 sn'de ~1025 kare gönderiyor (`hata` sabit), `candump can0` 0C0/1A0/2B0/3C0/4D0/5E0 gösteriyor, IDS gerçek `can0` üzerinde 205 kare/sn normal trafikte 0 yanlış alarm veriyor ve dört saldırıyı yakalıyor.

İlk ölçümler (sorun sürerken):

| Kontrol | Sonuç |
|---|---|
| Pi sürücüsü (`dmesg`) | `MCP2515 successfully initialized` ✔ |
| Pi arayüzü (`can_up.sh can0`) | UP, ama kısa sürede `ERROR-PASSIVE`, RX hataları |
| ESP32 firmware | `hazir` ✔, ama `gonderilen=1-2`'de takılı, `hata` her 5 sn'de ~1025 artıyor |
| Kristal (iki modül) | 8 MHz, yazılım ayarıyla aynı ✔ |
| Sonlandırma | ✘ J1 jumper başlığı yoktu (sonradan bulundu) |
| Breadboard'u atlayıp modülleri doğrudan bağlama | sorun devam etti |
| Modül beslemesi | iki modül de 5 V (Pi pin 2/4), güç LED'leri yanıyor ✔ |
| ESP32 tanı çizimi | `AYAR DOGRU` (bitrate yazmaçları doğru), `TEC=0`, `EFLG=0x0B` |

Yorum: TEC sıfır, ama iki düğüm de **alma hatası** görüyordu (ESP32 RXEP, Pi ERROR-PASSIVE). Bu, ACK eksikliğinden çok
hattın sürekli bozuk göründüğüne işaret ediyordu; nedeni sonlandırılmamış hattaki yansımalardı.
