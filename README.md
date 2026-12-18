# CAN Bus Saldırı Tespit Sistemi (IDS) — Raspberry Pi 5 + ESP32 + MCP2515

Araç içi CAN ağı için gerçek zamanlı, internetten izlenip yönetilebilen bir saldırı tespit sistemi (IoT).
Raspberry Pi 5 CAN hattını dinler, her 0,2 saniyelik pencerede özellik çıkarır ve **üç katmanlı** tespit yapar:

1. **Kural tabanlı bütünlük kontrolleri** — bilinmeyen CAN ID, sayaç (rolling counter) ihlali, checksum hatası
2. **Isolation Forest** (öğretmensiz) — yalnızca normal trafikle eğitilir; frekans/zamanlama anomalilerini yakalar
3. **Random Forest** (öğretmenli) — saldırı türünü sınıflandırır (DoS / fuzzing / spoofing)

Sonuçlar web dashboard'a (WebSocket ile canlı) ve isteğe bağlı olarak MQTT'ye gönderilir. Dashboard'dan IDS
**yönetilir**: algılama modu, anomali eşiği, duraklat/devam ve (simülasyonda) saldırı senaryosu seçilir; her
komutun IDS tarafından uygulandığı dashboard'da geri bildirimle görünür.

![Dashboard – DoS saldırısı tespit edildi](docs/img/dashboard_dos.png)

> **Gerçek donanım / simülasyon durumu.** Sistem gerçek donanımda uçtan uca çalışır: ESP32 → MCP2515 → CAN
> (500 kbps) → MCP2515 → Raspberry Pi 5 `can0` → IDS → dashboard. Gerçek hatta normal trafikte 561 pencerede 0
> yanlış alarm; DoS, fuzzing, spoof ve replay saldırıları tespit edildi (ayrıntı:
> [docs/DONANIM_TEST.md](docs/DONANIM_TEST.md)). Aynı kod donanımsız olarak yazılımsal simülatörle de çalışır;
> o durumda dashboard simülasyon verisini sarı bir bantla açıkça işaretler.

## Mimari

```
 Veri üretimi                 İletişim                    İşleme                       Sunum ve kontrol
┌───────────────────┐   ┌──────────────────────┐   ┌──────────────────────────┐   ┌─────────────────────────────┐
│ ESP32 + MCP2515   │   │ CAN veri yolu         │   │ Raspberry Pi 5           │   │ FastAPI dashboard            │
│  6 ECU mesajı +   │──▶│ 500 kbps (can0)       │──▶│ ids.realtime             │──▶│ HTTP POST /api/event         │
│  saldırı modları  │   │  ─ veya ─             │   │  pencere özellikleri     │   │ WebSocket /ws ─▶ tarayıcı    │
│ ─ veya ─          │   │ SocketCAN vcan0 /     │   │  kural + IF + RF karar   │◀──│ GET /api/config (her 1 sn)   │
│ ids.sim simülatör │   │ python-can virtual    │   │  olay günlüğü (JSONL)    │   │ POST /api/control (komut)    │
└───────────────────┘   └──────────────────────┘   └──────────────────────────┘   └──────────┬──────────────────┘
                                                                                            │ cloudflared HTTPS tüneli
                                                                                            ▼  (internet)
```

## Klasör yapısı

| Yol | İçerik |
|---|---|
| `ids/sim.py` | CAN trafik simülatörü (6 ECU), saldırı enjeksiyonu, etiketli veri seti üretimi, `AttackInjector` |
| `ids/features.py` | Pencere bazlı özellik çıkarımı (18 özellik) |
| `ids/detector.py` | Kural + Isolation Forest + Random Forest karar katmanı (ayarlanabilir eşik) |
| `ids/train.py` | Eğitim, değerlendirme, grafikler (`results/`) |
| `ids/realtime.py` | Gerçek zamanlı IDS (can0 / vcan0 / demo), dashboard'dan ayar çekme, yeniden bağlanma |
| `ids/record.py`, `ids/evaluate.py` | Gerçek donanımdan kayıt alma ve kayıtları değerlendirme |
| `dashboard/` | Web dashboard (FastAPI sunucu, kimlik doğrulama, kontrol API'si, tek sayfa arayüz) |
| `firmware/esp32_ecu/` | ESP32 Arduino kodu: ECU mesajları + seri komutla saldırı modları |
| `firmware/esp32_tani/` | MCP2515 tanı çizimi (bitrate yazmaçları, TEC/REC/EFLG) |
| `scripts/` | Pi kurulumu, CAN arayüzü açma, tek komutla demo, Pi'de vcan0 demosu |
| `tests/` | Otomatik testler (pytest) |
| `docs/` | Donanım testi, bağlantı şemaları, dashboard ekran görüntüleri |

## Bağımlılıklar

- Python 3.11+ (geliştirme ve testler 3.13 ile yapıldı; kod 3.11 sözdizimiyle yazıldı)
- `requirements.txt`: numpy, pandas, scikit-learn, joblib, matplotlib, python-can, fastapi,
  uvicorn[standard] (WebSocket desteği için gerekli), httpx, paho-mqtt, pytest
- Pi'de: `can-utils`, SPI etkin, `mcp2515-can0` overlay (`scripts/setup_pi.sh` kurar)
- Donanım: Raspberry Pi 5, ESP32 DevKit, 2 × MCP2515+TJA1050 modülü (HW-184, 8 MHz), 4 × 1,5 kΩ, 4 × 2,7 kΩ.
  Bağlantılar: [docs/img/baglanti_semasi.png](docs/img/baglanti_semasi.png),
  [docs/img/breadboard.png](docs/img/breadboard.png)

## Yapılandırma

Şifreler ve anahtarlar koda ya da depoya yazılmaz; ortam değişkenleriyle verilir.

```bash
cp .env.example .env      # değerleri değiştirin; .env .gitignore'dadır
```

| Değişken | Kullanan | Görevi |
|---|---|---|
| `DASH_USER`, `DASH_PASS` | dashboard | Sayfa ve API'yi görüntülemek için HTTP Basic giriş |
| `DASH_ADMIN_TOKEN` | dashboard | Kontrol komutları için ayrı yönetici anahtarı (`X-Admin-Token`) |
| `DASH_TOKEN` | dashboard + IDS | Cihazın olay gönderme / ayar çekme anahtarı (`X-Token`) |
| `MQTT_*` | ikisi de | İsteğe bağlı bulut MQTT broker (TLS destekli) |

Değişkenler tanımlı değilse dashboard yerel geliştirme için açık çalışır ve başlangıçta uyarı verir.
**İnternete açmadan önce dördünü de tanımlayın.**

## Hızlı başlangıç (donanımsız, 2 dakika)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env               # isteğe bağlı: giriş ve anahtarlar
bash scripts/run_demo.sh           # http://localhost:8000
```

Demo, dashboard'u açar ve simülatörü IDS ile aynı süreçte çalıştırır. Varsayılan senaryo "Otomatik döngü"dür
(12 sn normal, 8 sn saldırı: DoS → fuzzing → spoof). Kontrol panelinden belirli bir saldırı seçilebilir.

Model ve sonuçlar depoda hazırdır (`models/`, `results/`). Kurulu scikit-learn sürümü kayıtlı modeli açamazsa
IDS modeli otomatik olarak yeniden eğitir (sabit tohum, aynı sonuçlar; ~10 sn, Pi 5'te ~1 dk). Elle yeniden üretmek için:

```bash
python -m ids.sim generate --out data/train.csv --duration 900 --seed 1
python -m ids.sim generate --out data/test.csv  --duration 400 --seed 2 --with-replay
python -m ids.train                # models/ids_bundle.joblib + results/*.png, metrics.json
```

## Raspberry Pi 5 üzerinde

```bash
bash scripts/setup_pi.sh           # SPI + mcp2515 overlay + can-utils + venv  (sonra: sudo reboot)

# A) Sanal CAN ile tam sistem (donanımsız, dashboard'dan saldırı başlatılabilir)
bash scripts/run_pi_vcan.sh

# B) Gerçek CAN (ESP32 + MCP2515)
bash scripts/can_up.sh can0
set -a; . ./.env; set +a
uvicorn dashboard.server:app --host 0.0.0.0 --port 8000        # terminal 1
python -m ids.realtime --interface socketcan --channel can0     # terminal 2
```

Gerçek donanımda saldırılar ESP32'den başlatılır: Arduino Seri Monitörü (115200 baud) → `d` (DoS), `f` (fuzzing),
`s` (spoof), `r` (replay), `n` (normal). Ayrıntılar ve sorun giderme: [docs/DONANIM_TEST.md](docs/DONANIM_TEST.md).

### Dashboard'u internete açma

**Yol A — Cloudflare Tunnel (en hızlı, hesap gerekmez, HTTPS):**
```bash
curl -L https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm64 -o cloudflared
chmod +x cloudflared && ./cloudflared tunnel --url http://localhost:8000
# çıktıdaki https://....trycloudflare.com adresi dashboard'un internet adresidir
```

**Yol A2 — Pinggy SSH tüneli (kurulum gerektirmez; gösterimde bu kullanıldı):**
```bash
ssh -p 443 -R0:localhost:8000 a.pinggy.io
# çıktıdaki https://....pinggy-free.link adresi dashboard'un internet adresidir (ücretsiz sürüm 60 dk)
```
> Not: cloudflared bazı ağlarda bağlanmazsa `--protocol http2 --edge-ip-version 4` ekleyin. Yeni
> `trycloudflare.com` adresi ev modeminin DNS'inde çözülmezse Pinggy kullanın.

**Yol B — Bulut MQTT broker:** Pi olayları MQTT'ye (TLS) yayınlar, dashboard başka bir makinede abone olur.
```bash
python -m ids.realtime --channel can0 --dashboard "" --mqtt-host <broker> --mqtt-port 8883 --mqtt-tls \
    --mqtt-user <kullanici> --mqtt-pass <sifre>
MQTT_HOST=<broker> MQTT_PORT=8883 MQTT_TLS=1 MQTT_USER=<k> MQTT_PASS=<s> uvicorn dashboard.server:app --port 8000
```
(Yol B'de dashboard → IDS kontrol komutları kullanılamaz; kontrol için Yol A'yı kullanın.)

## Dashboard

| Bölüm | İçerik |
|---|---|
| Anlık durum | NORMAL / SALDIRI / DURAKLATILDI / VERİ YOK, saldırı türü, mod, simülasyonda enjekte edilen gerçek senaryo |
| Göstergeler | kare/sn, incelenen pencere, alarm sayısı ve oranı, çıkarım süresi |
| Kontrol paneli | algılama modu, Isolation Forest eşik kaydırma, duraklat/devam, istatistik sıfırlama, simülasyon senaryosu |
| Komut geçmişi | her komut "IDS bekleniyor…" → "uygulandı (x sn)"; IDS'in komutu gerçekten uyguladığının kanıtı |
| Grafikler | trafik yoğunluğu, IF anomali skoru ve (komutla değişen) eşik çizgisi |
| Son alarmlar, saldırı türleri | tablo ve dağılım |

### Kontrol akışı

1. Tarayıcı `POST /api/control` ile komut gönderir (`X-Admin-Token` gerekir). Sunucu değeri doğrular ve ayar sürümünü artırır.
2. IDS her saniye `GET /api/config` ile ayarı çeker ve uygular.
3. IDS her olayla uyguladığı `config_version`'ı bildirir. Sunucu ilgili komutu "uygulandı" olarak işaretler ve tarayıcılara yayınlar.

| Komut (`action`) | Değer | Etkisi |
|---|---|---|
| `set_mode` | `hybrid` \| `unsupervised` \| `rf` | Karar katmanı değişir |
| `set_sensitivity` | −0,10 … +0,10 | IF eşiği kayar; grafikteki eşik çizgisi hareket eder |
| `pause` / `resume` | — | Tespit durur, trafik sayılmaya devam eder |
| `sim_attack` | `auto` \| `normal` \| `dos` \| `fuzzy` \| `spoof` \| `replay` | Simülasyonda/vcan0'da saldırı enjekte edilir |
| `reset_stats` | — | Sayaçlar ve geçmiş sıfırlanır |

## Güvenlik ve kararlılık

- **Kimlik doğrulama:** sayfa ve API için HTTP Basic; kontrol için ayrı yönetici anahtarı; cihaz için ayrı token.
  Karşılaştırmalar `secrets.compare_digest` ile yapılır. İnternet erişimi cloudflared üzerinden HTTPS'tir.
- **Gizli bilgiler:** `.env` dosyası `.gitignore`'da; depoda yalnızca `.env.example` vardır.
- **Hatalı veri:** olaylar şemaya göre doğrulanır (sayısal/sonlu alanlar, aralıklar, zaman damgası, en fazla 16 KB);
  bozuk olay `422` ile reddedilir ve `rejected` sayacında görünür. Dedektör NaN/sonsuz değerlere karşı korunur.
- **Hatalı komut:** yalnızca beyaz listedeki komutlar ve değer aralıkları kabul edilir; diğerleri `422`.
- **Bağlantı kesintisi:** dashboard'a ulaşılamazsa IDS son ayarlarla çalışmaya ve olayları yerel günlüğe
  (`logs/events.jsonl`) yazmaya devam eder. CAN arayüzü düşerse IDS çökmeden yeniden bağlanır. Tarayıcı
  WebSocket koparsa 2 sn'de yeniden bağlanır. 3 sn'den uzun süre veri gelmezse dashboard "Veri gelmiyor"
  uyarısı gösterir ve durumu "VERİ YOK" yapar.
- **Enjektör yalnızca test içindir:** `--inject` yalnızca `--demo` / vcan0 ile kullanılmalıdır.

## Test yöntemi

```bash
python -m pytest -q        # 25 test, donanım gerektirmez (~3 sn)
```

| Test grubu | Neyi doğrular |
|---|---|
| Özellik/dedektör | boş pencere, normal pencere alarmsız, DoS/fuzzing/spoof alarmlı, NaN/sonsuz girişte çökmeme, eşik kaydırma |
| Dashboard API | şifresiz sayfa 401, tokensız olay 401, 7 farklı bozuk olay 422, yetkisiz komut 401, geçersiz komut 422 |
| Kontrol akışı | komut → IDS ayar çeker → uygulanan sürüm bildirilir → komut "uygulandı" |
| Enjektör | seçilen senaryoyu enjekte eder, "normal"e geçince durur |

Çevrimdışı model değerlendirmesi: `python -m ids.train` (aşağıdaki tablo). Gerçek donanım kaydı:
`python -m ids.record ...` + `python -m ids.evaluate data/hw_*.csv`.

## Simülasyon sonuçları

Eğitim: 900 sn (4.499 pencere, 41 saldırı dilimi: DoS, fuzzing, spoof).
Test: ayrı tohumla üretilmiş 400 sn (1.999 pencere, 19 saldırı dilimi). **Replay saldırısı eğitimde yok,
yalnızca testte** var; modellerin görmediği bir saldırıya genellemesi bu şekilde ölçülüyor.

| Yöntem | Precision | Recall | F1 | Yanlış alarm (FPR) | Ort. tespit gecikmesi |
|---|---|---|---|---|---|
| Kurallar | 1,000 | 0,995 | 0,998 | 0,0 % | 0,12 sn |
| Isolation Forest | 0,989 | 0,540 | 0,698 | 0,4 % | 0,78 sn |
| Kurallar + IF (öğretmensiz) | 0,994 | 0,995 | 0,995 | 0,4 % | 0,12 sn |
| Random Forest | 1,000 | 1,000 | 1,000 | 0,0 % | 0,12 sn |
| **Hibrit (hepsi)** | **0,994** | **1,000** | **0,997** | **0,4 %** | **0,12 sn** |

Türe göre yakalama oranı (recall): Isolation Forest DoS'ta %97,6, fuzzing'de %56, spoof'ta %27, replay'de %20.
Kurallar ve Random Forest tüm türlerde %99+.

**Önemli bulgular**
- **Isolation Forest tek başına yetersiz:** normal trafikte "bilinmeyen ID", "sayaç ihlali" ve "checksum hatası"
  özellikleri hep 0'dır. Isolation Forest sabit özellikleri bölemediği için bunları kullanamaz ve yalnızca
  frekans artışına bakar. Bu yüzden bütünlük kontrolleri ayrı bir kural katmanı olarak eklendi.
- **Random Forest bilinmeyen saldırıyı yanlış adlandırır:** replay pencerelerinin tamamını "spoof" olarak
  sınıflandırdı. Alarm verdi ama türü yanlış. Öğretmenli modeller yalnızca gördükleri sınıfları bilir.
- Gecikme pencere boyuyla (0,2 sn) sınırlıdır; ortalama ~0,12 sn.
- Pencere başına çıkarım süresi (geliştirme makinesi): özellik 0,25 ms + IF 9,8 ms + RF 4,9 ms.
  Pi 5 üzerindeki değer için `python -m ids.train` çıktısındaki `inference_benchmark_this_host` alanına bakın.
- Canlı sistemde, yalnızca Isolation Forest'ın verdiği alarmlar için **art arda 2 pencere** şartı vardır
  (zamanlama gürültüsünden kaynaklanan tekil yanlış alarmları bastırır). Tablodaki çevrimdışı sonuçlar bu
  filtre olmadan hesaplanmıştır.

**Sınırlılıklar:** Sonuçlar sentetik veriye dayanır; gerçek araç trafiği çok daha çeşitlidir (yüzlerce ID,
olay tetiklemeli mesajlar, değişken periyotlar). Saldırgan geçerli sayaç ve checksum üretirse kural katmanı
atlatılabilir. Gerçek donanım kayıtlarıyla doğrulama için `ids.record` + `ids.evaluate` kullanın.

Grafikler: `results/timeline.png` (trafik, IF skoru, hibrit alarm), `results/confusion_rf.png`.

## Özellikler (pencere başına)

`n_frames`, `n_unique_ids`, `id_entropy`, `frac_unknown`, `iat_mean/std/max/min` (kareler arası süre),
`byte_mean/std`, `counter_viol_frac`, `checksum_fail_frac`, ve her bilinen ID için kare sayısı (`cnt_0C0` ...).

## CAN mesaj tanımları (ESP32 ve simülatörde aynı)

| ID | İçerik | Periyot |
|---|---|---|
| 0x0C0 | motor devri | 10 ms |
| 0x1A0 | hız | 20 ms |
| 0x2B0 | direksiyon açısı | 50 ms |
| 0x3C0 | pedal | 50 ms |
| 0x4D0 | gövde durumu | 100 ms |
| 0x5E0 | sıcaklık | 200 ms |

Yük: `[değer_hi, değer_lo, sayaç(0-15), checksum = b0^b1^b2, id&0xFF, 0xA5, 0x00, 0-3]`

## Lisans ve katkı

Ders projesi. Grup üyeleri ve görev dağılımı proje raporunda yer alır.
