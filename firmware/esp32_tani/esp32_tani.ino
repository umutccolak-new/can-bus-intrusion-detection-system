/*
 * MCP2515 tanı çizimi (ESP32) - lehim gerektirmez.
 * Asıl firmware ile aynı ayarlarla modülü başlatır, sonra yazmaçları SPI'dan geri okur.
 * Beklenen (8 MHz kristal, 500 kbps): CNF1=0x00 CNF2=0x90 CNF3=0x82
 * Seri Monitör: 115200 baud. Kablolama asıl projeyle aynı (CS=5, SCK=18, MISO=19, MOSI=23).
 */
#include <SPI.h>
#include <mcp2515.h>

const uint8_t PIN_CS = 5;
MCP2515 mcp2515(PIN_CS, 1000000);

uint8_t oku(uint8_t adres) {
  SPI.beginTransaction(SPISettings(1000000, MSBFIRST, SPI_MODE0));
  digitalWrite(PIN_CS, LOW);
  SPI.transfer(0x03);       // READ komutu
  SPI.transfer(adres);
  uint8_t v = SPI.transfer(0x00);
  digitalWrite(PIN_CS, HIGH);
  SPI.endTransaction();
  return v;
}

void yazdir() {
  uint8_t c1 = oku(0x2A), c2 = oku(0x29), c3 = oku(0x28);
  uint8_t stat = oku(0x0E), tec = oku(0x1C), rec = oku(0x1D), eflg = oku(0x2D);
  Serial.printf("CNF1=0x%02X CNF2=0x%02X CNF3=0x%02X  mod=%u  TEC=%u REC=%u EFLG=0x%02X  %s\n",
                c1, c2, c3, stat >> 5, tec, rec, eflg,
                (c1 == 0x00 && c2 == 0x90 && c3 == 0x82) ? "AYAR DOGRU" : "AYAR YANLIS");
}

void setup() {
  Serial.begin(115200);
  delay(500);
  mcp2515.reset();
  MCP2515::ERROR e = mcp2515.setBitrate(CAN_500KBPS, MCP_8MHZ);
  mcp2515.setNormalMode();
  Serial.printf("\nsetBitrate sonucu=%d (0 = basarili)\n", (int)e);

  // Hatta bir test karesi gönder, ACK gelip gelmediğini TEC/EFLG ile izle
  struct can_frame f;
  f.can_id = 0x123;
  f.can_dlc = 2;
  f.data[0] = 0xAB;
  f.data[1] = 0xCD;
  MCP2515::ERROR s = mcp2515.sendMessage(&f);
  Serial.printf("test karesi sendMessage=%d\n", (int)s);
}

void loop() {
  yazdir();
  delay(2000);
}
