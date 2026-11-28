# WiFi Recon (ESP) — Flipper Zero + ESP32

A Flipper rádiója **nem tud WiFi-t (és BLE-t) szkennelni** — a stock és a Momentum
firmware HAL-ja is csak peripheral/advertiser módot tesz elérhetővé. Ezért a tényleges
scant egy külső **ESP32** végzi, és UART-on átküldi a Flippernek, ami listázza.

## Részek

| Fájl | Hol fut | Mit csinál |
|------|---------|-----------|
| `wifi_recon.fap` / `wifi_recon.c` | Flipper Zero | UART-ot olvas, parse-ol, RSSI szerint listáz, detail nézet |
| `wifi_recon_flipper.ino` | ESP32 (`esp/wifi_recon_flipper/`) | `WiFi.scanNetworks()` ciklus, eredmény UART-ra |

## Bekötés

```
ESP32 GPIO17 (TX2) ──►  Flipper pin 14 (RX)
ESP32 GPIO16 (RX2) ◄──  Flipper pin 13 (TX)
ESP32 GND          ───  Flipper pin 8 vagy 18 (GND)
```

- Az ESP-t a **saját USB-jéről** tápláld, csak a GND legyen közös.
- Mindkét oldal 3.3 V logika — nincs szükség szintilleszt6re.
- Baud: **115200**, mindkét oldalon.

## Soros protokoll (ESP → Flipper, `\n` sorvég)

```
START
AP\t<rssi>\t<ch>\t<enc>\t<bssid>\t<ssid>
... (hálózatonként egy sor)
END
```

- `enc` = ESP32 `wifi_auth_mode_t` (0=Open, 1=WEP, 2=WPA, 3=WPA2, 4=WPA/2, 6=WPA3, ...)
- A Flipper **OK** gombra `s`-t küld vissza → azonnali újrascan.

## Telepítés a Flipperre

A `.fap`-ot másold az SD-kártyára: `SD:/apps/GPIO/wifi_recon.fap`
(qFlipper / lab.flipper.net / `./fbt launch APPSRC=applications_user/wifi_recon`).

Az appot a Momentum firmware-rel fordítottam:
```
cd ~/Momentum-Firmware
./fbt fap_wifi_recon
# -> build/f7-firmware-C/.extapps/wifi_recon.fap
```

## ESP32 feltöltés (Arduino IDE)

1. Nyisd meg: `esp/wifi_recon_flipper/wifi_recon_flipper.ino`
2. Board: az ESP32-d (pl. „ESP32 Dev Module")
3. Upload, majd a soros monitorban (115200) látod a `[scan] N halozat elkuldve` sorokat.

## Csak saját környezet!

Passzív WiFi-felmérés a **saját** hálózatodról és a saját laborodban. A cél a saját
környezet feltérképezése és keményítése (lásd a tervezett lab-riportot).
