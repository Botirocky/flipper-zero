# WiFi Recon (ESP) — Flipper Zero + ESP32

The Flipper radio **cannot scan WiFi (or BLE)**. The HAL in both the stock and the Momentum firmware only exposes peripheral/advertiser mode. So an external **ESP32** does the scan and sends the results to the Flipper over UART, and the Flipper lists them.

## Parts

| File | Runs on | What it does |
|------|---------|-----------|
| `wifi_recon.fap` / `wifi_recon.c` | Flipper Zero | Reads UART, parses, lists by RSSI, detail view |
| `wifi_recon_flipper.ino` | ESP32 | `WiFi.scanNetworks()` loop, sends results over UART |

## Wiring

```
ESP32 GPIO17 (TX2) ──►  Flipper pin 14 (RX)
ESP32 GPIO16 (RX2) ◄──  Flipper pin 13 (TX)
ESP32 GND          ───  Flipper pin 8 or 18 (GND)
```

- Power the ESP32 from **its own USB**. Only GND is shared.
- Both sides use 3.3 V logic, so no level shifter is needed.
- Baud rate: **115200** on both sides.

## Serial protocol (ESP → Flipper, `\n` line endings)

```
START
AP\t<rssi>\t<ch>\t<enc>\t<bssid>\t<ssid>
... (one line per network)
END
```

- `enc` = ESP32 `wifi_auth_mode_t` (0=Open, 1=WEP, 2=WPA, 3=WPA2, 4=WPA/2, 6=WPA3, ...)
- The **OK** button on the Flipper sends `s` back, which starts a new scan immediately.

## Install on the Flipper

Copy the `.fap` to the SD card: `SD:/apps/GPIO/wifi_recon.fap` (with qFlipper, lab.flipper.net or `./fbt launch APPSRC=applications_user/wifi_recon`).

Build it with the Momentum firmware:

```
cd ~/Momentum-Firmware
./fbt fap_wifi_recon
# -> build/f7-firmware-C/.extapps/wifi_recon.fap
```

## Upload to the ESP32 (Arduino IDE)

1. Open `wifi_recon_flipper.ino`.
2. Board: your ESP32 (for example "ESP32 Dev Module").
3. Upload. The serial monitor (115200) shows `[scan] N halozat elkuldve` lines.

## Your own network only

This is a passive WiFi survey of **your own** network and lab, to map and harden your own environment.
