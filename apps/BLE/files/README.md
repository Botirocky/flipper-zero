# BLE Scanner — Flipper Zero App

Scans for nearby Bluetooth Low Energy devices and displays:
- Device name (from advertisement data)
- MAC address
- RSSI signal strength (with visual bars)

Tested with **Momentum firmware**.

---

## Controls

| Button | Action |
|--------|--------|
| ↑ / ↓  | Scroll device list |
| OK     | View device details (or rescan if list is empty) |
| Back   | Exit app (on list) / Return to list (on detail) |

Scanning runs for **5 seconds** automatically on launch. A single vibration notifies you when the scan completes. Devices are sorted by signal strength (strongest first).

---

## Building

### Prerequisites

1. Install the [Flipper Zero toolchain](https://github.com/flipperdevices/flipperzero-firmware#build):
   ```
   git clone --recursive https://github.com/Next-Flip/Momentum-Firmware
   cd Momentum-Firmware
   ./fbt
   ```

2. Drop this app folder into `applications_user/`:
   ```
   cp -r ble_scanner/ Momentum-Firmware/applications_user/
   ```

### Compile & Deploy (USB)

```bash
cd Momentum-Firmware
./fbt fap_ble_scanner FLIP_PORT=/dev/ttyACM0
```

Or build the `.fap` file only (to copy manually):
```bash
./fbt fap_ble_scanner
# Output: build/f7-firmware-D/.extapps/ble_scanner.fap
```

### Copy to Flipper SD Card

Put the `.fap` file on your SD card:
```
SD Card/apps/Bluetooth/ble_scanner.fap
```

Then find it in **Apps → Bluetooth → BLE Scanner** on your Flipper.

---

## Notes

- The app uses the Flipper's built-in BLE hardware (no extra modules needed).
- It captures **advertisement packets** only — it does not connect to or interact with found devices.
- Up to **32 devices** are tracked per scan session.
- Devices with no advertised name are shown as `Unknown`.

---

## Icon

Replace `ble_scanner_icon.png` with a 10×10 px black-and-white PNG for a custom app icon.
A simple antenna/BLE logo works great.

---

## License

MIT — free to use, modify, and distribute.
