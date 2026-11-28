# Flipper Zero

My Flipper Zero projects in one place: my own apps and dev tools are in this repo, the firmware and the BadUSB scripts have their own repositories.

## Projects

| Project | What it is |
|---|---|
| [botirocky-fw](https://github.com/Botirocky/botirocky-fw) | Custom firmware based on [Momentum](https://github.com/Next-Flip/Momentum-Firmware): own branding, desktop animations, asset packs and apps |
| [flipper-badusb](https://github.com/Botirocky/flipper-badusb) | BadUSB scripts that work as quick launchers on my own Linux laptop (terminal, network scan, system info) |

## Apps in this repo

Source code and prebuilt `.fap` files for my own apps, in [`apps/`](apps). Details (in Hungarian): [`apps/README.md`](apps/README.md).

| App | Category | What it does |
|---|---|---|
| Egbolt | Tools | Star map with 1289 stars, constellations, planets and the Moon; tonight's sky, sunset, moon phase |
| Orarend | Tools | School timetable: current lesson, countdown to the bell, daily list |
| Alhalo | Tools | IPv4 subnet calculator |
| Szokartya | Tools | Flashcards with Leitner boxes, built-in and custom decks |
| Bitjatek, Leszallo, Kabelrendezo, Reflex, Barlang, Snake | Games | Number systems trainer, lunar lander, cable puzzle, reaction timer, cave flyer, snake |
| Jelvadasz | Sub-GHz | Signal strength graph with a Geiger-style sound for finding a transmitter (receive only) |
| Alvasidozito | Infrared | Sends a chosen IR remote button after a timer |
| BLE Scanner, BLE Chat, BLE Code | BLE | Bluetooth LE experiments |
| wifi_recon | WiFi | ESP32 WiFi scanner over UART |
| park | GPIO / WiFi | Remote control for my home server rack |

Screenshots: [`apps/kepek/`](apps/kepek).

## Tools

[`tools/`](tools) holds the helper scripts I use while developing apps:

- `telepit.sh [app…]` builds the apps with the Momentum `fbt`, copies them here and uploads them if a Flipper is connected over USB.
- `flip.sh` drives the Flipper over RPC: it starts an app, presses buttons and takes screenshots. Run `proto_gen.sh` first to generate the protobuf modules.
- `ikon_gen.py` makes 10x10 app icons from ASCII drawings.

## Botirocky FW highlights

- **MrRobot asset pack:** a full dark hacker theme in 1-bit. It has 9 desktop animations, 26 icons, a level-up animation and terminal fonts. All artwork is original and generated with Python: a faceless hooded figure, glitch effects, a command line, a CCTV camera, a countdown clock and an overheating thermostat.
- **Botirocky asset pack:** a server rack animation and a logo animation.
- **`wifi_recon` app:** a WiFi scanner that runs on an ESP32 and talks to the Flipper over UART.
- **`park` app:** a remote control for my home server rack through the WiFi Devboard.
- **SD bundle:** about 8900 IR remotes ([Flipper-IRDB](https://github.com/logickworkshop/Flipper-IRDB)) and about 1250 ringtones ([FlipperMusicRTTTL](https://github.com/neverfa11ing/FlipperMusicRTTTL)).

![MrRobot animations](https://raw.githubusercontent.com/Botirocky/botirocky-fw/main/botirocky/kepek/mrrobot_animaciok.png)

## Install

1. Download the update package (`.tgz`) from the [botirocky-fw releases](https://github.com/Botirocky/botirocky-fw/releases).
2. In qFlipper, choose **Install from file** and select the package.
3. To change the theme, open Momentum Settings → Interface → Graphics → Asset pack.

To use only an asset pack without the firmware, copy the compiled pack folder to `/ext/asset_packs/` on the SD card. This needs Momentum firmware.

## Hardware

- Flipper Zero
- WiFi Devboard (ESP32-S2), for the `park` app
- ESP32 module over UART, for `wifi_recon`
