# Flipper Zero

My Flipper Zero projects in one place. The code lives in the repositories below.

## Projects

| Project | What it is |
|---|---|
| [botirocky-fw](https://github.com/Botirocky/botirocky-fw) | Custom firmware based on [Momentum](https://github.com/Next-Flip/Momentum-Firmware): own branding, desktop animations, asset packs and apps |
| [flipper-badusb](https://github.com/Botirocky/flipper-badusb) | BadUSB scripts that work as quick launchers on my own Linux laptop (terminal, network scan, system info) |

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
