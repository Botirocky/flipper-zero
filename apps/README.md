# My Flipper Zero apps

Source code and prebuilt `.fap` files, grouped by category. The on-screen texts are in Hungarian without accents, because the stock font is ASCII only.

| App | Where on the Flipper | What it does |
|---|---|---|
| Egbolt (Sky) | Apps → Tools | Star map with 1289 stars and constellations, planets, the Moon, "Tonight" view (sunset, dark sky, moon phase), time travel |
| Orarend (Timetable) | Apps → Tools | Current lesson, countdown to the bell, daily list, even/odd weeks, events |
| Alhalo (Subnet calculator) | Apps → Tools | IPv4 subnet: network, broadcast address, hosts, mask, wildcard, class |
| Szokartya (Flashcards) | Apps → Tools | Flashcards with Leitner boxes, 4 built-in decks plus your own |
| Bitjatek (Bit game) | Apps → Games | 60-second number system trainer (Dec→Bin, Hex→Bin, Bin→Hex) |
| Leszallo (Lander) | Apps → Games | Lunar lander: tilt, thrust, fuel, landing pads with score multipliers |
| Kabelrendezo (Cable puzzle) | Apps → Games | Network puzzle: rotate the cables until every computer reaches the server |
| Reflex | Apps → Games | Reaction timer and a two-player duel |
| Barlang (Cave) | Apps → Games | One-button cave flyer |
| Snake | Apps → Games | Classic snake on an 8 px grid |
| Jelvadasz (Signal hunter) | Apps → Sub-GHz | Signal strength graph with a Geiger-style sound to find a transmitter (receive only) |
| Alvasidozito (Sleep timer) | Apps → Infrared | Sends the chosen remote button after the set time |

## Build and install

```sh
../tools/telepit.sh            # all apps: build, copy here, upload if the Flipper is on USB
../tools/telepit.sh egbolt     # one app only
```

The script expects the Momentum firmware tree in `~/Momentum-Firmware` and the app sources in its `applications_user/` folder.

## Data files on the SD card

- **Timetable:** `apps_data/orarend/orarend.txt`. Line format: `C start end`, `N day(1-7)`, `O lesson;room`, `P even;room|odd;room`, `E YYYY-MM-DD name`. The generator `TOOLS/orarend/orarend_gen.py` builds it from my school Discord bot's timetable.
- **Flashcards:** your own deck goes to `apps_data/szokartya/<name>.txt`, one `question;answer` per line (no accents).
- **Sky:** choose the city in the Settings menu (default: Budapest). To regenerate the star data: `TOOLS/egbolt/adat_gen.py <d3-celestial data folder> csillagok.h`.

## Testing on the Flipper from the computer

```sh
../tools/flip.sh start /ext/apps/Games/barlang.fap ok wait 500 shot screen.png back back
```

Buttons: `up down left right ok back`. Modifiers: `:long`, `:press`, `:release`. Repeat: `'right*6'`. `shot -` prints the screen as text. Screenshots are in the `kepek/` folder.
