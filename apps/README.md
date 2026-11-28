# Saját Flipper Zero appok

Forrás: `~/Momentum-Firmware/applications_user/<app>/`, másolat (forrás + `.fap`) itt, kategóriánként.
A Flipperen magyar, ékezet nélküli feliratok (a gyári betűkészlet csak ASCII).

| App | Hol van a Flipperen | Mit tud |
|---|---|---|
| Egbolt | Apps → Tools | Csillagtérkép 1289 csillaggal és csillagképekkel, bolygók, Hold, „Ma éjjel” (napnyugta, sötét ég, holdfázis), időutazás |
| Orarend | Apps → Tools | Aktuális óra, visszaszámlálás a csengőig, napi lista, páros/páratlan hét, események |
| Alhalo kalkulator | Apps → Tools | IPv4 alhálózat: hálózat, szórási cím, gépek, maszk, wildcard, típus |
| Szokartya | Apps → Tools | Tanulókártyák Leitner-dobozokkal, 4 beépített pakli + saját paklik |
| Bitjatek | Apps → Games | 60 mp-es számrendszer-gyakorló (Dec→Bin, Hex→Bin, Bin→Hex) |
| Leszallo | Apps → Games | Leszállóegység: dőlés, hajtómű, üzemanyag, szorzós leszállóhelyek |
| Kabelrendezo | Apps → Games | Hálózati fejtörő: forgasd a kábeleket, amíg minden gép eléri a szervert |
| Reflex | Apps → Games | Reakcióidő-mérő és kétszemélyes párbaj |
| Barlang | Apps → Games | Egygombos barlangrepülés |
| Jelvadasz | Apps → Sub-GHz | Térerő-grafikon és Geiger-hang adó kereséséhez (csak vesz) |
| Alvasidozito | Apps → Infrared | A kiválasztott távirányító-gombot a beállított idő múlva küldi el |

## Fordítás és telepítés

```sh
../eszkozok/telepit.sh            # mind: fordít, ide másol, és ha a Flipper USB-n van, feltölti
../eszkozok/telepit.sh egbolt     # csak egy app
```

## Adatfájlok az SD-kártyán

- **Órarend:** `apps_data/orarend/orarend.txt`. Készítése a 9.C bot órarendjéből:
  `python3 TOOLS/orarend/orarend_gen.py <bot-mappa> --angol B --esemeny "2027-06-15 Nyari szunet" > orarend.txt`
  (`--db community.sqlite3` a dolgozatokat is eseményként teszi bele). Sorok: `C kezdet vég`, `N nap(1-7)`,
  `O óra;terem`, `P páros;terem|páratlan;terem`, `E ÉÉÉÉ-HH-NN név`.
- **Szókártya:** saját pakli = `apps_data/szokartya/<név>.txt`, soronként `kérdés;válasz` (ékezet nélkül).
- **Égbolt:** a város a Beállítás menüben választható (alap: Budapest). A csillagadat újragenerálása:
  `TOOLS/egbolt/adat_gen.py <d3-celestial data mappa> csillagok.h`.

## Tesztelés a Flipperen a gépről

```sh
../eszkozok/flip.sh start /ext/apps/Games/barlang.fap ok wait 500 shot kep.png back back
```

Gombok: `up down left right ok back`, módosítók: `:long`, `:press`, `:release`, ismétlés: `'right*6'`.
`shot -` szövegesen írja ki a képernyőt. A képernyőképek a `kepek/` mappában vannak.
