import json
import math
import sys
import unicodedata

MAG_HATAR = 4.8
NEV_HATAR = 2.6

MAGYAR = {
    "And": "Androméda", "Ant": "Légszivattyú", "Aps": "Paradicsommadár", "Aqr": "Vízöntő", "Aql": "Sas",
    "Ara": "Oltár", "Ari": "Kos", "Aur": "Szekeres", "Boo": "Ökörhajcsár", "Cae": "Véső", "Cam": "Zsiráf",
    "Cnc": "Rák", "CVn": "Vadászebek", "CMa": "Nagy Kutya", "CMi": "Kis Kutya", "Cap": "Bak",
    "Car": "Hajógerinc", "Cas": "Kassziopeia", "Cen": "Kentaur", "Cep": "Cefeusz", "Cet": "Cet",
    "Cha": "Kaméleon", "Cir": "Körző", "Col": "Galamb", "Com": "Bereniké Haja", "CrA": "Déli Korona",
    "CrB": "Északi Korona", "Crv": "Holló", "Crt": "Serleg", "Cru": "Dél Keresztje", "Cyg": "Hattyú",
    "Del": "Delfin", "Dor": "Aranyhal", "Dra": "Sárkány", "Equ": "Csikó", "Eri": "Eridánusz",
    "For": "Kemence", "Gem": "Ikrek", "Gru": "Daru", "Her": "Herkules", "Hor": "Ingaóra",
    "Hya": "Északi Vízikígyó", "Hyi": "Déli Vízikígyó", "Ind": "Indus", "Lac": "Gyík", "Leo": "Oroszlán",
    "LMi": "Kis Oroszlán", "Lep": "Nyúl", "Lib": "Mérleg", "Lup": "Farkas", "Lyn": "Hiúz", "Lyr": "Lant",
    "Men": "Táblahegy", "Mic": "Mikroszkóp", "Mon": "Egyszarvú", "Mus": "Légy", "Nor": "Szögmérő",
    "Oct": "Oktáns", "Oph": "Kígyótartó", "Ori": "Orion", "Pav": "Páva", "Peg": "Pegazus",
    "Per": "Perzeusz", "Phe": "Főnix", "Pic": "Festő", "Psc": "Halak", "PsA": "Déli Hal",
    "Pup": "Hajófara", "Pyx": "Tájoló", "Ret": "Háló", "Sge": "Nyíl", "Sgr": "Nyilas", "Sco": "Skorpió",
    "Scl": "Szobrász", "Sct": "Pajzs", "Ser": "Kígyó", "Sex": "Szextáns", "Tau": "Bika", "Tel": "Távcső",
    "Tri": "Háromszög", "TrA": "Déli Háromszög", "Tuc": "Tukán", "UMa": "Nagy Medve", "UMi": "Kis Medve",
    "Vel": "Vitorla", "Vir": "Szűz", "Vol": "Repülőhal", "Vul": "Kis Róka",
}
CSILLAG_MAGYAR = {"Polaris": "Sarkcsillag", "Sirius": "Sziriusz"}


def ascii_(s):
    return "".join(c for c in unicodedata.normalize("NFD", s) if ord(c) < 128)


def xyz(lon, lat):
    a = math.radians(lon)
    d = math.radians(lat)
    return (
        round(32767 * math.cos(d) * math.cos(a)),
        round(32767 * math.cos(d) * math.sin(a)),
        round(32767 * math.sin(d)),
    )


def main():
    mappa, ki = sys.argv[1], sys.argv[2]
    csillagok = json.load(open(f"{mappa}/stars.6.json"))["features"]
    nevek = json.load(open(f"{mappa}/starnames.json"))
    vonalak = json.load(open(f"{mappa}/constellations.lines.json"))["features"]
    kepek = json.load(open(f"{mappa}/constellations.json"))["features"]

    lista = [c for c in csillagok if c["properties"]["mag"] <= MAG_HATAR]
    lista.sort(key=lambda c: c["properties"]["mag"])

    s = ["#pragma once", "#include <stdint.h>", ""]
    s.append(f"#define CSILLAG_DB {len(lista)}")
    s.append("static const int16_t csillag_xyz[CSILLAG_DB][3] = {")
    for c in lista:
        x, y, z = xyz(*c["geometry"]["coordinates"])
        s.append(f"{{{x},{y},{z}}},")
    s.append("};")
    s.append("static const uint8_t csillag_mag[CSILLAG_DB] = {")
    s.append(",".join(str(max(0, min(255, round((c["properties"]["mag"] + 2) * 10)))) for c in lista))
    s.append("};")

    nevsor = []
    for i, c in enumerate(lista):
        if c["properties"]["mag"] > NEV_HATAR:
            break
        n = nevek.get(str(c["id"]), {}).get("name", "")
        if n:
            n = CSILLAG_MAGYAR.get(n, n)
            nevsor.append((i, ascii_(n)))
    s.append(f"#define CSILLAGNEV_DB {len(nevsor)}")
    s.append("static const struct { uint16_t i; const char* nev; } csillagnev[CSILLAGNEV_DB] = {")
    for i, n in nevsor:
        s.append(f'{{{i},"{n}"}},')
    s.append("};")

    pontok = []
    hosszak = []
    for f in vonalak:
        for vonal in f["geometry"]["coordinates"]:
            hosszak.append(len(vonal))
            pontok += [xyz(*p) for p in vonal]
    s.append(f"#define VONALPONT_DB {len(pontok)}")
    s.append(f"#define VONAL_DB {len(hosszak)}")
    s.append("static const int16_t vonal_xyz[VONALPONT_DB][3] = {")
    for x, y, z in pontok:
        s.append(f"{{{x},{y},{z}}},")
    s.append("};")
    s.append("static const uint8_t vonal_hossz[VONAL_DB] = {")
    s.append(",".join(str(h) for h in hosszak))
    s.append("};")

    s.append(f"#define CSILLAGKEP_DB {len(kepek)}")
    s.append(
        "static const struct { int16_t x, y, z; uint8_t rang; char rov[4]; const char* nev; } csillagkep[CSILLAGKEP_DB] = {"
    )
    for k in kepek:
        x, y, z = xyz(*k["geometry"]["coordinates"])
        rov = k["id"]
        nev = ascii_(MAGYAR.get(rov, k["properties"]["name"]))
        s.append(f'{{{x},{y},{z},{int(k["properties"]["rank"])},"{rov[:3]}","{nev}"}},')
    s.append("};")
    open(ki, "w").write("\n".join(s) + "\n")
    print(len(lista), "csillag,", len(nevsor), "nev,", len(pontok), "vonalpont,", len(hosszak), "vonal,", len(kepek), "csillagkep")


main()
