import argparse
import importlib.util
import os
import sqlite3
import sys
import unicodedata

ROVID = {
    "Informatikai és távközlési alapok I.": "Info-tavkozlesi alapok",
    "Komplex természettudományos ismeretek": "Komplex termtud.",
    "IKT projektmunka I.": "IKT projektmunka",
    "Programozás alapjai": "Programozas alapjai",
    "Munkavállalói ismeretek": "Munkavallaloi ism.",
}
NAPOK = ["hétfő", "kedd", "szerda", "csütörtök", "péntek"]


def tiszta(s):
    s = "".join(c for c in unicodedata.normalize("NFD", s) if ord(c) < 128)
    return s.replace(";", ",").replace("|", "/").strip()


def ora(szoveg):
    if szoveg is None:
        return "-"
    nev, _, terem = szoveg.partition(" · ")
    nev = ROVID.get(nev.strip(), nev.strip())
    return f"{tiszta(nev)};{tiszta(terem)}"


def main():
    p = argparse.ArgumentParser(description="A 9.C bot orarend.py-jabol Flipper-orarendet keszit")
    p.add_argument("bot_mappa")
    p.add_argument("--angol", default="", help="angolcsoport betuje (A-D)")
    p.add_argument("--db", default="", help="a bot community.sqlite3-a: a dolgozatok esemenykent")
    p.add_argument("--esemeny", action="append", default=[], help="EEEE-HH-NN Nev")
    a = p.parse_args()

    spec = importlib.util.spec_from_file_location("orarend", os.path.join(a.bot_mappa, "orarend.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)

    def csoportos(o):
        if not isinstance(o, dict):
            return ora(o)
        if "páros hét" in o:
            return None
        for kulcs, ertek in o.items():
            if a.angol and kulcs.strip().endswith(f"Angol {a.angol.upper()}"):
                return ora(ertek)
        return "Angol;"

    ki = []
    for kezd, veg in m.CSENGETES:
        ki.append(f"C {kezd} {veg}")
    for i, nap in enumerate(NAPOK):
        ki.append(f"N {i + 1}")
        for o in m.ORAREND.get(nap, []):
            if isinstance(o, dict) and "páros hét" in o:
                ki.append(f"P {ora(o['páros hét'])}|{ora(o['páratlan hét'])}")
            else:
                ki.append(f"O {csoportos(o)}")
    esemenyek = []
    for e in a.esemeny:
        datum, _, nev = e.partition(" ")
        esemenyek.append((datum, tiszta(nev)))
    if a.db:
        c = sqlite3.connect(f"file:{a.db}?mode=ro", uri=True)
        for targy, tema, datum in c.execute("select targy, tema, datum from dolgozatok where datum >= date('now') order by datum"):
            esemenyek.append((datum[:10], tiszta(f"Dolgozat: {targy} {tema}")[:25]))
    for datum, nev in sorted(esemenyek):
        ki.append(f"E {datum} {nev}")
    sys.stdout.write("\n".join(ki) + "\n")


main()
