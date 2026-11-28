import glob
import os
import struct
import sys
import time
import zlib

import serial

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "pb"))
import flipper_pb2
import gui_pb2

PORT = os.environ.get("FLIPPER_PORT") or next(iter(sorted(glob.glob("/dev/serial/by-id/usb-Flipper_Devices_Inc.*"))), "")
GOMB = {"up": 0, "down": 1, "right": 2, "left": 3, "ok": 4, "back": 5}


class Flipper:
    def __init__(self):
        self.s = serial.Serial(PORT, 230400, timeout=3)
        self.id = 0
        time.sleep(0.6)
        self.s.reset_input_buffer()
        self.s.write(b"\r")
        self.s.read_until(b">: ")
        time.sleep(0.2)
        self.s.reset_input_buffer()
        self.s.write(b"start_rpc_session\r")
        self.s.read_until(b"start_rpc_session\r\n")

    def kuld(self, mezo, uzenet=None):
        self.id += 1
        m = flipper_pb2.Main()
        m.command_id = self.id
        getattr(m, mezo).CopyFrom(uzenet if uzenet is not None else getattr(m, mezo).__class__())
        adat = m.SerializeToString()
        fej = bytearray()
        n = len(adat)
        while True:
            b = n & 0x7F
            n >>= 7
            fej.append(b | (0x80 if n else 0))
            if not n:
                break
        self.s.write(bytes(fej) + adat)
        return self.id

    def olvas(self):
        n = 0
        tol = 0
        while True:
            b = self.s.read(1)
            if not b:
                raise TimeoutError("nincs valasz")
            n |= (b[0] & 0x7F) << tol
            tol += 7
            if not b[0] & 0x80:
                break
        m = flipper_pb2.Main()
        m.ParseFromString(self.s.read(n))
        return m

    def var(self, cid):
        while True:
            m = self.olvas()
            if m.command_id == cid and m.WhichOneof("content") != "gui_screen_frame":
                return m

    def indit(self, nev, arg=""):
        r = flipper_pb2.application__pb2.StartRequest(name=nev, args=arg)
        m = self.var(self.kuld("app_start_request", r))
        if m.command_status != 0:
            print("INDITAS HIBA", flipper_pb2.CommandStatus.Name(m.command_status))
            return False
        return True

    def gomb(self, nev, mod=""):
        k = GOMB[nev]
        tipusok = {"press": (0,), "release": (1,), "long": (0, 3, 1)}.get(mod, (0, 2, 1))
        for t in tipusok:
            self.var(self.kuld("gui_send_input_event_request", gui_pb2.SendInputEventRequest(key=k, type=t)))
            time.sleep(0.03)

    def kep(self, fajl, nagyitas=4):
        cid = self.kuld("gui_start_screen_stream_request")
        adat = None
        while adat is None:
            m = self.olvas()
            if m.WhichOneof("content") == "gui_screen_frame":
                adat = m.gui_screen_frame.data
        self.var(self.kuld("gui_stop_screen_stream_request"))
        if fajl == "-":
            for y in range(64):
                print("".join("#" if adat[(y // 8) * 128 + x] & (1 << (y % 8)) else "." for x in range(128)))
            return
        sorok = bytearray()
        for y in range(64):
            sor = bytearray()
            for x in range(128):
                be = adat[(y // 8) * 128 + x] & (1 << (y % 8))
                sor += (b"\x10\x10\x10" if be else b"\xfe\x8a\x2c") * nagyitas
            for _ in range(nagyitas):
                sorok += b"\x00" + sor

        def darab(t, d):
            return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))

        with open(fajl, "wb") as f:
            f.write(b"\x89PNG\r\n\x1a\n")
            f.write(darab(b"IHDR", struct.pack(">IIBBBBB", 128 * nagyitas, 64 * nagyitas, 8, 2, 0, 0, 0)))
            f.write(darab(b"IDAT", zlib.compress(bytes(sorok))))
            f.write(darab(b"IEND", b""))

    def zar(self):
        try:
            self.kuld("stop_session")
        except Exception:
            pass
        self.s.close()


def main():
    f = Flipper()
    a = sys.argv[1:]
    i = 0
    try:
        while i < len(a):
            p = a[i]
            if p == "start":
                arg = ""
                if i + 2 < len(a) and a[i + 2].startswith("arg="):
                    arg = a[i + 2][4:]
                    i += 1
                if not f.indit(a[i + 1], arg):
                    break
                i += 1
                time.sleep(0.8)
            elif p == "shot":
                f.kep(a[i + 1])
                i += 1
            elif p == "wait":
                time.sleep(int(a[i + 1]) / 1000)
                i += 1
            else:
                nev, _, mod = p.partition(":")
                db = 1
                if "*" in nev:
                    nev, _, n = nev.partition("*")
                    db = int(n)
                for _ in range(db):
                    f.gomb(nev, mod)
                    time.sleep(0.08)
            i += 1
    finally:
        f.zar()


main()
