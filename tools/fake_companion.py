# Fake MeshCore USB companion on a pseudo-terminal, for testing meshtocsv
# without a radio (Linux/macOS). Needs: pip install cryptography
# Prints the pty path; pass it as the port, e.g. meshtocsv capture --port /dev/pts/3
import os, sys, time, struct, hashlib, hmac, tty, select, random
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PUBLIC = bytes.fromhex("8b3387e9c5cdea6ac9e5edbaa115cd72")
TEST = hashlib.sha256(b"#test").digest()[:16]
CHANNELS = [("Public", PUBLIC), ("#test", TEST)]
SECRET = hashlib.sha256(b"#secret").digest()[:16]  # not configured

def enc_mac(key, plain):
    plain += b"\0" * (-len(plain) % 16)
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    ct = e.update(plain) + e.finalize()
    mac = hmac.new(key + b"\0"*16, ct, hashlib.sha256).digest()[:2]
    return mac + ct

def grp_txt(key, sender, msg, path):
    h = hashlib.sha256(key).digest()[0]
    plain = struct.pack("<I", int(time.time())) + b"\0" + f"{sender}: {msg}".encode()
    return bytes([(5 << 2) | 1, len(path)]) + bytes(path) + bytes([h]) + enc_mac(key, plain)

def advert(name, ntype, lat, lon):
    pk = os.urandom(32)
    app = bytes([ntype | 0x10 | 0x80]) + struct.pack("<ii", int(lat*1e6), int(lon*1e6)) + name.encode()
    payload = pk + struct.pack("<I", int(time.time())) + os.urandom(64) + app
    return bytes([(4 << 2) | 1, 1, 0x7E]) + payload

def frame(p): return b">" + struct.pack("<H", len(p)) + p

master, slave = os.openpty()
tty.setraw(slave)
print(os.ttyname(slave), flush=True)
buf = b""
started = False
next_push = time.time() + 1
n = 0
while True:
    r, _, _ = select.select([master], [], [], 0.1)
    if r:
        buf += os.read(master, 1024)
        while len(buf) >= 3 and buf[0:1] == b"<":
            ln = struct.unpack("<H", buf[1:3])[0]
            if len(buf) < 3 + ln: break
            cmd, buf = buf[3:3+ln], buf[3+ln:]
            if cmd[0] == 22:
                out = bytes([13, 8, 50, 40]) + b"\0"*4 + b"01 Dec 2026\0" + b"Heltec V3".ljust(40, b"\0") + b"v1.11.0".ljust(20, b"\0")
            elif cmd[0] == 1:
                out = bytes([5, 1, 22, 22]) + os.urandom(32) + b"\0"*8 + bytes(4) + b"\0"*8 + bytes([10, 5]) + b"FakeNode"
                started = True
            elif cmd[0] == 31:
                i = cmd[1]
                if i < len(CHANNELS):
                    out = bytes([18, i]) + CHANNELS[i][0].encode().ljust(32, b"\0") + CHANNELS[i][1]
                elif i < 8:
                    out = bytes([18, i]) + b"\0"*48
                else:
                    out = bytes([1, 2])
            else:
                out = bytes([1, 1])
            os.write(master, frame(out))
    if started and time.time() >= next_push:
        next_push = time.time() + 0.3
        n += 1
        k = n % 5
        if k == 0: raw = grp_txt(PUBLIC, "Alice", f"hello public #{n}", [0xA1, 0xB2])
        elif k == 1: raw = grp_txt(TEST, "Bob", f"testing, 1 2 3 \"quoted\" #{n}", [0xC3])
        elif k == 2: raw = grp_txt(SECRET, "Eve", "you can't read this", [])
        elif k == 3: raw = advert("Hilltop Rptr", 2, -33.865, 151.209)
        else: raw = bytes([(3 << 2) | 2, 0]) + os.urandom(4)
        snr = random.randint(-40, 40); rssi = random.randint(-120, -60)
        os.write(master, frame(bytes([0x88, snr & 0xff, rssi & 0xff]) + raw))
