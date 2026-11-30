"""OBDeleven Gen1 (classic Bluetooth SPP) protocol - read-only probe.

Recovered from com.voltasit.obdeleven 0.34.1 (classes2.dex):
  i/a/a/s/m1/y1 DeviceBase.java  (framing, XOR scramble, CRC)
  i/a/a/s/m1/x1 Device.java      (Gen1 device, m()=1)
  i/j/a/j1/i/*                   (command classes, hex opcodes)
  i/f/d/v/h.a(IB)                (CRC-16, poly 0x1021, init 0)

Wire format (app -> dongle), DeviceBase.p() + a():
  payload = opcode bytes
  if encrypted: k = rand(0..127)|0x80; out = [k] + [b ^ k_i] with k rotated right 1 bit per byte
  payload += CRC16/XMODEM(payload) little-endian
  frame   = 0F + escape(payload) + 04      escape: 04/05/0F -> 05 xx
Dongle -> app, DeviceBase.h() + r():
  0F starts a frame, 05 escapes the next byte, 04 ends it; drop the last 2 (CRC) bytes,
  and if byte0 has bit 0x80, it is the XOR key: descramble the rest the same way.

Only READ opcodes are sent here. Never send 03/04/09/11/13/15/17 (erase/flash/bootloader/writes).
"""
import random
import socket
import sys
import time

START_FIRMWARE = bytes.fromhex("210F080881043E")  # "!" 0F 08 08 81 04 ">"
READ_ONLY = {"10": "ReadVersion", "12": "ReadSerialNumber", "16": "ReadVoltage"}


def crc16(data: bytes) -> int:
    crc = 0
    for byte in data:
        for i in range(8):
            bit = (byte >> (7 - i)) & 1
            top = (crc >> 15) & 1
            crc = (crc << 1) & 0xFFFF
            if bit ^ top:
                crc ^= 0x1021
    return crc


def scramble(payload: bytes, key: int) -> bytes:
    out = bytearray([key])
    for b in payload:
        out.append(b ^ key)
        key = ((key << 7) | (key >> 1)) & 0xFF
    return bytes(out)


def descramble(data: bytes) -> bytes:
    key = data[0]
    out = bytearray()
    for b in data[1:]:
        out.append(b ^ key)
        key = ((key >> 1) | (key << 7)) & 0xFF
    return bytes(out)


def encode(opcode_hex: str, encrypted: bool = True) -> bytes:
    payload = bytes.fromhex(opcode_hex)
    if encrypted:
        payload = scramble(payload, random.randrange(128) | 0x80)
    c = crc16(payload)
    payload += bytes([c & 0xFF, c >> 8])
    frame = bytearray([0x0F])
    for b in payload:
        if b in (0x04, 0x05, 0x0F):
            frame.append(0x05)
        frame.append(b)
    frame.append(0x04)
    return bytes(frame)


class Deframer:
    def __init__(self):
        self.buf = bytearray()
        self.esc = False

    def feed(self, data: bytes):
        frames = []
        for b in data:
            if not self.esc and b == 0x04:
                frames.append(bytes(self.buf))
            elif not self.esc and b == 0x05:
                self.esc = True
            elif not self.esc and b == 0x0F:
                self.buf.clear()
            else:
                self.esc = False
                self.buf.append(b)
        return frames


def decode(frame: bytes):
    if len(frame) < 3:
        return None, frame
    body, crc_rx = frame[:-2], frame[-2] | (frame[-1] << 8)
    crc_ok = crc16(body) == crc_rx
    if body and body[0] & 0x80:
        body = descramble(body)
    return crc_ok, body


def main(mac: str, opcodes):
    s = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
    s.settimeout(10)
    s.connect((mac, 1))
    print("connected")
    s.settimeout(0.5)
    # Device.connectDevice(): StartFirmwareLegacyCommand, sent RAW (LegacyCommand.c()=true).
    # Reply 0F 0F xx xx xx xx 04 = FIRMWARE, 0F 3E = FIRMWARE_OLD, lone 0F = BOOTLOADER.
    s.send(START_FIRMWARE)
    hs, end = bytearray(), time.time() + 3
    while time.time() < end and len(hs) < 7:
        try:
            hs += s.recv(256)
        except socket.timeout:
            pass
    state = ("FIRMWARE" if hs[:2] == b"\x0f\x0f" and len(hs) == 7 else
             "FIRMWARE_OLD" if hs[:2] == b"\x0f\x3e" else
             "BOOTLOADER" if hs == b"\x0f" else "UNKNOWN")
    print(f"handshake rx={hs.hex(' ')} -> {state}")
    time.sleep(0.2)
    for op in opcodes:
        if op not in READ_ONLY:
            sys.exit(f"refusing non-read opcode {op}")
        tx = encode(op)
        print(f"\n> {READ_ONLY[op]} ({op})  tx={tx.hex(' ')}")
        s.send(tx)
        de, raw, end = Deframer(), bytearray(), time.time() + 4
        got = []
        while time.time() < end and not got:
            try:
                chunk = s.recv(256)
            except socket.timeout:
                continue
            raw += chunk
            got = de.feed(chunk)
        print(f"  raw rx={raw.hex(' ') or '(none)'}")
        for fr in got:
            crc_ok, body = decode(fr)
            # RX CRC algorithm unknown (not XMODEM over scrambled/plain); the app never checks it.
            print(f"  frame={fr.hex(' ')}  xmodem_match={crc_ok}  body={body.hex(' ')}  ascii={body!r}")
            if op == "16" and len(body) >= 3 and body[0] == 0x16:
                print(f"  VOLTAGE = {body[1] + body[2] / 100:.2f} V")
    s.close()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:] or ["16", "10", "12"])
