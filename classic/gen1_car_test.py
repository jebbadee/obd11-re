"""First car-side test through an OBDeleven Gen1: engine ECU over UDS, READ-ONLY.

Sequence from the app's OBDeleven.connectVagEngineUDS() (docs/GEN1-PROTOCOL.md §4),
minus the 1003 session change: reads run in the default session.
Sends ONLY the fixed payloads in STEPS — no arguments, no free-form bytes.
"""
import socket
import sys
import time

from gen1_proto import START_FIRMWARE, Deframer, decode, encode

STEPS_TP20 = [  # ControlUnit.connectTp20(): engine = VW logical address 01
    ("2003", "SetProtocol TP20"),
    ("220001", "IoCtl target VW address 01 (engine)"),
    ("210400" "0002" "1089", "KWP 10 89 diagnostic session (Kwp2002: BE length prefix)"),
    ("210400" "0002" "1A9B", "KWP 1A 9B read ECU identification (BE length prefix)"),
    ("2000", "SetProtocol NULL (release bus)"),
]

STEPS = [  # (payload hex, description)
    ("2002", "SetProtocol ISO_TP"),
    ("2200E8070000", "IoCtl RX id 0x7E8"),
    ("2201E0070000", "IoCtl TX id 0x7E0 (engine)"),
    ("210200" "1003", "UDS 10 03 extended session (app's ConnectUdsCommand)"),
    ("21030022F190", "UDS 22 F190 read VIN"),
    ("21030022F187", "UDS 22 F187 read VW spare part number"),
    ("210200" "1001", "UDS 10 01 back to default session"),
    ("2000", "SetProtocol NULL (release bus)"),
]


def exchange(s, payload_hex, timeout=10.0):
    op = bytes.fromhex(payload_hex)[0]
    s.send(encode(payload_hex))
    de, end = Deframer(), time.time() + timeout
    while time.time() < end:
        try:
            chunk = s.recv(512)
        except socket.timeout:
            continue
        for fr in de.feed(chunk):
            _, body = decode(fr)
            print(f"  frame body={body.hex(' ') if body else body}")
            if not body or body[0] != op:
                continue
            # RequestCommand.e(): a bare "21 00" is an ack; the ECU answer follows in a
            # later frame (21 00 LLLL resp...). Keep waiting for it.
            if op == 0x21 and len(body) <= 3 and body[1:2] == b"\x00":
                print(f"  (ack {body.hex(' ')})")
                continue
            # UDS "response pending" (7F xx 78) inside a 21 reply: keep waiting
            if op == 0x21 and len(body) >= 7 and body[4] == 0x7F and body[6] == 0x78:
                end = time.time() + timeout
                continue
            return body
    return None


def main(mac, mode="uds"):
    s = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
    s.settimeout(10)
    s.connect((mac, 1))
    s.settimeout(0.3)
    s.send(START_FIRMWARE)
    hs, end = b"", time.time() + 3
    while time.time() < end and len(hs) < 7:
        try:
            hs += s.recv(64)
        except socket.timeout:
            pass
    print(f"handshake {hs.hex(' ')}")
    if not (len(hs) == 7 and hs[:2] == b"\x0f\x0f"):
        sys.exit("not FIRMWARE state - stopping")
    time.sleep(0.2)
    for payload, what in (STEPS_TP20 if mode == "tp20" else STEPS):
        body = exchange(s, payload)
        print(f"\n> {what}: {payload}")
        if body is None:
            print("  (no reply)")
            continue
        print(f"  reply {body.hex(' ')}")
        if body[0] == 0x21 and len(body) >= 4:
            status, ln = body[1], body[2] | body[3] << 8
            resp = body[4:4 + ln]
            print(f"  status={status} uds={resp.hex(' ')}")
            if resp[:3] in (b"\x62\xf1\x90", b"\x62\xf1\x87"):
                print(f"  ASCII: {resp[3:].decode('ascii', 'replace')!r}")
    s.close()


if __name__ == "__main__":
    main(sys.argv[1], *(sys.argv[2:3]))
