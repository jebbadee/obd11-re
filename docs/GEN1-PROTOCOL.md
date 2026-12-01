# OBDeleven Gen1 (classic Bluetooth) protocol — solved 2026-11-30

Live-verified against a real first-generation dongle (MAC `00:0D:19:xx:xx:xx`, PIN `1234`,
RFCOMM channel 1, SPP UUID `00001101-0000-1000-8000-00805F9B34FB`).
Source: old VAG app `com.voltasit.obdeleven` **0.34.1** (`classes2.dex`), disassembled with
baksmali 2.5.2 (class names below are the obfuscated paths).

## Why the 2026-11-24 probes saw only `0F`
The dongle needs a **raw legacy handshake first, on the same RFCOMM connection**.
Before it, every framed command is answered with a lone `0F`.

## 1. Handshake — `StartFirmwareLegacyCommand` (`i/j/a/j1/i/p/h`)
Sent raw (no framing/scramble/CRC; `LegacyCommand.c() == true`):

```
TX: 21 0F 08 08 81 04 3E        ("!" 0F 08 08 81 04 ">")
RX: 0F 0F xx xx xx xx 04        -> FIRMWARE      (7 bytes)
    0F 3E ...                   -> FIRMWARE_OLD
    0F (then silence)           -> BOOTLOADER
    nothing                     -> TIME_OUT
```
`Device.connectDevice()` (`i/a/a/s/m1/x1`) only continues to `ReadVersion` in FIRMWARE state.

## 2. Framing — `DeviceBase` (`i/a/a/s/m1/y1`)
```
payload = opcode bytes (command hex string)
if encrypted (default for f(String)):
    k = rand(0..127) | 0x80
    payload = [k] + [b ^ k_i ...]   where k rotates RIGHT 1 bit after each byte
payload += CRC16(payload) little-endian   # poly 0x1021, init 0, MSB-first (XMODEM)
frame = 0F + escape(payload) + 04          # 04/05/0F inside payload -> 05 xx
```
RX (`DeviceBase.h` + `r`): `0F` resets, `05` escapes, `04` ends a frame; drop the last
2 bytes; if byte0 has bit 0x80 it is the key -> descramble the rest the same way.
The reply checksum does **not** match XMODEM over scrambled or plain bytes; the app
never verifies it (open question).

## 3. Device command set (`i/j/a/j1/i/*`)
| Opcode | Command | Safe? |
|---|---|---|
| `10` | ReadVersion -> `10` + ASCII (`v5.9` on our unit) | read |
| `12` | ReadSerialNumber -> `12` + 10 bytes | read |
| `14` | ReadPassword | read |
| `16` | ReadVoltage -> `16 VV cc` = VV + cc/100 volts | read |
| `02` | ReadCRCs | read |
| `1003` | ConnectUdsCommand | car session |
| `22` | IoCtlCommand / KlineSlowInitCommand | car session |
| `11` `13` `15` `17` | Write version/serial/password/voltage-cal | **WRITE — never** |
| `09` `03` `04` | StartBootloader / EraseFlash / WriteFlash | **BRICK RISK — never** |
| `214154205253543E` | StartBootloaderLegacy (`"!AT RST>"`, raw) | **never** |

**Two opcode tables exist — never mix them.** `Device.java` (Gen1, `i/a/a/s/m1/x1`) uses
the `i/j/a/j1/i/*` table above. `DeviceGen2.java` (`z1`) uses `i/j/a/j1/j/b/*`, where e.g.
`15` = ReadVoltage and **`16` = WriteVoltage**, `05` = StartFirmware, `06` = StartBootloader.

## 4. Car-side commands (traced 2026-11-30, NOT yet live-tested)
All are framed + scrambled device commands (section 2).

| Opcode | Class | Format | Reply |
|---|---|---|---|
| `20 pp` | `core/gen1/SetProtocolCommand` | pp: `00` NULL, `01` CAN, `02` ISO_TP, `03` TP20 | `20 ss` (ss=0 OK) |
| `22 kk vvvv…` | `IoCtlCommand` (`i/j/a/j1/i/c`) | kk `00` = RX CAN id (u32 LE) **or** VW logical address (1 byte, TP20/K-line); kk `01` = TX CAN id (u32 LE) | `22 ss data` |
| `21 LLLL req…` | `RequestCommand` (`i/j/a/j1/i/i`) | LLLL = len(req) u16 LE; req = raw UDS/KWP request | `21 ss LLLL resp…` |
| `21 LLLL id32 n data` | `RawCanCommand` (`i/j/a/j1/g`) | LLLL = n+5, id32 LE | `21 ss LLLL id32 n data` |

Protocol classes (`i/j/a/p1/*`): `UdsProtocol` (keep-alive `3E00`, ignores `7F xx 78`
pending), `Kwp2002Protocol` (TP2.0), `Kwp1281Protocol` (K-line), `ObdIIProtocol`
(`686AF1` header), `CanObdIIProtocol`.

**Engine over UDS — `OBDeleven.connectVagEngineUDS()` (`i/j/a/e1.c()`):**
```
20 02            SetProtocol ISO_TP
22 00 E8070000   RX id 0x7E8
22 01 E0070000   TX id 0x7E0
21 0200 1003     UDS DiagnosticSessionControl extended (ConnectUds, 1 s timeout)
-> UdsProtocol; requests 21 LLLL <uds>, keep-alive 3E00
```
**Other modules over TP2.0 — `ControlUnit.connectTp20()`:**
```
20 03            SetProtocol TP20
22 00 <addr>     VW logical address (ControlUnit.I(), e.g. 01 engine); dongle opens the channel
21 0200 1089     KWP2000 diagnostic session 0x89 -> Kwp2002Protocol
```
**KWP over TP2.0 needs a 2-byte BIG-endian length prefix inside the `21` payload**
(`Kwp2002Protocol.d()`: `"%02X%02X%s"`), e.g. `21 0400 | 0002 1089`. Replies carry the same
prefix: `21 00 LLLL | 00 nn <kwp>`. Without it the module answers `7F 00 11`.

**LIVE 2026-11-30 (2013 Jetta TDI, engine running) — TP2.0 engine path WORKS:**
```
20 03          -> 20 00
22 00 01       -> 22 00
21 0400 00021089  -> 21 00 0400 | 00 02 50 89            (session 0x89 accepted)
21 0400 00021A9B  -> 21 00 3200 | 00 30 5A 9B "03L997030D  " "9983" <10 bytes> "R4 2.0l TDI G000SG  "
20 00          -> 20 00
```
The UDS engine path (`20 02`, 7E0/7E8, `10 03`, `22 F190`) got dongle ACKs (`21 00`) but no
ECU reply on this car (3 attempts) — this PQ35 engine answers diagnostics over TP2.0.

`ControlUnit.connectUDS()` = `20 02` + RX/TX ids from the module database (`j0()`/`k0()`)
+ `1003`. OBD-II generic: `22 00 33` / `22 01 DF070000` (0x7DF broadcast).

## Live result (2026-11-30)
```
handshake rx=0f 0f c0 c8 67 2f 04 -> FIRMWARE
ReadVersion       body=10 76 35 2e 39       "v5.9"
ReadSerialNumber  body=12 + 10 bytes
ReadVoltage       body=16 0d 42             13.66 V
```
Tool: `classic/gen1_proto.py <mac> [10 12 16]` — refuses any non-read opcode.
