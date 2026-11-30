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

## Live result (2026-11-30)
```
handshake rx=0f 0f c0 c8 67 2f 04 -> FIRMWARE
ReadVersion       body=10 76 35 2e 39       "v5.9"
ReadSerialNumber  body=12 + 10 bytes
ReadVoltage       body=16 0d 42             13.66 V
```
Tool: `classic/gen1_proto.py <mac> [10 12 16]` — refuses any non-read opcode.
