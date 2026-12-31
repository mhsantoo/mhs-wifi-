# Reproducible Build Guide — SANTO HOTSPOT v1.0.0

## Hardware Target
- **MCU**: ESP32-S3 N16R8 ONLY
- **Flash**: 16 MB (DIO mode, `0x1000000` bytes)
- **PSRAM**: 8 MB Octal (OPI mode)

## Flash Partition Table (`partitions.csv`)
| Partition | Type | Offset | Size | End |
| :--- | :--- | :--- | :--- | :--- |
| bootloader + table | system | `0x000000` | `0x009000` | `0x009000` |
| `nvs` | data/nvs | `0x009000` | `0x005000` (20 KB) | `0x00E000` |
| `otadata` | data/ota | `0x00E000` | `0x002000` (8 KB) | `0x010000` |
| `app0` | app/ota_0 | `0x010000` | `0x300000` (3 MB) | `0x310000` |
| `app1` | app/ota_1 | `0x310000` | `0x300000` (3 MB) | `0x610000` |
| `spiffs` (LittleFS) | data/spiffs | `0x610000` | `0x9E0000` (9.875 MB) | `0xFF0000` |
| `coredump` | data/coredump | `0xFF0000` | `0x010000` (64 KB) | `0x1000000` |

## Dependency Versions
- **Arduino-ESP32**: `3.3.12` (ESP-IDF `v5.5.5`)
- **ArduinoJson**: `7.4.3` (exact pin in `platformio.ini` and `sketch.yaml`)
- **firebase-admin** (operator script only): `13.0.2`

> **Important PlatformIO Pinning Note**:
> `platformio.ini` references the `pioarduino/platform-espressif32` release archive URL. Before freezing a production build, replace `stable/platform-espressif32.zip` with the exact release archive URL corresponding to **Arduino-ESP32 3.3.12** from `https://github.com/sivar2311/platform-espressif32-versions` (never commit an unverified URL).
> Alternatively, `sketch.yaml` + `scripts/build_arduino_cli.sh` pins `esp32:esp32 (3.3.12)` and `ArduinoJson (7.4.3)` directly via `arduino-cli`.

## TLS Root CA Certificates (Required Before Cloud Testing)
By default `include/secrets_ca.h` ships with empty PEM strings and `-DTLS_ALLOW_INSECURE_DEV=0` so HTTPS clients **fail closed** rather than silently disabling TLS verification. Populate authentic public Root CAs with:
```bash
python3 scripts/fetch_ca_bundle.py
```

## Build Steps (PlatformIO)
```bash
python3 scripts/verify_project.py
pio run
pio run -t upload
pio run -t uploadfs
pio device monitor -b 115200
```

## Build Steps (Arduino CLI)
```bash
./scripts/build_arduino_cli.sh
```
