# SANTO HOTSPOT v1.0.0 — ESP32-S3 N16R8 Firmware

Standalone, offline-first Wi-Fi captive portal and voucher hotspot firmware targeting **ESP32-S3 N16R8 (16 MB Flash DIO / 8 MB OPI PSRAM)** exclusively.

## Key Capabilities
- **Target Guard**: Hard compile-time guard enforcing ESP32-S3 (`CONFIG_IDF_TARGET_ESP32S3`).
- **Offline-First Storage**: Atomic JSON datasets in LittleFS (`spiffs` partition, 9.875 MB) + secrets in NVS (`santo_sec` namespace).
- **Per-Client Enforcement**:
  - Layer 2 lwIP `WIFI_AP_DEF` netif input filter (`src/captive_firewall.cpp`) with spinlock-protected MAC+IP binding, anti-spoofing drop, DoT (`TCP/853`) and external DNS (`53`) blocking pre-auth, and dynamic walled-garden IP allowlist.
  - Non-blocking multiplexed selective DNS server (`UDP/53`, TTL=5s pre-auth, NODATA on AAAA pre-auth).
  - DHCP Option 114 (`ESP_NETIF_CAPTIVEPORTAL_URI`) + RFC 8908 `/capport` + OS probe endpoints.
- **Security**:
  - First-boot admin setup with PBKDF2-HMAC-SHA256 (10,000 iterations, random 128-bit salt).
  - `HttpOnly; SameSite=Lax` CSPRNG session cookies, CSRF token enforcement on mutating endpoints, login rate-limiting.
  - Write-only secret handling (`fbAuthPass`, `tgBotToken` never returned by GET APIs).
- **Owner-Owned Cloud & Alerts**:
  - **Firebase Auth + RTDB**: Uses short-lived ID tokens in RAM + revocable `refreshToken` in NVS. Strictly scoped per-device RTDB rules (`firebase/database.rules.json`). No Service Account keys on hardware.
  - **Telegram Bot API**: Single owner-configured bot & chat ID. Zero third-party relays, zero hardcoded relay tokens, zero credit systems.
- **Portal & Admin UI**:
  - Bilingual (English / Bangla) captive portal (`web_src/index.html`) — zero external CDNs.
  - Full admin dashboard (`web_src/admin.html`) — clients, vouchers (single/batch), plans, manual MFS orders (bKash/Nagad/Rocket/Cash), whitelist/blacklist, Wi-Fi scan/connect, Firebase, Telegram, portal settings, reboot/reset.

## Quick Start
1. Populate authentic Root CAs:
   ```bash
   python3 scripts/fetch_ca_bundle.py
   ```
2. Compress web assets and run static checks:
   ```bash
   python3 scripts/compress_web.py
   python3 scripts/verify_project.py
   ```
3. Build & flash with PlatformIO (after locking exact pioarduino tag — see `BUILD.md`):
   ```bash
   pio run -t upload
   pio run -t uploadfs
   ```
4. Connect to the **`SANTO HOTSPOT`** Wi-Fi AP, open `http://192.168.4.1/admin`, and complete first-time password setup.

## Repository Layout
- `include/` — Consistent headers, schemas, and compile-time target guards.
- `src/` — Complete C++ firmware modules.
- `web_src/` — Editable offline-ready HTML/CSS/JS sources.
- `data/www/` — Pre-gzipped LittleFS web assets (`index.html.gz`, `admin.html.gz`).
- `firebase/` — Strict RTDB rules + Node.js operator custom-claims script.
- `scripts/` — Web compressor, CA bundle fetcher, static verifier, Arduino CLI build script.
- `partitions.csv` — Verified 16 MB flash layout.
