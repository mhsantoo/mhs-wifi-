# Security Notes — SANTO HOTSPOT v1.0.0

## Protections Implemented
1. **No Embedded Third-Party Secrets**: Zero legacy Firebase URLs, zero hardcoded Telegram relay tokens, zero credit dependencies.
2. **Short-Lived Firebase Tokens**: `idToken` (~1 h TTL) stays exclusively in RAM. Only the revocable `refreshToken` and device-specific credentials live in NVS (`santo_sec`).
3. **Fail-Closed TLS**: Both `FirebaseClient` and `TelegramClient` refuse to connect without valid Root CA PEMs unless `TLS_ALLOW_INSECURE_DEV=1` is explicitly set for local bench debugging.
4. **Admin Authentication**: First-boot setup requires a >=10-char password hashed with PBKDF2-HMAC-SHA256 (10,000 iterations + random 128-bit salt). Sessions use 256-bit CSPRNG `HttpOnly; SameSite=Lax` cookies, CSRF tokens on all POST admin mutations, constant-time comparison, and 5-attempt lockout (60s).
5. **Per-Client Network Enforcement**: Layer 2 lwIP `WIFI_AP_DEF` input hook enforces MAC+IP pairing, blocks IP spoofing, drops external DNS (`53`) & DoT (`853`), and limits unauthenticated clients to `192.168.4.1` and resolved walled-garden IPs.

## Production Hardening Recommendations
- **NVS Encryption / Flash Encryption**: Enable ESP-IDF Flash Encryption + NVS Encryption via a custom `sdkconfig` / eFuse workflow before shipping hardware into untrusted physical locations.
- **Captive Portal HTTP vs HTTPS**: RFC 8908 clients expect `https://` portals on strict OS profiles; plain `http://192.168.4.1` works for local AP administration, so never log into `/admin` over shared/untrusted links. Consider enabling an AP WPA2 password if managing privately.
- **Firebase Rules Deployment**: Deploy `firebase/database.rules.json` via `firebase deploy --only database` and assign `{ "deviceId": "SNT-XXXXXXXXXXXX" }` to each device Auth user via `firebase/scripts/set_claims.mjs`.
- **Single Radio Limits**: Keep `apMaxConn` modest (8–12) for stable STA+AP latency on the ESP32-S3 single 2.4 GHz radio.
