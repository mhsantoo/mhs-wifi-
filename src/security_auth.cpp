#include "security_auth.h"

#include <esp_random.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/version.h>

bool SecurityAuth::begin(const SecretConfig& secrets) {
  saltHex_ = secrets.adminSaltHex;
  hashHex_ = secrets.adminPassHashHex;
  for (auto& s : sessions_) s = AdminSessionEntry{};
  for (auto& r : rateSlots_) r = RateLimitSlot{};
  return true;
}

bool SecurityAuth::isSetupRequired() const {
  return saltHex_.isEmpty() || hashHex_.isEmpty();
}

bool SecurityAuth::setAdminPassword(const String& plainPassword, SecretConfig& sec) {
  if (plainPassword.length() < 10) return false;
  String salt = generateRandomHex(16);
  String hash;
  if (!pbkdf2Sha256Hex(plainPassword, salt, PBKDF2_ITERATIONS, hash)) return false;

  saltHex_ = salt;
  hashHex_ = hash;
  sec.adminSaltHex = salt;
  sec.adminPassHashHex = hash;
  revokeAllSessions();
  return true;
}

bool SecurityAuth::verifyAdminPassword(const String& plainPassword) const {
  if (isSetupRequired() || plainPassword.isEmpty()) return false;
  String computed;
  if (!pbkdf2Sha256Hex(plainPassword, saltHex_, PBKDF2_ITERATIONS, computed)) return false;
  return constantTimeEquals(computed, hashHex_);
}

bool SecurityAuth::isRateLimited(const String& clientIp, uint32_t& outRetrySec) {
  uint32_t now = millis();
  outRetrySec = 0;
  for (auto& r : rateSlots_) {
    if (r.ip == clientIp) {
      if (r.lockedUntilMs != 0 && static_cast<int32_t>(r.lockedUntilMs - now) > 0) {
        outRetrySec = (r.lockedUntilMs - now + 999UL) / 1000UL;
        return true;
      }
      if (r.lockedUntilMs != 0 && static_cast<int32_t>(now - r.lockedUntilMs) >= 0) {
        r.lockedUntilMs = 0;
        r.attempts = 0;
      }
      return false;
    }
  }
  return false;
}

void SecurityAuth::recordLoginFailure(const String& clientIp) {
  uint32_t now = millis();
  RateLimitSlot* slot = nullptr;
  RateLimitSlot* oldest = &rateSlots_[0];

  for (auto& r : rateSlots_) {
    if (r.ip == clientIp) { slot = &r; break; }
    if (r.ip.isEmpty() || r.lastAttemptMs < oldest->lastAttemptMs) oldest = &r;
  }
  if (!slot) {
    slot = oldest;
    slot->ip = clientIp;
    slot->attempts = 0;
    slot->lockedUntilMs = 0;
  }
  slot->lastAttemptMs = now;
  slot->attempts++;
  if (slot->attempts >= LOGIN_MAX_ATTEMPTS) {
    slot->lockedUntilMs = now + LOGIN_LOCKOUT_MS;
    slot->attempts = 0;
  }
}

void SecurityAuth::clearLoginFailures(const String& clientIp) {
  for (auto& r : rateSlots_) {
    if (r.ip == clientIp) {
      r = RateLimitSlot{};
      return;
    }
  }
}

bool SecurityAuth::createSession(const String& clientIp, String& outCookieToken,
                                 String& outCsrfToken) {
  uint32_t now = millis();
  AdminSessionEntry* slot = nullptr;
  AdminSessionEntry* oldest = &sessions_[0];

  for (auto& s : sessions_) {
    if (s.active && (now - s.lastActiveMs) > (ADMIN_SESSION_TTL_SEC * 1000UL)) {
      s = AdminSessionEntry{};
    }
    if (!s.active) { slot = &s; break; }
    if (s.lastActiveMs < oldest->lastActiveMs) oldest = &s;
  }
  if (!slot) slot = oldest;

  slot->active       = true;
  slot->token        = generateRandomHex(32);
  slot->csrf         = generateRandomHex(16);
  slot->clientIp     = clientIp;
  slot->lastActiveMs = now;

  outCookieToken = slot->token;
  outCsrfToken   = slot->csrf;
  return true;
}

bool SecurityAuth::validateSession(const String& cookieHeader, AdminSessionEntry& outEntry) {
  String tok = extractCookieValue(cookieHeader, "hs_sess");
  if (tok.length() != 64) return false;

  uint32_t now = millis();
  for (auto& s : sessions_) {
    if (!s.active) continue;
    if ((now - s.lastActiveMs) > (ADMIN_SESSION_TTL_SEC * 1000UL)) {
      s = AdminSessionEntry{};
      continue;
    }
    if (constantTimeEquals(s.token, tok)) {
      s.lastActiveMs = now;
      outEntry = s;
      return true;
    }
  }
  return false;
}

bool SecurityAuth::validateCsrf(const AdminSessionEntry& entry, const String& csrfHeader) const {
  if (!entry.active || entry.csrf.isEmpty() || csrfHeader.isEmpty()) return false;
  return constantTimeEquals(entry.csrf, csrfHeader);
}

void SecurityAuth::revokeSession(const String& cookieHeader) {
  String tok = extractCookieValue(cookieHeader, "hs_sess");
  if (tok.isEmpty()) return;
  for (auto& s : sessions_) {
    if (s.active && constantTimeEquals(s.token, tok)) {
      s = AdminSessionEntry{};
      return;
    }
  }
}

void SecurityAuth::revokeAllSessions() {
  for (auto& s : sessions_) s = AdminSessionEntry{};
}

String SecurityAuth::generateRandomHex(size_t numBytes) {
  if (numBytes == 0 || numBytes > 64) return "";
  uint8_t buf[64];
  esp_fill_random(buf, numBytes);
  return bytesToHex(buf, numBytes);
}

String SecurityAuth::generateVoucherCode(const String& prefix, size_t randomLen) {
  static constexpr const char ALPHABET[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // No 0/O/1/I
  constexpr size_t ALPHA_LEN = sizeof(ALPHABET) - 1;
  if (randomLen < 4) randomLen = 4;
  if (randomLen > 12) randomLen = 12;

  String out = prefix;
  out.toUpperCase();
  for (size_t i = 0; i < randomLen; ++i) {
    uint32_t r = esp_random();
    out += ALPHABET[r % ALPHA_LEN];
  }
  return out;
}

bool SecurityAuth::constantTimeEquals(const String& a, const String& b) {
  if (a.length() != b.length()) return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < a.length(); ++i) {
    diff |= static_cast<uint8_t>(a[i]) ^ static_cast<uint8_t>(b[i]);
  }
  return diff == 0;
}

String SecurityAuth::extractCookieValue(const String& cookieHeader, const char* name) {
  if (cookieHeader.isEmpty() || !name) return "";
  String key = String(name) + "=";
  int start = 0;
  while (start < static_cast<int>(cookieHeader.length())) {
    int semi = cookieHeader.indexOf(';', start);
    String part = (semi == -1)
      ? cookieHeader.substring(start)
      : cookieHeader.substring(start, semi);
    part.trim();
    if (part.startsWith(key)) {
      return part.substring(key.length());
    }
    if (semi == -1) break;
    start = semi + 1;
  }
  return "";
}

bool SecurityAuth::pbkdf2Sha256Hex(const String& password, const String& saltHex,
                                   uint32_t iterations, String& outHex) {
  uint8_t salt[32];
  size_t saltLen = 0;
  if (!hexToBytes(saltHex, salt, sizeof(salt), saltLen) || saltLen == 0) return false;

  uint8_t derived[32];
  int rc = -1;

#if defined(MBEDTLS_VERSION_MAJOR) && (MBEDTLS_VERSION_MAJOR >= 3)
  rc = mbedtls_pkcs5_pbkdf2_hmac_ext(
      MBEDTLS_MD_SHA256,
      reinterpret_cast<const unsigned char*>(password.c_str()),
      password.length(),
      salt, saltLen,
      iterations,
      sizeof(derived), derived);
#else
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (info && mbedtls_md_setup(&ctx, info, 1) == 0) {
    rc = mbedtls_pkcs5_pbkdf2_hmac(
        &ctx,
        reinterpret_cast<const unsigned char*>(password.c_str()),
        password.length(),
        salt, saltLen,
        iterations,
        sizeof(derived), derived);
  }
  mbedtls_md_free(&ctx);
#endif

  if (rc != 0) return false;
  outHex = bytesToHex(derived, sizeof(derived));
  return true;
}

bool SecurityAuth::hexToBytes(const String& hex, uint8_t* out, size_t maxLen, size_t& outLen) {
  outLen = 0;
  if (hex.length() % 2 != 0) return false;
  size_t count = hex.length() / 2;
  if (count > maxLen) return false;
  for (size_t i = 0; i < count; ++i) {
    unsigned int byteVal = 0;
    if (sscanf(hex.c_str() + (i * 2), "%02x", &byteVal) != 1) return false;
    out[i] = static_cast<uint8_t>(byteVal);
  }
  outLen = count;
  return true;
}

String SecurityAuth::bytesToHex(const uint8_t* data, size_t len) {
  static constexpr const char HEX_DIGITS[] = "0123456789abcdef";
  String out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out += HEX_DIGITS[(data[i] >> 4) & 0x0FU];
    out += HEX_DIGITS[data[i] & 0x0FU];
  }
  return out;
}
