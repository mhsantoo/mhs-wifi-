#pragma once

#include <Arduino.h>
#include "app_version.h"
#include "config_schema.h"

struct AdminSessionEntry {
  bool     active       = false;
  String   token;
  String   csrf;
  String   clientIp;
  uint32_t lastActiveMs = 0;
};

class SecurityAuth {
 public:
  bool begin(const SecretConfig& secrets);

  bool isSetupRequired() const;
  bool setAdminPassword(const String& plainPassword, SecretConfig& sec);
  bool verifyAdminPassword(const String& plainPassword) const;

  // Admin session management (RAM-only CSPRNG tokens)
  bool isRateLimited(const String& clientIp, uint32_t& outRetrySec);
  void recordLoginFailure(const String& clientIp);
  void clearLoginFailures(const String& clientIp);

  bool createSession(const String& clientIp, String& outCookieToken, String& outCsrfToken);
  bool validateSession(const String& cookieHeader, AdminSessionEntry& outEntry);
  bool validateCsrf(const AdminSessionEntry& entry, const String& csrfHeader) const;
  void revokeSession(const String& cookieHeader);
  void revokeAllSessions();

  // Utility crypto helpers
  static String generateRandomHex(size_t numBytes);
  static String generateVoucherCode(const String& prefix, size_t randomLen);
  static bool constantTimeEquals(const String& a, const String& b);
  static String extractCookieValue(const String& cookieHeader, const char* name);

 private:
  String saltHex_;
  String hashHex_;
  AdminSessionEntry sessions_[MAX_ADMIN_SESSIONS];

  struct RateLimitSlot {
    String   ip;
    uint8_t  attempts     = 0;
    uint32_t lockedUntilMs = 0;
    uint32_t lastAttemptMs = 0;
  };
  RateLimitSlot rateSlots_[8];

  static bool pbkdf2Sha256Hex(const String& password, const String& saltHex,
                              uint32_t iterations, String& outHex);
  static bool hexToBytes(const String& hex, uint8_t* out, size_t maxLen, size_t& outLen);
  static String bytesToHex(const uint8_t* data, size_t len);
};
