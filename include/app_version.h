#pragma once

#include <Arduino.h>

// Hard target guard: SANTO HOTSPOT v1.0.0 targets ESP32-S3 N16R8 ONLY.
#if !defined(CONFIG_IDF_TARGET_ESP32S3) && !defined(ARDUINO_ESP32S3_DEV) && !defined(ESP32S3)
#error "SANTO HOTSPOT v1.0.0 supports ESP32-S3 N16R8 only."
#endif

#ifndef FW_BRAND
#define FW_BRAND "SANTO HOTSPOT"
#endif

#ifndef FW_VERSION
#define FW_VERSION "1.0.0"
#endif

#ifndef DEVICE_ID_PREFIX
#define DEVICE_ID_PREFIX "SNT"
#endif

#ifndef ENABLE_LWIP_L2_FILTER
#define ENABLE_LWIP_L2_FILTER 1
#endif

#ifndef TLS_ALLOW_INSECURE_DEV
#define TLS_ALLOW_INSECURE_DEV 0
#endif

// Hardware pins (ESP32-S3 N16R8 DevKitC-1 compatible)
constexpr uint8_t PIN_STATUS_LED    = 2;   // D2 LED: solid=WAN OK, slow=AP only, fast=resetting
constexpr uint8_t PIN_RESET_BTN     = 0;   // BOOT button: 5s=config reset, 10s=full wipe

// Reset hold thresholds (milliseconds)
constexpr uint32_t BTN_CONFIG_RESET_MS = 5000UL;
constexpr uint32_t BTN_FULL_RESET_MS   = 10000UL;

// Network topology constants
constexpr uint16_t HTTP_PORT        = 80;
constexpr uint16_t DNS_PORT         = 53;
constexpr uint8_t  AP_SUBNET_A      = 192;
constexpr uint8_t  AP_SUBNET_B      = 168;
constexpr uint8_t  AP_SUBNET_C      = 4;
constexpr uint8_t  AP_GW_OCTET      = 1;
constexpr uint8_t  AP_LEASE_START   = 10;

// Operational capacity caps (bounded to protect internal SRAM)
constexpr size_t MAX_PLANS          = 16;
constexpr size_t MAX_VOUCHERS       = 500;
constexpr size_t MAX_ORDERS         = 200;
constexpr size_t MAX_TRIALS         = 250;
constexpr size_t MAX_WHITELIST      = 100;
constexpr size_t MAX_BLACKLIST      = 100;
constexpr size_t MAX_SESSIONS       = 40;
constexpr size_t MAX_ADMIN_SESSIONS = 4;
constexpr size_t MAX_WALLED_IPS     = 64;
constexpr size_t MAX_TG_QUEUE       = 16;

// Session & auth timing constants
constexpr uint32_t ADMIN_SESSION_TTL_SEC = 1800UL;   // 30 minutes idle timeout
constexpr uint32_t LOGIN_LOCKOUT_MS      = 60000UL;  // 60s lockout after max failures
constexpr uint8_t  LOGIN_MAX_ATTEMPTS    = 5;
constexpr uint32_t PBKDF2_ITERATIONS     = 10000UL;  // Tuned for ESP32-S3 (~80-150ms)

// NTP servers
static constexpr const char* NTP_SERVER_1 = "time.google.com";
static constexpr const char* NTP_SERVER_2 = "pool.ntp.org";

// Helper returning deterministic unique ID: SNT-XXXXXXXXXXXX (derived from eFuse MAC)
String getSantoDeviceId();
