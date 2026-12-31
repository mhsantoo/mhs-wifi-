#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

#include "app_version.h"
#include "config_schema.h"
#include "storage_fs.h"
#include "security_auth.h"
#include "session_mgr.h"
#include "wifi_napt.h"
#include "dhcp_dns.h"
#include "firebase_client.h"
#include "telegram_client.h"
#include "health_monitor.h"
#include "http_portal.h"

namespace {
StorageManager   g_storage;
SecurityAuth     g_auth;
SessionManager   g_sessions;
WifiNaptManager  g_wifi;
DhcpDnsServer    g_dns;
FirebaseClient   g_firebase;
TelegramClient   g_telegram;
HealthMonitor    g_health;
HttpPortalServer g_http;

AppConfig        g_cfg;
SecretConfig     g_secrets;

void dnsTaskFunc(void* /*arg*/) {
  for (;;) {
    g_dns.tick();
    vTaskDelay(pdMS_TO_TICKS(2));
  }
}

void cloudWorkerTaskFunc(void* /*arg*/) {
  for (;;) {
    g_firebase.tick();
    g_telegram.processQueue();
    vTaskDelay(pdMS_TO_TICKS(100));
  }
}
} // namespace

void appSetup() {
  Serial.begin(115200);
  delay(400);
  Serial.println();
  Serial.println("===========================================");
  Serial.printf("  %s v%s\n", FW_BRAND, FW_VERSION);
  Serial.printf("  Device ID : %s\n", getSantoDeviceId().c_str());
  Serial.printf("  Chip      : %s (rev %d)\n", ESP.getChipModel(), ESP.getChipRevision());
  Serial.printf("  Flash     : %u MB | PSRAM: %u MB\n",
                ESP.getFlashChipSize() / (1024U * 1024U),
                ESP.getPsramSize() / (1024U * 1024U));
  Serial.println("===========================================");

  if (ESP.getFlashChipSize() < 16U * 1024U * 1024U) {
    Serial.println("[BOOT] WARNING: Flash < 16MB detected. Verify ESP32-S3 N16R8 hardware.");
  }
  if (ESP.getPsramSize() == 0) {
    Serial.println("[BOOT] WARNING: PSRAM not detected. Verify OPI PSRAM build flag.");
  }

  g_storage.begin();
  g_storage.loadConfig(g_cfg);
  g_storage.loadSecrets(g_secrets);

  g_auth.begin(g_secrets);
  g_sessions.begin(g_storage, g_cfg);
  g_telegram.begin();
  g_telegram.configure(g_cfg, g_secrets.tgBotToken);

  g_wifi.begin(g_cfg, g_sessions);
  g_sessions.pushAllToFirewall();
  g_dns.begin(g_sessions, g_wifi, g_cfg);
  g_firebase.begin(g_storage, g_sessions, g_wifi, getSantoDeviceId());
  g_firebase.updateConfig(g_cfg, g_secrets);
  g_health.begin(g_storage, g_wifi, g_telegram, g_cfg);

  g_http.begin(g_storage, g_auth, g_sessions, g_wifi, g_dns,
               g_firebase, g_telegram, g_health, g_cfg, g_secrets);

  // Pin selective DNS loop on Core 0 (networking core)
  xTaskCreatePinnedToCore(dnsTaskFunc, "santo_dns", 6144, nullptr, 3, nullptr, 0);

  // Pin TLS Firebase & Telegram jobs on Core 1 so portal HTTP stays responsive
  xTaskCreatePinnedToCore(cloudWorkerTaskFunc, "santo_cloud", 12288, nullptr, 1, nullptr, 1);

  if (g_cfg.tgNotifyDevices) {
    g_telegram.enqueueMessage(String(FW_BRAND) + " v" + FW_VERSION + " booted\nID: " + getSantoDeviceId());
  }
  Serial.println("[BOOT] SANTO HOTSPOT ready.");
}

void appLoop() {
  uint32_t t0 = millis();
  g_http.tick();
  g_sessions.tick();
  g_wifi.tick();
  g_health.tick();
  uint32_t elapsed = millis() - t0;
  g_health.recordLoopLatency(elapsed);
  vTaskDelay(pdMS_TO_TICKS(2));
}

#ifndef ARDUINO_INO_BUILD
void setup() {
  appSetup();
}

void loop() {
  appLoop();
}
#endif
