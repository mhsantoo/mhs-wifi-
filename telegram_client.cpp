#include "telegram_client.h"
#include "app_version.h"
#include "secrets_ca.h"

#include <ArduinoJson.h>
#include <HTTPClient.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <string.h>

bool TelegramClient::begin() {
  if (!queue_) queue_ = xQueueCreate(MAX_TG_QUEUE, sizeof(TgJob));
  if (!cfgMtx_) cfgMtx_ = xSemaphoreCreateMutex();
  return queue_ != nullptr && cfgMtx_ != nullptr;
}

void TelegramClient::configure(const AppConfig& cfg, const String& botToken) {
  if (!cfgMtx_) return;
  xSemaphoreTake(cfgMtx_, portMAX_DELAY);
  enabled_  = cfg.tgEnabled;
  chatId_   = cfg.tgChatId;
  botToken_ = botToken;
  xSemaphoreGive(cfgMtx_);
}

bool TelegramClient::isConfigured() const {
  if (!cfgMtx_) return false;
  xSemaphoreTake(cfgMtx_, portMAX_DELAY);
  bool ok = enabled_ && !botToken_.isEmpty() && !chatId_.isEmpty();
  xSemaphoreGive(cfgMtx_);
  return ok;
}

String TelegramClient::lastError() const {
  if (!cfgMtx_) return "";
  xSemaphoreTake(cfgMtx_, portMAX_DELAY);
  String e = lastError_;
  xSemaphoreGive(cfgMtx_);
  return e;
}

bool TelegramClient::enqueueMessage(const String& text) {
  if (!queue_ || !isConfigured() || text.isEmpty()) return false;
  TgJob job{};
  strncpy(job.text, text.c_str(), sizeof(job.text) - 1);
  return xQueueSend(queue_, &job, 0) == pdTRUE;
}

bool TelegramClient::sendTestMessage(const String& botToken, const String& chatId, String& outError) {
  String tok = botToken;
  String cid = chatId;
  if (tok.isEmpty() || cid.isEmpty()) {
    xSemaphoreTake(cfgMtx_, portMAX_DELAY);
    if (tok.isEmpty()) tok = botToken_;
    if (cid.isEmpty()) cid = chatId_;
    xSemaphoreGive(cfgMtx_);
  }
  if (tok.isEmpty() || cid.isEmpty()) {
    outError = "Bot token and Chat ID are required.";
    return false;
  }
  String msg = String(FW_BRAND) + " v" + FW_VERSION + "\nTelegram test notification OK.\nDevice: " + getSantoDeviceId();
  return sendBlocking(tok, cid, msg, outError);
}

void TelegramClient::processQueue() {
  if (!queue_ || WiFi.status() != WL_CONNECTED) return;
  TgJob job{};
  if (xQueueReceive(queue_, &job, 0) != pdTRUE) return;

  String tok, cid;
  bool en = false;
  xSemaphoreTake(cfgMtx_, portMAX_DELAY);
  en  = enabled_;
  tok = botToken_;
  cid = chatId_;
  xSemaphoreGive(cfgMtx_);

  if (!en || tok.isEmpty() || cid.isEmpty()) return;

  String err;
  bool ok = sendBlocking(tok, cid, String(job.text), err);
  xSemaphoreTake(cfgMtx_, portMAX_DELAY);
  lastError_ = ok ? "" : err;
  xSemaphoreGive(cfgMtx_);
  if (!ok) {
    Serial.printf("[TG] Send failed: %s\n", err.c_str());
  }
}

bool TelegramClient::sendBlocking(const String& token, const String& chatId,
                                  const String& text, String& outError) {
  if (WiFi.status() != WL_CONNECTED) {
    outError = "Upstream Wi-Fi is offline.";
    return false;
  }

  WiFiClientSecure tls;
  if (strlen(TELEGRAM_ROOT_CA_PEM) > 0) {
    tls.setCACert(TELEGRAM_ROOT_CA_PEM);
  } else {
#if TLS_ALLOW_INSECURE_DEV
    Serial.println("[TG] WARNING: TLS_ALLOW_INSECURE_DEV=1 — skipping cert verification.");
    tls.setInsecure();
#else
    outError = "Missing TELEGRAM_ROOT_CA_PEM in include/secrets_ca.h (run scripts/fetch_ca_bundle.py).";
    return false;
#endif
  }

  String url = String("https://api.telegram.org/bot") + token + "/sendMessage";
  JsonDocument payload;
  payload["chat_id"] = chatId;
  payload["text"] = text;
  payload["disable_web_page_preview"] = true;

  String body;
  serializeJson(payload, body);

  HTTPClient http;
  http.setTimeout(8000);
  if (!http.begin(tls, url)) {
    outError = "HTTP begin failed.";
    return false;
  }
  http.addHeader("Content-Type", "application/json");
  int code = http.POST(body);
  lastHttpCode_ = code;
  http.end();

  if (code >= 200 && code < 300) {
    outError = "";
    return true;
  }
  outError = String("Telegram HTTP ") + code;
  return false;
}
