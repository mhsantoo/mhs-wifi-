#pragma once

#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include "config_schema.h"

/**
 * Single owner-configured Telegram Bot API client.
 * Zero legacy Telegram relay or third-party reporting exists in this module.
 */
class TelegramClient {
 public:
  bool begin();
  void configure(const AppConfig& cfg, const String& botToken);

  bool enqueueMessage(const String& text);
  bool sendTestMessage(const String& botToken, const String& chatId, String& outError);
  void processQueue(); // Call from Core 1 worker task only

  bool isConfigured() const;
  int lastHttpCode() const { return lastHttpCode_; }
  String lastError() const;

 private:
  struct TgJob {
    char text[512];
  };

  QueueHandle_t queue_ = nullptr;
  SemaphoreHandle_t cfgMtx_ = nullptr;
  bool enabled_ = false;
  String botToken_;
  String chatId_;
  volatile int lastHttpCode_ = 0;
  String lastError_;

  bool sendBlocking(const String& token, const String& chatId,
                    const String& text, String& outError);
};
