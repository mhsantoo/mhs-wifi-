#pragma once

#include <Arduino.h>
#include <vector>
#include "config_schema.h"
#include "storage_fs.h"

struct DhcpClientBinding {
  String   mac;
  uint32_t ipNetOrder = 0;
  uint32_t lastSeenMs = 0;
};

class SessionManager {
 public:
  bool begin(StorageManager& storage, const AppConfig& cfg);
  void updateConfig(const AppConfig& cfg);
  void tick(); // Periodic expiration sweep + deferred atomic saves

  // DHCP/AP MAC <-> IP mapping
  void registerClientBinding(const uint8_t mac[6], uint32_t ipNetOrder);
  void removeClientBinding(const uint8_t mac[6]);
  bool lookupMacByIp(uint32_t ipNetOrder, String& outMac) const;
  bool lookupIpByMac(const String& mac, uint32_t& outIpNet) const;

  // Authorization checks
  bool isClientAuthorizedByIp(uint32_t ipNetOrder, ActiveSession* outSession = nullptr) const;
  bool isClientBlacklisted(const String& mac) const;
  bool isClientWhitelisted(const String& mac) const;
  bool findActiveByMac(const String& mac, ActiveSession& outSession) const;
  bool findActiveByIp(uint32_t ipNetOrder, ActiveSession& outSession) const;
  void pushAllToFirewall();

  // Captive portal flows
  bool redeemVoucher(const String& rawCode, const String& mac, uint32_t ipNetOrder,
                     ActiveSession& outSession, String& outError);
  bool startFreeTrial(const String& mac, uint32_t ipNetOrder,
                      ActiveSession& outSession, String& outError);
  bool canUseFreeTrial(const String& mac, uint32_t& outCooldownRemSec) const;
  bool submitOrder(const String& planId, const String& method, const String& senderPhone,
                   const String& trxId, const String& mac, uint32_t ipNetOrder,
                   PaymentOrder& outOrder, String& outError);

  // Admin CRUD: Plans
  std::vector<Plan> getPlans() const;
  bool findPlan(const String& id, Plan& outPlan) const;
  bool upsertPlan(const Plan& plan, String& outError);
  bool deletePlan(const String& id);

  // Admin CRUD: Vouchers
  std::vector<Voucher> getVouchers(const String& statusFilter = "") const;
  bool generateVouchers(const String& planId, uint16_t count, const String& prefix,
                        uint8_t randLen, const String& note,
                        std::vector<Voucher>& outCreated, String& outError);
  bool voucherAction(const String& code, const String& action, String& outError);
  void markVoucherSynced(const String& code);

  // Admin CRUD: Orders
  std::vector<PaymentOrder> getOrders() const;
  bool orderAction(const String& orderId, const String& action,
                   PaymentOrder& outUpdated, String& outError);
  void markOrderSynced(const String& orderId);

  // Admin CRUD: Whitelist / Blacklist / Active sessions
  std::vector<ListEntry> getWhitelist() const;
  bool upsertWhitelist(const String& mac, const String& label, String& outError);
  bool deleteWhitelist(const String& mac);

  std::vector<ListEntry> getBlacklist() const;
  bool upsertBlacklist(const String& mac, const String& reason, String& outError);
  bool deleteBlacklist(const String& mac);

  std::vector<ActiveSession> getActiveSessions() const;
  std::vector<DhcpClientBinding> getClientBindings() const;
  bool kickClientByMac(const String& mac);

  // Dashboard metrics
  uint32_t countUnusedVouchers() const;
  uint32_t countActiveVouchers() const;
  uint32_t countPendingOrders() const;
  uint32_t totalApprovedRevenueBdt() const;

 private:
  StorageManager* storage_ = nullptr;
  AppConfig cfg_;
  mutable SemaphoreHandle_t mtx_ = nullptr;

  std::vector<Plan> plans_;
  std::vector<Voucher> vouchers_;
  std::vector<PaymentOrder> orders_;
  std::vector<TrialRecord> trials_;
  std::vector<ListEntry> whitelist_;
  std::vector<ListEntry> blacklist_;
  std::vector<ActiveSession> sessions_;
  std::vector<DhcpClientBinding> bindings_;

  bool dirtyVouchers_  = false;
  bool dirtyOrders_    = false;
  bool dirtyTrials_    = false;
  bool dirtySessions_  = false;
  uint32_t lastSweepMs_ = 0;
  uint32_t lastFlushMs_ = 0;

  void syncEntryToFirewallLocked(const String& mac, uint32_t ipNetOrder);
  void flushDirtyLocked(bool force);
  String makeOrderIdLocked() const;
};
