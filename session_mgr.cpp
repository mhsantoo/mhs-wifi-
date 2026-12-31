#include "session_mgr.h"
#include "captive_firewall.h"
#include "security_auth.h"

namespace {
class LockGuard {
 public:
  explicit LockGuard(SemaphoreHandle_t m) : m_(m) {
    if (m_) xSemaphoreTake(m_, portMAX_DELAY);
  }
  ~LockGuard() {
    if (m_) xSemaphoreGive(m_);
  }
 private:
  SemaphoreHandle_t m_;
};
} // namespace

bool SessionManager::begin(StorageManager& storage, const AppConfig& cfg) {
  storage_ = &storage;
  cfg_ = cfg;
  if (!mtx_) mtx_ = xSemaphoreCreateMutex();

  LockGuard g(mtx_);
  storage_->loadPlans(plans_);
  storage_->loadVouchers(vouchers_);
  storage_->loadOrders(orders_);
  storage_->loadTrials(trials_);
  storage_->loadWhitelist(whitelist_);
  storage_->loadBlacklist(blacklist_);
  storage_->loadSessions(sessions_);

  // Prune already-expired persisted sessions on startup (only once clock synced or epoch==0 never pruned)
  int64_t now = currentEpoch();
  if (now > 1700000000LL) {
    for (auto it = sessions_.begin(); it != sessions_.end(); ) {
      if (it->expiresEpoch > 0 && now >= it->expiresEpoch) {
        it = sessions_.erase(it);
        dirtySessions_ = true;
      } else {
        ++it;
      }
    }
  }
  flushDirtyLocked(true);
  return true;
}

void SessionManager::updateConfig(const AppConfig& cfg) {
  LockGuard g(mtx_);
  cfg_ = cfg;
}

void SessionManager::tick() {
  uint32_t nowMs = millis();
  if (nowMs - lastSweepMs_ < 5000UL) return;
  lastSweepMs_ = nowMs;

  LockGuard g(mtx_);
  int64_t now = currentEpoch();
  bool timeValid = (now > 1700000000LL);

  // Expire vouchers & sessions when NTP time is valid
  if (timeValid) {
    for (auto& v : vouchers_) {
      if (v.status == "active" && v.expiresEpoch > 0 && now >= v.expiresEpoch) {
        v.status = "expired";
        v.syncedCloud = false;
        dirtyVouchers_ = true;
      }
    }
    for (auto it = sessions_.begin(); it != sessions_.end(); ) {
      if (it->expiresEpoch > 0 && now >= it->expiresEpoch) {
        uint8_t mb[6];
        if (parseMacStr(it->mac, mb)) {
          CaptiveFirewall::instance().removeClientByMac(mb);
        }
        it = sessions_.erase(it);
        dirtySessions_ = true;
      } else {
        ++it;
      }
    }
  }

  CaptiveFirewall::instance().sweepExpired();
  flushDirtyLocked(false);
}

void SessionManager::flushDirtyLocked(bool force) {
  uint32_t nowMs = millis();
  if (!force && (nowMs - lastFlushMs_ < 15000UL)) return;
  bool any = dirtyVouchers_ || dirtyOrders_ || dirtyTrials_ || dirtySessions_;
  if (!any) return;

  if (dirtyVouchers_) { storage_->saveVouchers(vouchers_); dirtyVouchers_ = false; }
  if (dirtyOrders_)   { storage_->saveOrders(orders_);     dirtyOrders_ = false; }
  if (dirtyTrials_)   { storage_->saveTrials(trials_);     dirtyTrials_ = false; }
  if (dirtySessions_) { storage_->saveSessions(sessions_); dirtySessions_ = false; }
  lastFlushMs_ = nowMs;
}

void SessionManager::syncEntryToFirewallLocked(const String& mac, uint32_t ipNetOrder) {
  uint8_t mb[6];
  if (!parseMacStr(mac, mb) || ipNetOrder == 0) return;

  for (const auto& b : blacklist_) {
    if (b.mac == mac) {
      CaptiveFirewall::instance().syncAuthorizedClient(ipNetOrder, mb, true, 0);
      return;
    }
  }
  for (const auto& w : whitelist_) {
    if (w.mac == mac) {
      CaptiveFirewall::instance().syncAuthorizedClient(ipNetOrder, mb, false, 0);
      return;
    }
  }
  int64_t now = currentEpoch();
  for (const auto& s : sessions_) {
    if (s.mac == mac) {
      bool valid = (s.expiresEpoch == 0) || (now < 1700000000LL) || (now < s.expiresEpoch);
      if (valid) {
        CaptiveFirewall::instance().syncAuthorizedClient(ipNetOrder, mb, false, s.expiresEpoch);
        return;
      }
    }
  }
  CaptiveFirewall::instance().removeClientByMac(mb);
}

void SessionManager::registerClientBinding(const uint8_t mac[6], uint32_t ipNetOrder) {
  String macStr = macBytesToStr(mac);
  LockGuard g(mtx_);

  bool updated = false;
  for (auto& b : bindings_) {
    if (b.mac == macStr) {
      b.ipNetOrder = ipNetOrder;
      b.lastSeenMs = millis();
      updated = true;
      break;
    }
  }
  if (!updated) {
    if (bindings_.size() >= 64) bindings_.erase(bindings_.begin());
    bindings_.push_back({macStr, ipNetOrder, millis()});
  }

  // If this MAC already has an active session (e.g., renewed DHCP lease), update its IP
  for (auto& s : sessions_) {
    if (s.mac == macStr && s.ipAddr != ipNetOrder) {
      s.ipAddr = ipNetOrder;
      s.ipStr = formatIpU32(ipNetOrder);
      s.lastSeenMs = millis();
      dirtySessions_ = true;
    }
  }
  syncEntryToFirewallLocked(macStr, ipNetOrder);
}

void SessionManager::removeClientBinding(const uint8_t mac[6]) {
  String macStr = macBytesToStr(mac);
  LockGuard g(mtx_);
  for (auto it = bindings_.begin(); it != bindings_.end(); ) {
    if (it->mac == macStr) it = bindings_.erase(it);
    else ++it;
  }
  CaptiveFirewall::instance().removeClientByMac(mac);
}

bool SessionManager::lookupMacByIp(uint32_t ipNetOrder, String& outMac) const {
  LockGuard g(mtx_);
  for (const auto& b : bindings_) {
    if (b.ipNetOrder == ipNetOrder) {
      outMac = b.mac;
      return true;
    }
  }
  return false;
}

bool SessionManager::lookupIpByMac(const String& mac, uint32_t& outIpNet) const {
  String norm = normalizeMac(mac);
  LockGuard g(mtx_);
  for (const auto& b : bindings_) {
    if (b.mac == norm) {
      outIpNet = b.ipNetOrder;
      return true;
    }
  }
  return false;
}

void SessionManager::pushAllToFirewall() {
  LockGuard g(mtx_);
  CaptiveFirewall::instance().clearAllClients();
  for (const auto& b : bindings_) {
    syncEntryToFirewallLocked(b.mac, b.ipNetOrder);
  }
}

bool SessionManager::isClientBlacklisted(const String& mac) const {
  String norm = normalizeMac(mac);
  LockGuard g(mtx_);
  for (const auto& e : blacklist_) if (e.mac == norm) return true;
  return false;
}

bool SessionManager::isClientWhitelisted(const String& mac) const {
  String norm = normalizeMac(mac);
  LockGuard g(mtx_);
  for (const auto& e : whitelist_) if (e.mac == norm) return true;
  return false;
}

bool SessionManager::isClientAuthorizedByIp(uint32_t ipNetOrder, ActiveSession* outSession) const {
  LockGuard g(mtx_);
  String mac;
  for (const auto& b : bindings_) {
    if (b.ipNetOrder == ipNetOrder) { mac = b.mac; break; }
  }
  if (!mac.isEmpty()) {
    for (const auto& bl : blacklist_) if (bl.mac == mac) return false;
    for (const auto& wl : whitelist_) {
      if (wl.mac == mac) {
        if (outSession) {
          outSession->mac = mac;
          outSession->ipAddr = ipNetOrder;
          outSession->ipStr = formatIpU32(ipNetOrder);
          outSession->source = "whitelist";
          outSession->refCode = "WHITELIST";
          outSession->planName = wl.label.isEmpty() ? "Whitelisted" : wl.label;
          outSession->expiresEpoch = 0;
        }
        return true;
      }
    }
  }

  int64_t now = currentEpoch();
  for (const auto& s : sessions_) {
    if ((s.ipAddr == ipNetOrder) && (mac.isEmpty() || s.mac == mac)) {
      bool valid = (s.expiresEpoch == 0) || (now < 1700000000LL) || (now < s.expiresEpoch);
      if (valid) {
        if (outSession) *outSession = s;
        return true;
      }
    }
  }
  return false;
}

bool SessionManager::findActiveByMac(const String& mac, ActiveSession& outSession) const {
  String norm = normalizeMac(mac);
  LockGuard g(mtx_);
  for (const auto& wl : whitelist_) {
    if (wl.mac == norm) {
      outSession.mac = norm;
      outSession.source = "whitelist";
      outSession.refCode = "WHITELIST";
      outSession.planName = wl.label.isEmpty() ? "Whitelisted" : wl.label;
      outSession.expiresEpoch = 0;
      return true;
    }
  }
  int64_t now = currentEpoch();
  for (const auto& s : sessions_) {
    if (s.mac == norm) {
      if (s.expiresEpoch == 0 || now < 1700000000LL || now < s.expiresEpoch) {
        outSession = s;
        return true;
      }
    }
  }
  return false;
}

bool SessionManager::findActiveByIp(uint32_t ipNetOrder, ActiveSession& outSession) const {
  return isClientAuthorizedByIp(ipNetOrder, &outSession);
}

bool SessionManager::redeemVoucher(const String& rawCode, const String& mac,
                                   uint32_t ipNetOrder, ActiveSession& outSession,
                                   String& outError) {
  String code = rawCode;
  code.trim();
  code.toUpperCase();
  String normMac = normalizeMac(mac);

  if (code.length() < 4) { outError = "Invalid voucher code."; return false; }
  if (!isValidMac(normMac)) { outError = "Client MAC not detected yet; reconnect Wi-Fi."; return false; }

  LockGuard g(mtx_);
  for (const auto& bl : blacklist_) {
    if (bl.mac == normMac) { outError = "This device is blocked."; return false; }
  }

  Voucher* found = nullptr;
  for (auto& v : vouchers_) {
    if (v.code == code) { found = &v; break; }
  }
  if (!found) { outError = "Voucher code not found."; return false; }
  if (found->status == "revoked") { outError = "Voucher has been revoked."; return false; }
  if (found->status == "expired") { outError = "Voucher has expired."; return false; }

  int64_t now = currentEpoch();
  if (found->status == "active") {
    if (found->boundMac != normMac) {
      outError = "Voucher is already bound to another device.";
      return false;
    }
    if (found->expiresEpoch > 0 && now > 1700000000LL && now >= found->expiresEpoch) {
      found->status = "expired";
      dirtyVouchers_ = true;
      flushDirtyLocked(true);
      outError = "Voucher has expired.";
      return false;
    }
  } else if (found->status == "unused") {
    found->status = "active";
    found->boundMac = normMac;
    found->activatedEpoch = now;
    found->expiresEpoch = (now > 1700000000LL) ? (now + static_cast<int64_t>(found->durationSec)) : 0;
    found->syncedCloud = false;
    dirtyVouchers_ = true;
  }

  String planName = found->planId;
  for (const auto& p : plans_) {
    if (p.id == found->planId) { planName = p.name; break; }
  }

  ActiveSession sess;
  sess.mac          = normMac;
  sess.ipAddr       = ipNetOrder;
  sess.ipStr        = formatIpU32(ipNetOrder);
  sess.source       = "voucher";
  sess.refCode      = found->code;
  sess.planName     = planName;
  sess.startedEpoch = found->activatedEpoch;
  sess.expiresEpoch = found->expiresEpoch;
  sess.lastSeenMs   = millis();

  bool replaced = false;
  for (auto& s : sessions_) {
    if (s.mac == normMac) { s = sess; replaced = true; break; }
  }
  if (!replaced) {
    if (sessions_.size() >= MAX_SESSIONS) sessions_.erase(sessions_.begin());
    sessions_.push_back(sess);
  }
  dirtySessions_ = true;
  flushDirtyLocked(true);
  syncEntryToFirewallLocked(normMac, ipNetOrder);

  outSession = sess;
  return true;
}

bool SessionManager::canUseFreeTrial(const String& mac, uint32_t& outCooldownRemSec) const {
  outCooldownRemSec = 0;
  if (!cfg_.freeTrialEnabled) return false;
  String normMac = normalizeMac(mac);
  if (!isValidMac(normMac)) return false;

  LockGuard g(mtx_);
  int64_t now = currentEpoch();
  for (const auto& t : trials_) {
    if (t.mac == normMac) {
      if (now > 1700000000LL && t.lastUsedEpoch > 1700000000LL) {
        int64_t nextAllowed = t.lastUsedEpoch + static_cast<int64_t>(cfg_.freeTrialCooldownS);
        if (now < nextAllowed) {
          outCooldownRemSec = static_cast<uint32_t>(nextAllowed - now);
          return false;
        }
      } else {
        return false; // Clock not synced; allow once per recorded MAC
      }
    }
  }
  return true;
}

bool SessionManager::startFreeTrial(const String& mac, uint32_t ipNetOrder,
                                    ActiveSession& outSession, String& outError) {
  if (!cfg_.freeTrialEnabled) { outError = "Free trial is disabled."; return false; }
  String normMac = normalizeMac(mac);
  if (!isValidMac(normMac)) { outError = "Client MAC not detected yet."; return false; }

  LockGuard g(mtx_);
  for (const auto& bl : blacklist_) {
    if (bl.mac == normMac) { outError = "This device is blocked."; return false; }
  }

  int64_t now = currentEpoch();
  TrialRecord* rec = nullptr;
  for (auto& t : trials_) {
    if (t.mac == normMac) {
      rec = &t;
      if (now > 1700000000LL && t.lastUsedEpoch > 1700000000LL) {
        int64_t nextAllowed = t.lastUsedEpoch + static_cast<int64_t>(cfg_.freeTrialCooldownS);
        if (now < nextAllowed) {
          outError = "Free trial already used. Try again later.";
          return false;
        }
      } else {
        outError = "Free trial already used on this device.";
        return false;
      }
    }
  }
  if (!rec) {
    if (trials_.size() >= MAX_TRIALS) trials_.erase(trials_.begin());
    trials_.push_back({normMac, now, 1});
  } else {
    rec->lastUsedEpoch = now;
    rec->usesCount++;
  }
  dirtyTrials_ = true;

  ActiveSession sess;
  sess.mac          = normMac;
  sess.ipAddr       = ipNetOrder;
  sess.ipStr        = formatIpU32(ipNetOrder);
  sess.source       = "trial";
  sess.refCode      = "TRIAL";
  sess.planName     = "Free Trial";
  sess.startedEpoch = now;
  sess.expiresEpoch = (now > 1700000000LL) ? (now + static_cast<int64_t>(cfg_.freeTrialDurationS)) : 0;
  sess.lastSeenMs   = millis();

  bool replaced = false;
  for (auto& s : sessions_) {
    if (s.mac == normMac) { s = sess; replaced = true; break; }
  }
  if (!replaced) {
    if (sessions_.size() >= MAX_SESSIONS) sessions_.erase(sessions_.begin());
    sessions_.push_back(sess);
  }
  dirtySessions_ = true;
  flushDirtyLocked(true);
  syncEntryToFirewallLocked(normMac, ipNetOrder);

  outSession = sess;
  return true;
}

String SessionManager::makeOrderIdLocked() const {
  return String("ORD-") + SecurityAuth::generateRandomHex(4);
}

bool SessionManager::submitOrder(const String& planId, const String& method,
                                 const String& senderPhone, const String& trxId,
                                 const String& mac, uint32_t ipNetOrder,
                                 PaymentOrder& outOrder, String& outError) {
  String m = method; m.trim();
  String phone = senderPhone; phone.trim();
  String trx = trxId; trx.trim(); trx.toUpperCase();
  String normMac = normalizeMac(mac);

  if (m != "bKash" && m != "Nagad" && m != "Rocket" && m != "Cash") {
    outError = "Unsupported payment method."; return false;
  }
  if (phone.length() < 10 || phone.length() > 16) {
    outError = "Enter a valid sender phone number."; return false;
  }
  if (m != "Cash" && trx.length() < 6) {
    outError = "Enter a valid transaction ID (TrxID)."; return false;
  }

  LockGuard g(mtx_);
  if (isValidMac(normMac)) {
    for (const auto& bl : blacklist_) {
      if (bl.mac == normMac) { outError = "This device is blocked."; return false; }
    }
  }

  const Plan* foundPlan = nullptr;
  for (const auto& p : plans_) {
    if (p.id == planId && p.enabled) { foundPlan = &p; break; }
  }
  if (!foundPlan) { outError = "Selected plan not found."; return false; }

  // Reject duplicate TrxID for non-cash payments
  if (m != "Cash") {
    for (const auto& o : orders_) {
      if (o.trxId == trx && o.status != "rejected") {
        outError = "Transaction ID already submitted.";
        return false;
      }
    }
  }

  PaymentOrder order;
  order.id           = makeOrderIdLocked();
  order.planId       = foundPlan->id;
  order.planName     = foundPlan->name;
  order.amountBdt    = foundPlan->priceBdt;
  order.method       = m;
  order.senderPhone  = phone;
  order.trxId        = trx;
  order.clientMac    = normMac;
  order.clientIp     = formatIpU32(ipNetOrder);
  order.status       = "pending";
  order.createdEpoch = currentEpoch();
  order.updatedEpoch = order.createdEpoch;
  order.syncedCloud  = false;

  if (orders_.size() >= MAX_ORDERS) orders_.erase(orders_.begin());
  orders_.push_back(order);
  dirtyOrders_ = true;
  flushDirtyLocked(true);

  outOrder = order;
  return true;
}

std::vector<Plan> SessionManager::getPlans() const {
  LockGuard g(mtx_);
  return plans_;
}

bool SessionManager::findPlan(const String& id, Plan& outPlan) const {
  LockGuard g(mtx_);
  for (const auto& p : plans_) {
    if (p.id == id) { outPlan = p; return true; }
  }
  return false;
}

bool SessionManager::upsertPlan(const Plan& plan, String& outError) {
  if (plan.id.isEmpty() || plan.name.isEmpty()) {
    outError = "Plan id and name are required."; return false;
  }
  if (plan.durationSec < 60) {
    outError = "Duration must be at least 60 seconds."; return false;
  }
  LockGuard g(mtx_);
  for (auto& p : plans_) {
    if (p.id == plan.id) {
      p = plan;
      return storage_->savePlans(plans_);
    }
  }
  if (plans_.size() >= MAX_PLANS) {
    outError = "Maximum number of plans reached."; return false;
  }
  plans_.push_back(plan);
  return storage_->savePlans(plans_);
}

bool SessionManager::deletePlan(const String& id) {
  LockGuard g(mtx_);
  for (auto it = plans_.begin(); it != plans_.end(); ++it) {
    if (it->id == id) {
      plans_.erase(it);
      return storage_->savePlans(plans_);
    }
  }
  return false;
}

std::vector<Voucher> SessionManager::getVouchers(const String& statusFilter) const {
  LockGuard g(mtx_);
  if (statusFilter.isEmpty() || statusFilter == "all") return vouchers_;
  std::vector<Voucher> res;
  for (const auto& v : vouchers_) {
    if (v.status == statusFilter) res.push_back(v);
  }
  return res;
}

bool SessionManager::generateVouchers(const String& planId, uint16_t count,
                                      const String& prefix, uint8_t randLen,
                                      const String& note, std::vector<Voucher>& outCreated,
                                      String& outError) {
  if (count == 0 || count > 50) {
    outError = "Count must be between 1 and 50."; return false;
  }
  LockGuard g(mtx_);
  const Plan* found = nullptr;
  for (const auto& p : plans_) {
    if (p.id == planId) { found = &p; break; }
  }
  if (!found) { outError = "Plan not found."; return false; }
  if (vouchers_.size() + count > MAX_VOUCHERS) {
    outError = "Voucher storage limit reached; purge expired/used vouchers first.";
    return false;
  }

  outCreated.clear();
  int64_t now = currentEpoch();
  for (uint16_t i = 0; i < count; ++i) {
    String code;
    for (int tries = 0; tries < 20; ++tries) {
      code = SecurityAuth::generateVoucherCode(prefix, randLen);
      bool dup = false;
      for (const auto& v : vouchers_) if (v.code == code) { dup = true; break; }
      if (!dup) break;
    }
    Voucher v;
    v.code         = code;
    v.planId       = found->id;
    v.durationSec  = found->durationSec;
    v.priceBdt     = found->priceBdt;
    v.status       = "unused";
    v.note         = note;
    v.createdEpoch = now;
    v.syncedCloud  = false;
    vouchers_.push_back(v);
    outCreated.push_back(v);
  }
  dirtyVouchers_ = true;
  flushDirtyLocked(true);
  return true;
}

bool SessionManager::voucherAction(const String& code, const String& action, String& outError) {
  String c = code; c.trim(); c.toUpperCase();
  LockGuard g(mtx_);
  for (auto it = vouchers_.begin(); it != vouchers_.end(); ++it) {
    if (it->code != c) continue;
    if (action == "delete") {
      String boundMac = it->boundMac;
      vouchers_.erase(it);
      for (auto sit = sessions_.begin(); sit != sessions_.end(); ) {
        if (sit->refCode == c) {
          uint8_t mb[6];
          if (parseMacStr(sit->mac, mb)) CaptiveFirewall::instance().removeClientByMac(mb);
          sit = sessions_.erase(sit);
          dirtySessions_ = true;
        } else ++sit;
      }
      dirtyVouchers_ = true;
      flushDirtyLocked(true);
      return true;
    } else if (action == "revoke") {
      it->status = "revoked";
      it->syncedCloud = false;
      for (auto sit = sessions_.begin(); sit != sessions_.end(); ) {
        if (sit->refCode == c) {
          uint8_t mb[6];
          if (parseMacStr(sit->mac, mb)) CaptiveFirewall::instance().removeClientByMac(mb);
          sit = sessions_.erase(sit);
          dirtySessions_ = true;
        } else ++sit;
      }
      dirtyVouchers_ = true;
      flushDirtyLocked(true);
      return true;
    } else if (action == "reset") {
      it->status = "unused";
      it->boundMac = "";
      it->activatedEpoch = 0;
      it->expiresEpoch = 0;
      it->syncedCloud = false;
      dirtyVouchers_ = true;
      flushDirtyLocked(true);
      return true;
    }
    outError = "Unknown action.";
    return false;
  }
  outError = "Voucher not found.";
  return false;
}

void SessionManager::markVoucherSynced(const String& code) {
  LockGuard g(mtx_);
  for (auto& v : vouchers_) {
    if (v.code == code) {
      v.syncedCloud = true;
      dirtyVouchers_ = true;
      return;
    }
  }
}

std::vector<PaymentOrder> SessionManager::getOrders() const {
  LockGuard g(mtx_);
  return orders_;
}

bool SessionManager::orderAction(const String& orderId, const String& action,
                                 PaymentOrder& outUpdated, String& outError) {
  LockGuard g(mtx_);
  for (auto it = orders_.begin(); it != orders_.end(); ++it) {
    if (it->id != orderId) continue;

    if (action == "delete") {
      outUpdated = *it;
      orders_.erase(it);
      dirtyOrders_ = true;
      flushDirtyLocked(true);
      return true;
    } else if (action == "reject") {
      it->status = "rejected";
      it->updatedEpoch = currentEpoch();
      it->syncedCloud = false;
      outUpdated = *it;
      dirtyOrders_ = true;
      flushDirtyLocked(true);
      return true;
    } else if (action == "approve") {
      if (it->status == "approved") {
        outUpdated = *it;
        return true;
      }
      const Plan* foundPlan = nullptr;
      for (const auto& p : plans_) if (p.id == it->planId) { foundPlan = &p; break; }
      uint32_t durSec = foundPlan ? foundPlan->durationSec : 3600U;
      uint32_t price  = foundPlan ? foundPlan->priceBdt : it->amountBdt;

      // Mint a voucher automatically and activate the client if MAC is known
      String code;
      for (int tries = 0; tries < 20; ++tries) {
        code = SecurityAuth::generateVoucherCode("SNT", 6);
        bool dup = false;
        for (const auto& ev : vouchers_) if (ev.code == code) { dup = true; break; }
        if (!dup) break;
      }
      int64_t now = currentEpoch();
      Voucher v;
      v.code           = code;
      v.planId         = it->planId;
      v.durationSec    = durSec;
      v.priceBdt       = price;
      v.note           = String("Order ") + it->id;
      v.createdEpoch   = now;
      v.syncedCloud    = false;

      if (isValidMac(it->clientMac)) {
        v.status         = "active";
        v.boundMac       = it->clientMac;
        v.activatedEpoch = now;
        v.expiresEpoch   = (now > 1700000000LL) ? (now + static_cast<int64_t>(durSec)) : 0;

        uint32_t ipNet = 0;
        for (const auto& b : bindings_) {
          if (b.mac == it->clientMac) { ipNet = b.ipNetOrder; break; }
        }
        ActiveSession sess;
        sess.mac          = it->clientMac;
        sess.ipAddr       = ipNet;
        sess.ipStr        = ipNet ? formatIpU32(ipNet) : it->clientIp;
        sess.source       = "voucher";
        sess.refCode      = code;
        sess.planName     = it->planName;
        sess.startedEpoch = now;
        sess.expiresEpoch = v.expiresEpoch;
        sess.lastSeenMs   = millis();

        bool replaced = false;
        for (auto& s : sessions_) {
          if (s.mac == it->clientMac) { s = sess; replaced = true; break; }
        }
        if (!replaced) {
          if (sessions_.size() >= MAX_SESSIONS) sessions_.erase(sessions_.begin());
          sessions_.push_back(sess);
        }
        dirtySessions_ = true;
        if (ipNet != 0) syncEntryToFirewallLocked(it->clientMac, ipNet);
      } else {
        v.status = "unused";
      }

      if (vouchers_.size() < MAX_VOUCHERS) {
        vouchers_.push_back(v);
        dirtyVouchers_ = true;
      }

      it->status        = "approved";
      it->issuedVoucher = code;
      it->updatedEpoch  = now;
      it->syncedCloud   = false;
      outUpdated        = *it;
      dirtyOrders_      = true;
      flushDirtyLocked(true);
      return true;
    }

    outError = "Invalid order action.";
    return false;
  }
  outError = "Order not found.";
  return false;
}

void SessionManager::markOrderSynced(const String& orderId) {
  LockGuard g(mtx_);
  for (auto& o : orders_) {
    if (o.id == orderId) {
      o.syncedCloud = true;
      dirtyOrders_ = true;
      return;
    }
  }
}

std::vector<ListEntry> SessionManager::getWhitelist() const {
  LockGuard g(mtx_);
  return whitelist_;
}

bool SessionManager::upsertWhitelist(const String& mac, const String& label, String& outError) {
  String norm = normalizeMac(mac);
  if (!isValidMac(norm)) { outError = "Invalid MAC address."; return false; }

  LockGuard g(mtx_);
  for (auto& e : whitelist_) {
    if (e.mac == norm) {
      e.label = label;
      storage_->saveWhitelist(whitelist_);
      return true;
    }
  }
  if (whitelist_.size() >= MAX_WHITELIST) { outError = "Whitelist is full."; return false; }
  whitelist_.push_back({norm, label, currentEpoch()});
  bool ok = storage_->saveWhitelist(whitelist_);
  for (const auto& b : bindings_) {
    if (b.mac == norm) syncEntryToFirewallLocked(norm, b.ipNetOrder);
  }
  return ok;
}

bool SessionManager::deleteWhitelist(const String& mac) {
  String norm = normalizeMac(mac);
  LockGuard g(mtx_);
  for (auto it = whitelist_.begin(); it != whitelist_.end(); ++it) {
    if (it->mac == norm) {
      whitelist_.erase(it);
      bool ok = storage_->saveWhitelist(whitelist_);
      for (const auto& b : bindings_) {
        if (b.mac == norm) syncEntryToFirewallLocked(norm, b.ipNetOrder);
      }
      return ok;
    }
  }
  return false;
}

std::vector<ListEntry> SessionManager::getBlacklist() const {
  LockGuard g(mtx_);
  return blacklist_;
}

bool SessionManager::upsertBlacklist(const String& mac, const String& reason, String& outError) {
  String norm = normalizeMac(mac);
  if (!isValidMac(norm)) { outError = "Invalid MAC address."; return false; }

  LockGuard g(mtx_);
  for (auto& e : blacklist_) {
    if (e.mac == norm) {
      e.label = reason;
      storage_->saveBlacklist(blacklist_);
      for (const auto& b : bindings_) if (b.mac == norm) syncEntryToFirewallLocked(norm, b.ipNetOrder);
      return true;
    }
  }
  if (blacklist_.size() >= MAX_BLACKLIST) { outError = "Blacklist is full."; return false; }
  blacklist_.push_back({norm, reason, currentEpoch()});
  bool ok = storage_->saveBlacklist(blacklist_);
  for (const auto& b : bindings_) {
    if (b.mac == norm) syncEntryToFirewallLocked(norm, b.ipNetOrder);
  }
  return ok;
}

bool SessionManager::deleteBlacklist(const String& mac) {
  String norm = normalizeMac(mac);
  LockGuard g(mtx_);
  for (auto it = blacklist_.begin(); it != blacklist_.end(); ++it) {
    if (it->mac == norm) {
      blacklist_.erase(it);
      bool ok = storage_->saveBlacklist(blacklist_);
      for (const auto& b : bindings_) {
        if (b.mac == norm) syncEntryToFirewallLocked(norm, b.ipNetOrder);
      }
      return ok;
    }
  }
  return false;
}

std::vector<ActiveSession> SessionManager::getActiveSessions() const {
  LockGuard g(mtx_);
  return sessions_;
}

std::vector<DhcpClientBinding> SessionManager::getClientBindings() const {
  LockGuard g(mtx_);
  return bindings_;
}

bool SessionManager::kickClientByMac(const String& mac) {
  String norm = normalizeMac(mac);
  LockGuard g(mtx_);
  bool found = false;
  for (auto it = sessions_.begin(); it != sessions_.end(); ) {
    if (it->mac == norm) {
      it = sessions_.erase(it);
      dirtySessions_ = true;
      found = true;
    } else ++it;
  }
  uint8_t mb[6];
  if (parseMacStr(norm, mb)) {
    CaptiveFirewall::instance().removeClientByMac(mb);
  }
  flushDirtyLocked(true);
  return found;
}

uint32_t SessionManager::countUnusedVouchers() const {
  LockGuard g(mtx_);
  uint32_t c = 0;
  for (const auto& v : vouchers_) if (v.status == "unused") c++;
  return c;
}

uint32_t SessionManager::countActiveVouchers() const {
  LockGuard g(mtx_);
  uint32_t c = 0;
  for (const auto& v : vouchers_) if (v.status == "active") c++;
  return c;
}

uint32_t SessionManager::countPendingOrders() const {
  LockGuard g(mtx_);
  uint32_t c = 0;
  for (const auto& o : orders_) if (o.status == "pending") c++;
  return c;
}

uint32_t SessionManager::totalApprovedRevenueBdt() const {
  LockGuard g(mtx_);
  uint32_t sum = 0;
  for (const auto& o : orders_) if (o.status == "approved") sum += o.amountBdt;
  return sum;
}
