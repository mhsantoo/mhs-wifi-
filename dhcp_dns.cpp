#include "dhcp_dns.h"
#include "captive_firewall.h"

#include <lwip/sockets.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>

namespace {
constexpr size_t DNS_MAX_PKT = 512;
constexpr uint32_t DNS_PENDING_TIMEOUT_MS = 2500UL;

void setNonBlocking(int fd) {
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

bool matchWildcard(const String& pattern, const String& host) {
  if (pattern.isEmpty() || host.isEmpty()) return false;
  if (pattern.startsWith("*.")) {
    String suffix = pattern.substring(1); // ".example.com"
    String bare   = pattern.substring(2); // "example.com"
    return host.equalsIgnoreCase(bare) || host.endsWith(suffix);
  }
  return host.equalsIgnoreCase(pattern);
}
} // namespace

bool DhcpDnsServer::begin(SessionManager& sessions, WifiNaptManager& wifi, const AppConfig& cfg) {
  sessions_ = &sessions;
  wifi_ = &wifi;
  updateAllowedDomains(cfg.allowedDomains);

  listenSock_ = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (listenSock_ < 0) {
    Serial.printf("[DNS] socket() failed: %d\n", errno);
    return false;
  }
  int reuse = 1;
  setsockopt(listenSock_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

  struct sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(DNS_PORT);
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  if (bind(listenSock_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
    Serial.printf("[DNS] bind(:53) failed: %d\n", errno);
    close(listenSock_);
    listenSock_ = -1;
    return false;
  }
  setNonBlocking(listenSock_);

  upstreamSock_ = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (upstreamSock_ >= 0) {
    struct sockaddr_in uaddr{};
    uaddr.sin_family = AF_INET;
    uaddr.sin_port = 0;
    uaddr.sin_addr.s_addr = htonl(INADDR_ANY);
    bind(upstreamSock_, reinterpret_cast<struct sockaddr*>(&uaddr), sizeof(uaddr));
    setNonBlocking(upstreamSock_);
  }

  for (auto& p : pending_) p = PendingQuery{};
  Serial.println("[DNS] Selective non-blocking DNS server listening on UDP :53.");
  return true;
}

void DhcpDnsServer::updateAllowedDomains(const String& commaSeparatedPatterns) {
  std::vector<String> parsed;
  int start = 0;
  while (start < static_cast<int>(commaSeparatedPatterns.length())) {
    int comma = commaSeparatedPatterns.indexOf(',', start);
    String tok = (comma == -1)
      ? commaSeparatedPatterns.substring(start)
      : commaSeparatedPatterns.substring(start, comma);
    tok.trim();
    tok.toLowerCase();
    if (!tok.isEmpty() && parsed.size() < 48) parsed.push_back(tok);
    if (comma == -1) break;
    start = comma + 1;
  }
  portENTER_CRITICAL(&patMux_);
  walledPatterns_ = std::move(parsed);
  portEXIT_CRITICAL(&patMux_);
}

bool DhcpDnsServer::isDomainWalled(const String& fqdn) {
  String lower = fqdn;
  lower.toLowerCase();
  while (lower.endsWith(".")) lower.remove(lower.length() - 1);

  bool match = false;
  portENTER_CRITICAL(&patMux_);
  for (const auto& pat : walledPatterns_) {
    if (matchWildcard(pat, lower)) { match = true; break; }
  }
  portEXIT_CRITICAL(&patMux_);
  return match;
}

bool DhcpDnsServer::parseDnsQuery(const uint8_t* buf, size_t len, String& outName,
                                  uint16_t& outQtype, uint16_t& outQclass, size_t& outQEnd) {
  if (len < 12) return false;
  uint16_t qdcount = (static_cast<uint16_t>(buf[4]) << 8) | buf[5];
  if (qdcount == 0) return false;

  size_t pos = 12;
  outName = "";
  int safety = 0;
  while (pos < len && safety++ < 64) {
    uint8_t labelLen = buf[pos];
    if (labelLen == 0) {
      pos++;
      break;
    }
    if ((labelLen & 0xC0U) != 0) return false; // Disallow compression pointers in query section
    if (pos + 1 + labelLen >= len) return false;
    if (!outName.isEmpty()) outName += '.';
    for (uint8_t i = 0; i < labelLen; ++i) {
      char c = static_cast<char>(buf[pos + 1 + i]);
      if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
      outName += c;
    }
    pos += 1 + labelLen;
    if (outName.length() > 253) return false;
  }
  if (pos + 4 > len) return false;
  outQtype  = (static_cast<uint16_t>(buf[pos]) << 8) | buf[pos + 1];
  outQclass = (static_cast<uint16_t>(buf[pos + 2]) << 8) | buf[pos + 3];
  outQEnd   = pos + 4;
  return true;
}

void DhcpDnsServer::sendPortalARecord(const uint8_t* req, size_t reqLen, size_t qEnd,
                                      uint32_t clientIp, uint16_t clientPort, uint32_t apIpNet) {
  if (listenSock_ < 0 || qEnd > reqLen || qEnd + 16 > DNS_MAX_PKT) return;
  uint8_t resp[DNS_MAX_PKT];
  memcpy(resp, req, qEnd);

  resp[2] = 0x81; resp[3] = 0x80; // QR=1, AA/RD/RA standard no-error response
  resp[4] = 0x00; resp[5] = 0x01; // QDCOUNT=1
  resp[6] = 0x00; resp[7] = 0x01; // ANCOUNT=1
  resp[8] = 0x00; resp[9] = 0x00; // NSCOUNT=0
  resp[10] = 0x00; resp[11] = 0x00; // ARCOUNT=0

  size_t pos = qEnd;
  resp[pos++] = 0xC0; resp[pos++] = 0x0C; // Pointer to QNAME at offset 12
  resp[pos++] = 0x00; resp[pos++] = 0x01; // TYPE=A
  resp[pos++] = 0x00; resp[pos++] = 0x01; // CLASS=IN
  resp[pos++] = 0x00; resp[pos++] = 0x00;
  resp[pos++] = 0x00; resp[pos++] = 0x05; // TTL=5 seconds (fast refresh after login)
  resp[pos++] = 0x00; resp[pos++] = 0x04; // RDLENGTH=4
  memcpy(resp + pos, &apIpNet, 4);
  pos += 4;

  struct sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(clientPort);
  dst.sin_addr.s_addr = clientIp;
  sendto(listenSock_, resp, pos, 0, reinterpret_cast<struct sockaddr*>(&dst), sizeof(dst));
}

void DhcpDnsServer::sendEmptyReply(const uint8_t* req, size_t reqLen, size_t qEnd,
                                   uint32_t clientIp, uint16_t clientPort, uint8_t rcode) {
  if (listenSock_ < 0 || qEnd > reqLen) return;
  uint8_t resp[DNS_MAX_PKT];
  memcpy(resp, req, qEnd);
  resp[2] = 0x81;
  resp[3] = static_cast<uint8_t>(0x80U | (rcode & 0x0FU));
  resp[4] = 0x00; resp[5] = 0x01;
  resp[6] = 0x00; resp[7] = 0x00;
  resp[8] = 0x00; resp[9] = 0x00;
  resp[10] = 0x00; resp[11] = 0x00;

  struct sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(clientPort);
  dst.sin_addr.s_addr = clientIp;
  sendto(listenSock_, resp, qEnd, 0, reinterpret_cast<struct sockaddr*>(&dst), sizeof(dst));
}

void DhcpDnsServer::forwardUpstream(const uint8_t* req, size_t reqLen, size_t qEnd, uint32_t clientIp,
                                    uint16_t clientPort, bool isWalledGarden) {
  if (upstreamSock_ < 0 || !wifi_ || !wifi_->isWanUp() || reqLen > DNS_MAX_PKT) {
    sendEmptyReply(req, reqLen, qEnd, clientIp, clientPort, 2); // SERVFAIL
    return;
  }

  int freeIdx = -1;
  uint32_t now = millis();
  for (size_t i = 0; i < (sizeof(pending_) / sizeof(pending_[0])); ++i) {
    if (!pending_[i].used || (now - pending_[i].sentAtMs) > DNS_PENDING_TIMEOUT_MS) {
      freeIdx = static_cast<int>(i);
      break;
    }
  }
  if (freeIdx < 0) {
    sendEmptyReply(req, reqLen, qEnd, clientIp, clientPort, 2);
    return;
  }

  uint16_t origId = (static_cast<uint16_t>(req[0]) << 8) | req[1];
  uint16_t relayId = nextRelayId_++;
  if (nextRelayId_ == 0) nextRelayId_ = 1;

  uint8_t fwd[DNS_MAX_PKT];
  memcpy(fwd, req, reqLen);
  fwd[0] = static_cast<uint8_t>((relayId >> 8) & 0xFFU);
  fwd[1] = static_cast<uint8_t>(relayId & 0xFFU);

  pending_[freeIdx].used = true;
  pending_[freeIdx].origId = origId;
  pending_[freeIdx].relayId = relayId;
  pending_[freeIdx].clientIp = clientIp;
  pending_[freeIdx].clientPort = clientPort;
  pending_[freeIdx].sentAtMs = now;
  pending_[freeIdx].isWalledGarden = isWalledGarden;

  struct sockaddr_in up{};
  up.sin_family = AF_INET;
  up.sin_port = htons(DNS_PORT);
  up.sin_addr.s_addr = wifi_->upstreamDnsNetOrder();
  sendto(upstreamSock_, fwd, reqLen, 0, reinterpret_cast<struct sockaddr*>(&up), sizeof(up));
}

void DhcpDnsServer::harvestWalledGardenIps(const uint8_t* resp, size_t len) {
  if (len < 12) return;
  uint16_t qdcount = (static_cast<uint16_t>(resp[4]) << 8) | resp[5];
  uint16_t ancount = (static_cast<uint16_t>(resp[6]) << 8) | resp[7];
  if (ancount == 0) return;

  size_t pos = 12;
  // Skip question section safely
  for (uint16_t q = 0; q < qdcount; ++q) {
    int safety = 0;
    while (pos < len && safety++ < 128) {
      uint8_t l = resp[pos];
      if (l == 0) { pos++; break; }
      if ((l & 0xC0U) == 0xC0U) { pos += 2; break; }
      pos += 1 + l;
    }
    pos += 4;
    if (pos > len) return;
  }

  for (uint16_t a = 0; a < ancount && pos < len; ++a) {
    int safety = 0;
    while (pos < len && safety++ < 128) {
      uint8_t l = resp[pos];
      if (l == 0) { pos++; break; }
      if ((l & 0xC0U) == 0xC0U) { pos += 2; break; }
      pos += 1 + l;
    }
    if (pos + 10 > len) return;
    uint16_t rtype = (static_cast<uint16_t>(resp[pos]) << 8) | resp[pos + 1];
    uint32_t ttl = (static_cast<uint32_t>(resp[pos + 4]) << 24) |
                   (static_cast<uint32_t>(resp[pos + 5]) << 16) |
                   (static_cast<uint32_t>(resp[pos + 6]) << 8) |
                   static_cast<uint32_t>(resp[pos + 7]);
    uint16_t rdlen = (static_cast<uint16_t>(resp[pos + 8]) << 8) | resp[pos + 9];
    pos += 10;
    if (pos + rdlen > len) return;
    if (rtype == 1 && rdlen == 4) {
      uint32_t ipNet = 0;
      memcpy(&ipNet, resp + pos, 4);
      CaptiveFirewall::instance().allowWalledGardenIp(ipNet, ttl > 0 ? ttl : 120);
    }
    pos += rdlen;
  }
}

void DhcpDnsServer::drainUpstreamReplies() {
  if (upstreamSock_ < 0 || listenSock_ < 0) return;
  uint8_t buf[DNS_MAX_PKT];
  for (int iter = 0; iter < 8; ++iter) {
    struct sockaddr_in from{};
    socklen_t flen = sizeof(from);
    ssize_t n = recvfrom(upstreamSock_, buf, sizeof(buf), 0,
                         reinterpret_cast<struct sockaddr*>(&from), &flen);
    if (n <= 0) break;
    if (n < 12) continue;

    uint16_t rid = (static_cast<uint16_t>(buf[0]) << 8) | buf[1];
    for (auto& p : pending_) {
      if (p.used && p.relayId == rid) {
        if (p.isWalledGarden) {
          harvestWalledGardenIps(buf, static_cast<size_t>(n));
        }
        buf[0] = static_cast<uint8_t>((p.origId >> 8) & 0xFFU);
        buf[1] = static_cast<uint8_t>(p.origId & 0xFFU);
        struct sockaddr_in cli{};
        cli.sin_family = AF_INET;
        cli.sin_port = htons(p.clientPort);
        cli.sin_addr.s_addr = p.clientIp;
        sendto(listenSock_, buf, static_cast<size_t>(n), 0,
               reinterpret_cast<struct sockaddr*>(&cli), sizeof(cli));
        p.used = false;
        break;
      }
    }
  }
}

void DhcpDnsServer::expirePending() {
  uint32_t now = millis();
  for (auto& p : pending_) {
    if (p.used && (now - p.sentAtMs) > DNS_PENDING_TIMEOUT_MS) {
      p.used = false;
    }
  }
}

void DhcpDnsServer::tick() {
  if (listenSock_ < 0 || !sessions_ || !wifi_) return;

  drainUpstreamReplies();
  expirePending();

  uint8_t req[DNS_MAX_PKT];
  for (int iter = 0; iter < 8; ++iter) {
    struct sockaddr_in cli{};
    socklen_t clen = sizeof(cli);
    ssize_t n = recvfrom(listenSock_, req, sizeof(req), 0,
                         reinterpret_cast<struct sockaddr*>(&cli), &clen);
    if (n <= 0) break;
    if (n < 12) continue;

    uint32_t clientIp = cli.sin_addr.s_addr;
    uint16_t clientPort = ntohs(cli.sin_port);

    String qname;
    uint16_t qtype = 0, qclass = 0;
    size_t qEnd = 0;
    if (!parseDnsQuery(req, static_cast<size_t>(n), qname, qtype, qclass, qEnd)) {
      continue;
    }

    String mac;
    if (sessions_->lookupMacByIp(clientIp, mac) && sessions_->isClientBlacklisted(mac)) {
      sendEmptyReply(req, static_cast<size_t>(n), qEnd, clientIp, clientPort, 5); // REFUSED
      continue;
    }

    if (sessions_->isClientAuthorizedByIp(clientIp)) {
      forwardUpstream(req, static_cast<size_t>(n), qEnd, clientIp, clientPort, false);
      continue;
    }

    if (isDomainWalled(qname)) {
      forwardUpstream(req, static_cast<size_t>(n), qEnd, clientIp, clientPort, true);
      continue;
    }

    // Unauthenticated captive client: AAAA returns NODATA, A returns AP gateway (TTL=5s)
    if (qtype == 28) {
      sendEmptyReply(req, static_cast<size_t>(n), qEnd, clientIp, clientPort, 0);
    } else if (qtype == 1 || qtype == 255) {
      sendPortalARecord(req, static_cast<size_t>(n), qEnd, clientIp, clientPort, wifi_->apIpNetOrder());
    } else {
      sendEmptyReply(req, static_cast<size_t>(n), qEnd, clientIp, clientPort, 0);
    }
  }
}

void DhcpDnsServer::stop() {
  if (listenSock_ >= 0) { close(listenSock_); listenSock_ = -1; }
  if (upstreamSock_ >= 0) { close(upstreamSock_); upstreamSock_ = -1; }
}
