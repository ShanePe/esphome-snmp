#pragma once

#include <array>
#include <cstdint>
#include <string>

#include "esphome/core/component.h"
#include "snmp_protocol.h"

namespace esphome {
namespace snmp {

class SNMPComponent : public Component {
 public:
  void setup() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::AFTER_WIFI; }

  void set_community(const std::string &community) { this->community_ = community; }
  void set_contact(const std::string &contact) { this->contact_ = contact; }
  void set_location(const std::string &location) { this->location_ = location; }
  void set_port(uint16_t port) { this->port_ = port; }
  void add_allowed_client(uint32_t address) {
    if (this->allowed_client_count_ >= this->allowed_clients_.size()) {
      this->allowed_clients_overflow_ = true;
      return;
    }
    this->allowed_clients_[this->allowed_client_count_++] = address;
  }

 protected:
  void ensure_socket_();
  void close_socket_();
  void collect_metrics_();
  void receive_one_();

  std::string community_;
  std::string contact_;
  std::string location_;
  std::array<uint32_t, protocol::MAX_ALLOWED_CLIENTS> allowed_clients_{};
  size_t allowed_client_count_{0};
  bool allowed_clients_overflow_{false};
  uint16_t port_{161};
  int socket_{-1};
  bool socket_attempted_{false};
  bool metrics_collected_{false};
  uint32_t last_socket_attempt_ms_{0};
  uint32_t last_metrics_collection_ms_{0};
  std::array<uint8_t, protocol::MAX_DATAGRAM_SIZE> request_buffer_{};
  std::array<uint8_t, protocol::MAX_DATAGRAM_SIZE> response_buffer_{};
  std::array<char, 128> sys_descr_buffer_{};
  size_t sys_descr_size_{0};
  protocol::MetricSnapshot metric_snapshot_{};
  std::array<char, 64> hostname_buffer_{};
  std::array<uint8_t, 4> ipv4_buffer_{};
  std::array<uint8_t, 6> wifi_mac_buffer_{};
  std::array<uint8_t, 6> bssid_buffer_{};
  std::array<uint8_t, 33> ssid_buffer_{};
};

}  // namespace snmp
}  // namespace esphome
