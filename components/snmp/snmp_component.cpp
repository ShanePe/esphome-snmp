#include "snmp_component.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "esp_timer.h"
#include "esphome/components/network/util.h"
#include "esphome/core/application.h"
#include "esphome/core/log.h"
#include "esphome/core/version.h"

namespace esphome {
namespace snmp {

static const char *const TAG = "snmp";
static constexpr uint32_t SOCKET_RETRY_INTERVAL_MS = 5000;

void SNMPComponent::setup() {
  if (this->community_.empty() || this->community_.size() > protocol::MAX_COMMUNITY_LENGTH) {
    ESP_LOGE(TAG, "Community must contain between 1 and %u UTF-8 bytes",
             static_cast<unsigned>(protocol::MAX_COMMUNITY_LENGTH));
    this->mark_failed();
    return;
  }

  const StringRef node_name = App.get_name();
  const char *name = node_name.empty() ? "" : node_name.c_str();
  const int description_size =
      std::snprintf(this->sys_descr_buffer_.data(), this->sys_descr_buffer_.size(), "ESPHome %s (%.*s)",
                    ESPHOME_VERSION, static_cast<int>(node_name.size()), name);
  if (description_size < 0 || static_cast<size_t>(description_size) >= this->sys_descr_buffer_.size()) {
    ESP_LOGE(TAG, "Unable to build system description");
    this->mark_failed();
    return;
  }
  this->sys_descr_size_ = static_cast<size_t>(description_size);

  if (network::is_connected())
    this->ensure_socket_();
}

void SNMPComponent::loop() {
  if (!network::is_connected()) {
    this->close_socket_();
    this->socket_attempted_ = false;
    return;
  }

  this->ensure_socket_();
  if (this->socket_ >= 0)
    this->receive_one_();
}

void SNMPComponent::dump_config() {
  ESP_LOGCONFIG(TAG, "Native SNMP v2c agent:");
  ESP_LOGCONFIG(TAG, "  Port: %u", static_cast<unsigned>(this->port_));
  ESP_LOGCONFIG(TAG, "  Community: configured (value hidden)");
  ESP_LOGCONFIG(TAG, "  Protocol operations: GET, GETNEXT, GETBULK");
  ESP_LOGCONFIG(TAG, "  Read-only OIDs: sysDescr, sysUpTime, sysContact, sysName, sysLocation, sysServices");
}

void SNMPComponent::ensure_socket_() {
  if (this->socket_ >= 0)
    return;

  const uint32_t now = millis();
  if (this->socket_attempted_ &&
      static_cast<uint32_t>(now - this->last_socket_attempt_ms_) < SOCKET_RETRY_INTERVAL_MS)
    return;
  this->socket_attempted_ = true;
  this->last_socket_attempt_ms_ = now;

  const int fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (fd < 0) {
    ESP_LOGW(TAG, "Unable to create UDP socket (errno %d)", errno);
    return;
  }

  const int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    ESP_LOGW(TAG, "Unable to configure nonblocking UDP socket (errno %d)", errno);
    ::close(fd);
    return;
  }

  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_port = htons(this->port_);
  address.sin_addr.s_addr = htonl(INADDR_ANY);
  if (::bind(fd, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) < 0) {
    ESP_LOGW(TAG, "Unable to bind UDP port %u (errno %d)", static_cast<unsigned>(this->port_), errno);
    ::close(fd);
    return;
  }

  this->socket_ = fd;
  ESP_LOGI(TAG, "Listening for SNMP v2c requests on UDP port %u", static_cast<unsigned>(this->port_));
}

void SNMPComponent::close_socket_() {
  if (this->socket_ >= 0) {
    ::close(this->socket_);
    this->socket_ = -1;
  }
}

void SNMPComponent::receive_one_() {
  sockaddr_in source{};
  socklen_t source_length = sizeof(source);
  const ssize_t received = ::recvfrom(this->socket_, this->request_buffer_.data(), this->request_buffer_.size(), 0,
                                      reinterpret_cast<sockaddr *>(&source), &source_length);
  if (received < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK)
      return;
    ESP_LOGW(TAG, "UDP receive failed (errno %d)", errno);
    if (errno == ENETDOWN || errno == ENETUNREACH || errno == EBADF)
      this->close_socket_();
    return;
  }
  if (received == 0)
    return;

  size_t response_size = 0;
  if (!protocol::process_request(this->request_buffer_.data(), static_cast<size_t>(received), this->community_.data(),
                                 this->community_.size(), this->sys_descr_buffer_.data(), this->sys_descr_size_,
                                 App.get_name().c_str(), App.get_name().size(), this->contact_.data(),
                                 this->contact_.size(), this->location_.data(), this->location_.size(),
                                 protocol::uptime_to_timeticks(static_cast<uint64_t>(esp_timer_get_time())),
                                 this->response_buffer_.data(), this->response_buffer_.size(), &response_size))
    return;

  const ssize_t sent = ::sendto(this->socket_, this->response_buffer_.data(), response_size, 0,
                                reinterpret_cast<const sockaddr *>(&source), source_length);
  if (sent < 0) {
    if (errno != EAGAIN && errno != EWOULDBLOCK)
      ESP_LOGW(TAG, "UDP response send failed (errno %d)", errno);
    if (errno == ENETDOWN || errno == ENETUNREACH || errno == EBADF)
      this->close_socket_();
    return;
  }
  if (static_cast<size_t>(sent) != response_size)
    ESP_LOGW(TAG, "UDP response was not sent in full");
}

}  // namespace snmp
}  // namespace esphome
