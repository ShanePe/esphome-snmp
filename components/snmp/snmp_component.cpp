#include "snmp_component.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "esp_chip_info.h"
#include "esp_heap_caps.h"
#include "esp_netif.h"
#include "esp_private/esp_clk.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "esphome/components/network/util.h"
#include "esphome/core/application.h"
#include "esphome/core/log.h"
#include "esphome/core/version.h"

namespace esphome {
namespace snmp {

static const char *const TAG = "snmp";
static constexpr uint32_t SOCKET_RETRY_INTERVAL_MS = 5000;
static constexpr uint32_t METRIC_REFRESH_INTERVAL_MS = 1000;

namespace {

size_t bounded_length(const char *value, size_t capacity) {
  const void *terminator = std::memchr(value, '\0', capacity);
  return terminator == nullptr ? capacity : static_cast<const char *>(terminator) - value;
}

const char *chip_model_name(esp_chip_model_t model) {
  switch (model) {
    case CHIP_ESP32:
      return "ESP32";
    case CHIP_ESP32S2:
      return "ESP32-S2";
    case CHIP_ESP32S3:
      return "ESP32-S3";
    case CHIP_ESP32C2:
      return "ESP32-C2";
    case CHIP_ESP32C3:
      return "ESP32-C3";
    case CHIP_ESP32C5:
      return "ESP32-C5";
    case CHIP_ESP32C6:
      return "ESP32-C6";
    case CHIP_ESP32C61:
      return "ESP32-C61";
    case CHIP_ESP32H2:
      return "ESP32-H2";
    case CHIP_ESP32H21:
      return "ESP32-H21";
    case CHIP_ESP32H4:
      return "ESP32-H4";
    case CHIP_ESP32P4:
      return "ESP32-P4";
    default:
      return "ESP32-compatible";
  }
}

const char *reset_reason_name(esp_reset_reason_t reason) {
  switch (reason) {
    case ESP_RST_UNKNOWN:
      return "unknown";
    case ESP_RST_POWERON:
      return "power-on";
    case ESP_RST_EXT:
      return "external";
    case ESP_RST_SW:
      return "software";
    case ESP_RST_PANIC:
      return "panic";
    case ESP_RST_INT_WDT:
      return "interrupt-watchdog";
    case ESP_RST_TASK_WDT:
      return "task-watchdog";
    case ESP_RST_WDT:
      return "watchdog";
    case ESP_RST_DEEPSLEEP:
      return "deep-sleep";
    case ESP_RST_BROWNOUT:
      return "brownout";
    case ESP_RST_SDIO:
      return "SDIO";
    case ESP_RST_USB:
      return "USB";
    case ESP_RST_JTAG:
      return "JTAG";
    case ESP_RST_EFUSE:
      return "eFuse";
    case ESP_RST_PWR_GLITCH:
      return "power-glitch";
    case ESP_RST_CPU_LOCKUP:
      return "CPU-lockup";
    default:
      return "other";
  }
}

}  // namespace

void SNMPComponent::setup() {
  if (this->allowed_clients_overflow_) {
    ESP_LOGE(TAG, "At most %u allowed IPv4 clients may be configured",
             static_cast<unsigned>(protocol::MAX_ALLOWED_CLIENTS));
    this->mark_failed();
    return;
  }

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
  const uint32_t now = millis();
  if (!this->metrics_collected_ ||
      static_cast<uint32_t>(now - this->last_metrics_collection_ms_) >= METRIC_REFRESH_INTERVAL_MS) {
    this->collect_metrics_();
    this->last_metrics_collection_ms_ = now;
    this->metrics_collected_ = true;
  }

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
  ESP_LOGCONFIG(TAG, "  Development-only OID root: 1.3.6.1.4.1.%u.1 (temporary; not assigned)",
                static_cast<unsigned>(protocol::TEMPORARY_DEV_OID_SUBTREE_ID));
  ESP_LOGCONFIG(TAG, "  Experimental metrics: device, Wi-Fi, internal heap, PSRAM");
  ESP_LOGCONFIG(TAG, "  IPv4 source filter: %s (%u clients)",
                this->allowed_client_count_ == 0 ? "disabled; all clients allowed" : "enabled",
                static_cast<unsigned>(this->allowed_client_count_));
}

void SNMPComponent::collect_metrics_() {
  using protocol::MetricId;
  auto &values = this->metric_snapshot_.values;
  values = {};

  const auto set_bytes = [&values](MetricId id, uint8_t tag, const uint8_t *bytes, size_t length) {
    values[static_cast<size_t>(id)] = {true, tag, bytes, length, 0, 0};
  };
  const auto set_text = [&set_bytes](MetricId id, const char *text, size_t length) {
    set_bytes(id, 0x04, reinterpret_cast<const uint8_t *>(text), length);
  };
  const auto set_integer = [&values](MetricId id, int32_t value) {
    values[static_cast<size_t>(id)] = {true, 0x02, nullptr, 0, value, 0};
  };
  const auto set_gauge = [&values](MetricId id, uint32_t value) {
    values[static_cast<size_t>(id)] = {true, 0x42, nullptr, 0, 0, value};
  };

  static constexpr char ESPHOME_VERSION_STRING[] = ESPHOME_VERSION;
  set_text(MetricId::METRIC_ESPHOME_VERSION, ESPHOME_VERSION_STRING, sizeof(ESPHOME_VERSION_STRING) - 1);
  const char *idf_version = esp_get_idf_version();
  set_text(MetricId::METRIC_ESP_IDF_VERSION, idf_version, std::strlen(idf_version));

  esp_netif_t *station_netif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  const char *hostname = nullptr;
  if (station_netif != nullptr) {
    if (esp_netif_get_hostname(station_netif, &hostname) == ESP_OK && hostname != nullptr) {
      const int written = std::snprintf(this->hostname_buffer_.data(), this->hostname_buffer_.size(), "%s", hostname);
      if (written >= 0) {
        const size_t length = std::min(static_cast<size_t>(written), this->hostname_buffer_.size() - 1);
        set_text(MetricId::METRIC_HOSTNAME, this->hostname_buffer_.data(), length);
      }
    }
    esp_netif_ip_info_t ip_info{};
    if (esp_netif_get_ip_info(station_netif, &ip_info) == ESP_OK && ip_info.ip.addr != 0) {
      std::memcpy(this->ipv4_buffer_.data(), &ip_info.ip.addr, this->ipv4_buffer_.size());
      set_bytes(MetricId::METRIC_IPV4_ADDRESS, 0x40, this->ipv4_buffer_.data(), this->ipv4_buffer_.size());
    }
  }

  if (esp_wifi_get_mac(WIFI_IF_STA, this->wifi_mac_buffer_.data()) == ESP_OK)
    set_bytes(MetricId::METRIC_WIFI_MAC_ADDRESS, 0x04, this->wifi_mac_buffer_.data(), this->wifi_mac_buffer_.size());

  esp_chip_info_t chip_info{};
  esp_chip_info(&chip_info);
  const char *model = chip_model_name(chip_info.model);
  set_text(MetricId::METRIC_CHIP_MODEL, model, std::strlen(model));

  const uint32_t cpu_frequency_mhz = static_cast<uint32_t>(esp_clk_cpu_freq() / 1000000);
  set_gauge(MetricId::METRIC_CPU_FREQUENCY_MHZ, cpu_frequency_mhz);

  const char *reset_reason = reset_reason_name(esp_reset_reason());
  set_text(MetricId::METRIC_RESET_REASON, reset_reason, std::strlen(reset_reason));

  set_integer(MetricId::METRIC_WIFI_CONNECTED, network::is_connected() ? 1 : 0);
  wifi_ap_record_t ap_record{};
  if (esp_wifi_sta_get_ap_info(&ap_record) == ESP_OK) {
    set_integer(MetricId::METRIC_WIFI_RSSI, ap_record.rssi);
    const size_t ssid_length = bounded_length(reinterpret_cast<const char *>(ap_record.ssid), sizeof(ap_record.ssid));
    std::memcpy(this->ssid_buffer_.data(), ap_record.ssid, ssid_length);
    set_bytes(MetricId::METRIC_WIFI_SSID, 0x04, this->ssid_buffer_.data(), ssid_length);
    std::memcpy(this->bssid_buffer_.data(), ap_record.bssid, this->bssid_buffer_.size());
    set_bytes(MetricId::METRIC_WIFI_BSSID, 0x04, this->bssid_buffer_.data(), this->bssid_buffer_.size());
    set_gauge(MetricId::METRIC_WIFI_CHANNEL, ap_record.primary);
  }

  constexpr uint32_t INTERNAL_HEAP_CAPS = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;
  set_gauge(MetricId::METRIC_INTERNAL_HEAP_TOTAL, static_cast<uint32_t>(heap_caps_get_total_size(INTERNAL_HEAP_CAPS)));
  set_gauge(MetricId::METRIC_INTERNAL_HEAP_FREE, static_cast<uint32_t>(heap_caps_get_free_size(INTERNAL_HEAP_CAPS)));
  set_gauge(MetricId::METRIC_INTERNAL_HEAP_MINIMUM_FREE,
            static_cast<uint32_t>(heap_caps_get_minimum_free_size(INTERNAL_HEAP_CAPS)));
  set_gauge(MetricId::METRIC_INTERNAL_HEAP_LARGEST_BLOCK,
            static_cast<uint32_t>(heap_caps_get_largest_free_block(INTERNAL_HEAP_CAPS)));

  constexpr uint32_t PSRAM_CAPS = MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT;
  const size_t psram_total = heap_caps_get_total_size(PSRAM_CAPS);
  if (psram_total > 0) {
    set_gauge(MetricId::METRIC_PSRAM_TOTAL, static_cast<uint32_t>(psram_total));
    set_gauge(MetricId::METRIC_PSRAM_FREE, static_cast<uint32_t>(heap_caps_get_free_size(PSRAM_CAPS)));
  }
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

  if (!protocol::is_ipv4_client_allowed(this->allowed_clients_.data(), this->allowed_client_count_,
                                        ntohl(source.sin_addr.s_addr)))
    return;

  size_t response_size = 0;
  if (!protocol::process_request(this->request_buffer_.data(), static_cast<size_t>(received), this->community_.data(),
                                 this->community_.size(), this->sys_descr_buffer_.data(), this->sys_descr_size_,
                                 App.get_name().c_str(), App.get_name().size(), this->contact_.data(),
                                 this->contact_.size(), this->location_.data(), this->location_.size(),
                                 this->metric_snapshot_,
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
