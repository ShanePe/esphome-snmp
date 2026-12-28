#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace esphome {
namespace snmp {
namespace protocol {

constexpr size_t MAX_DATAGRAM_SIZE = 512;
constexpr size_t MAX_COMMUNITY_LENGTH = 64;
constexpr size_t MAX_ALLOWED_CLIENTS = 8;
constexpr uint32_t TEMPORARY_DEV_OID_SUBTREE_ID = 42424242;

enum class MetricId : size_t {
  METRIC_ESPHOME_VERSION,
  METRIC_ESP_IDF_VERSION,
  METRIC_HOSTNAME,
  METRIC_IPV4_ADDRESS,
  METRIC_WIFI_MAC_ADDRESS,
  METRIC_CHIP_MODEL,
  METRIC_CPU_FREQUENCY_MHZ,
  METRIC_RESET_REASON,
  METRIC_WIFI_CONNECTED,
  METRIC_WIFI_RSSI,
  METRIC_WIFI_SSID,
  METRIC_WIFI_BSSID,
  METRIC_WIFI_CHANNEL,
  METRIC_INTERNAL_HEAP_TOTAL,
  METRIC_INTERNAL_HEAP_FREE,
  METRIC_INTERNAL_HEAP_MINIMUM_FREE,
  METRIC_INTERNAL_HEAP_LARGEST_BLOCK,
  METRIC_PSRAM_TOTAL,
  METRIC_PSRAM_FREE,
  COUNT,
};

struct MetricValue {
  bool available{false};
  uint8_t ber_tag{0};
  const uint8_t *bytes{nullptr};
  size_t length{0};
  int32_t signed_value{0};
  uint32_t unsigned_value{0};
};

struct MetricSnapshot {
  std::array<MetricValue, static_cast<size_t>(MetricId::COUNT)> values{};
};

bool process_request(const uint8_t *request, size_t request_size, const char *community, size_t community_size,
                     const char *sys_descr, size_t sys_descr_size, const char *sys_name, size_t sys_name_size,
                     const char *sys_contact, size_t sys_contact_size, const char *sys_location,
                     size_t sys_location_size, const MetricSnapshot &metrics, uint32_t uptime_ticks, uint8_t *response,
                     size_t response_capacity, size_t *response_size);

bool is_ipv4_client_allowed(const uint32_t *allowed_clients, size_t allowed_count,
                            uint32_t source_address_host_order);

uint32_t uptime_to_timeticks(uint64_t uptime_microseconds);

}  // namespace protocol
}  // namespace snmp
}  // namespace esphome
