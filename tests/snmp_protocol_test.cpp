#include "snmp_protocol.h"

#include <array>
#include <cassert>
#include <climits>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

using esphome::snmp::protocol::process_request;
using esphome::snmp::protocol::uptime_to_timeticks;
using esphome::snmp::protocol::is_ipv4_client_allowed;
using esphome::snmp::protocol::MetricId;
using esphome::snmp::protocol::MetricSnapshot;
using esphome::snmp::protocol::MetricValue;
using esphome::snmp::protocol::PROJECT_PEN;

namespace {

struct Element {
  uint8_t tag;
  const uint8_t *value;
  size_t length;
};

struct RequestBinding {
  std::vector<uint8_t> oid;
  uint8_t value_tag;
  std::vector<uint8_t> value;
};

void append_length(std::vector<uint8_t> *output, size_t length) {
  if (length < 0x80) {
    output->push_back(static_cast<uint8_t>(length));
    return;
  }
  size_t octets = 0;
  for (size_t value = length; value != 0; value >>= 8)
    octets++;
  output->push_back(static_cast<uint8_t>(0x80 | octets));
  for (size_t i = octets; i > 0; i--)
    output->push_back(static_cast<uint8_t>(length >> ((i - 1) * 8)));
}

std::vector<uint8_t> tlv(uint8_t tag, const uint8_t *value, size_t length) {
  std::vector<uint8_t> result;
  result.push_back(tag);
  append_length(&result, length);
  if (length > 0)
    result.insert(result.end(), value, value + length);
  return result;
}

std::vector<uint8_t> integer(int32_t value) {
  const uint32_t bits = static_cast<uint32_t>(value);
  uint8_t bytes[4] = {static_cast<uint8_t>(bits >> 24), static_cast<uint8_t>(bits >> 16),
                      static_cast<uint8_t>(bits >> 8), static_cast<uint8_t>(bits)};
  size_t start = 0;
  while (start < 3 && ((bytes[start] == 0 && (bytes[start + 1] & 0x80) == 0) ||
                       (bytes[start] == 0xFF && (bytes[start + 1] & 0x80) != 0)))
    start++;
  return tlv(0x02, bytes + start, sizeof(bytes) - start);
}

void append(std::vector<uint8_t> *target, const std::vector<uint8_t> &source) {
  target->insert(target->end(), source.begin(), source.end());
}

void append_oid_subidentifier(std::vector<uint8_t> *output, uint64_t value) {
  std::array<uint8_t, 5> encoded{};
  size_t length = 0;
  do {
    encoded[length++] = static_cast<uint8_t>(value & 0x7F);
    value >>= 7;
  } while (value != 0);
  for (size_t i = length; i > 0; i--) {
    uint8_t byte = encoded[i - 1];
    if (i > 1)
      byte |= 0x80;
    output->push_back(byte);
  }
}

std::vector<uint8_t> encode_oid_arcs(const std::vector<uint32_t> &arcs) {
  assert(arcs.size() >= 2 && arcs[0] <= 2 && (arcs[0] == 2 || arcs[1] <= 39));
  std::vector<uint8_t> result;
  append_oid_subidentifier(&result, static_cast<uint64_t>(arcs[0]) * 40 + arcs[1]);
  for (size_t i = 2; i < arcs.size(); i++)
    append_oid_subidentifier(&result, arcs[i]);
  return result;
}

std::vector<uint8_t> metric_oid(uint32_t group, uint32_t id, uint32_t instance = 0) {
  return encode_oid_arcs({1, 3, 6, 1, 4, 1, PROJECT_PEN, 1, group, id, instance});
}

std::vector<uint8_t> make_request_with_bindings(uint8_t pdu_tag, int32_t request_id,
                                                const std::vector<RequestBinding> &request_bindings,
                                                int32_t second_parameter = 0, int32_t third_parameter = 0,
                                                const char *community = "secret") {
  std::vector<uint8_t> varbind_content;
  for (const RequestBinding &request_binding : request_bindings) {
    std::vector<uint8_t> binding_content;
    append(&binding_content, tlv(0x06, request_binding.oid.data(), request_binding.oid.size()));
    append(&binding_content,
           tlv(request_binding.value_tag, request_binding.value.data(), request_binding.value.size()));
    append(&varbind_content, tlv(0x30, binding_content.data(), binding_content.size()));
  }
  const auto varbind_list = tlv(0x30, varbind_content.data(), varbind_content.size());

  std::vector<uint8_t> pdu_content;
  append(&pdu_content, integer(request_id));
  append(&pdu_content, integer(second_parameter));
  append(&pdu_content, integer(third_parameter));
  append(&pdu_content, varbind_list);
  const auto pdu = tlv(pdu_tag, pdu_content.data(), pdu_content.size());

  std::vector<uint8_t> message_content;
  const uint8_t version = 1;
  append(&message_content, tlv(0x02, &version, 1));
  append(&message_content,
         tlv(0x04, reinterpret_cast<const uint8_t *>(community), std::strlen(community)));
  append(&message_content, pdu);
  return tlv(0x30, message_content.data(), message_content.size());
}

std::vector<uint8_t> make_request(uint8_t pdu_tag, int32_t request_id, const std::vector<uint8_t> &oid_content,
                                  const uint8_t *value, size_t value_length, uint8_t value_tag = 0x05,
                                  const char *community = "secret") {
  RequestBinding binding{oid_content, value_tag, {}};
  if (value_length > 0)
    binding.value.assign(value, value + value_length);
  return make_request_with_bindings(pdu_tag, request_id, {binding}, 0, 0, community);
}

bool read_tlv(const uint8_t *data, size_t size, size_t *position, Element *element) {
  if (*position >= size)
    return false;
  const uint8_t tag = data[(*position)++];
  if (*position >= size)
    return false;
  const uint8_t first_length = data[(*position)++];
  size_t length = 0;
  if ((first_length & 0x80) == 0) {
    length = first_length;
  } else {
    const size_t octets = first_length & 0x7F;
    if (octets == 0 || octets > 2 || octets > size - *position)
      return false;
    for (size_t i = 0; i < octets; i++)
      length = (length << 8) | data[(*position)++];
  }
  if (length > size - *position)
    return false;
  *element = {tag, data + *position, length};
  *position += length;
  return true;
}

int32_t decode_integer(const Element &element) {
  assert(element.tag == 0x02 && element.length > 0 && element.length <= 4);
  int32_t value = (element.value[0] & 0x80) != 0 ? -1 : 0;
  for (size_t i = 0; i < element.length; i++)
    value = value * 256 + element.value[i];
  return value;
}

uint32_t decode_unsigned_application(const Element &element, uint8_t expected_tag) {
  assert(element.tag == expected_tag && element.length > 0 && element.length <= 5);
  uint32_t value = 0;
  for (size_t i = element.length == 5 ? 1 : 0; i < element.length; i++)
    value = (value << 8) | element.value[i];
  return value;
}

struct ResponseFields {
  int32_t request_id;
  int32_t error_status;
  int32_t error_index;
  Element oid;
  Element varbind;
  Element value;
  std::vector<std::pair<std::vector<uint8_t>, std::pair<uint8_t, std::vector<uint8_t>>>> bindings;
};

ResponseFields decode_response(const uint8_t *data, size_t size) {
  size_t position = 0;
  Element outer{};
  assert(read_tlv(data, size, &position, &outer) && outer.tag == 0x30 && position == size);
  size_t message_position = 0;
  Element version{};
  Element community{};
  Element pdu{};
  assert(read_tlv(outer.value, outer.length, &message_position, &version));
  assert(read_tlv(outer.value, outer.length, &message_position, &community));
  assert(version.tag == 0x02 && version.length == 1 && version.value[0] == 1);
  assert(community.tag == 0x04 && community.length == 6 && std::memcmp(community.value, "secret", 6) == 0);
  assert(read_tlv(outer.value, outer.length, &message_position, &pdu) && pdu.tag == 0xA2);
  assert(message_position == outer.length);

  size_t pdu_position = 0;
  Element request_id{};
  Element error_status{};
  Element error_index{};
  Element bindings{};
  assert(read_tlv(pdu.value, pdu.length, &pdu_position, &request_id));
  assert(read_tlv(pdu.value, pdu.length, &pdu_position, &error_status));
  assert(read_tlv(pdu.value, pdu.length, &pdu_position, &error_index));
  assert(read_tlv(pdu.value, pdu.length, &pdu_position, &bindings) && bindings.tag == 0x30);
  assert(pdu_position == pdu.length);

  ResponseFields result{decode_integer(request_id), decode_integer(error_status), decode_integer(error_index),
                        {},          {},                        {},                  {}};
  size_t bindings_position = 0;
  while (bindings_position < bindings.length) {
    Element varbind{};
    assert(read_tlv(bindings.value, bindings.length, &bindings_position, &varbind) && varbind.tag == 0x30);
    size_t varbind_position = 0;
    Element oid{};
    Element value{};
    assert(read_tlv(varbind.value, varbind.length, &varbind_position, &oid) && oid.tag == 0x06);
    assert(read_tlv(varbind.value, varbind.length, &varbind_position, &value));
    assert(varbind_position == varbind.length);
    result.bindings.push_back(
        {{oid.value, oid.value + oid.length}, {value.tag, {value.value, value.value + value.length}}});
    if (result.bindings.size() == 1) {
      result.varbind = varbind;
      result.oid = oid;
      result.value = value;
    }
  }
  return result;
}

const MetricSnapshot NO_METRICS{};

MetricSnapshot make_test_metrics() {
 static constexpr char esphome_version[] = "2026.12.2";
 static constexpr char idf_version[] = "6.1.1";
 static constexpr char hostname[] = "snmp-node";
 static constexpr uint8_t ipv4[] = {192, 168, 1, 42};
 static constexpr uint8_t mac[] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
 static constexpr char chip_model[] = "ESP32-S3";
 static constexpr char reset_reason[] = "power-on";
 static constexpr char ssid[] = "HomeNet";
 static constexpr uint8_t bssid[] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
 MetricSnapshot snapshot{};
 const auto set_bytes = [&snapshot](MetricId id, uint8_t tag, const uint8_t *bytes, size_t length) {
   snapshot.values[static_cast<size_t>(id)] = {true, tag, bytes, length, 0, 0};
 };
 const auto set_text = [&set_bytes](MetricId id, const char *text, size_t length) {
   set_bytes(id, 0x04, reinterpret_cast<const uint8_t *>(text), length);
 };
 const auto set_integer = [&snapshot](MetricId id, int32_t value) {
   snapshot.values[static_cast<size_t>(id)] = {true, 0x02, nullptr, 0, value, 0};
 };
 const auto set_gauge = [&snapshot](MetricId id, uint32_t value) {
   snapshot.values[static_cast<size_t>(id)] = {true, 0x42, nullptr, 0, 0, value};
 };
 set_text(MetricId::METRIC_ESPHOME_VERSION, esphome_version, sizeof(esphome_version) - 1);
 set_text(MetricId::METRIC_ESP_IDF_VERSION, idf_version, sizeof(idf_version) - 1);
 set_text(MetricId::METRIC_HOSTNAME, hostname, sizeof(hostname) - 1);
 set_bytes(MetricId::METRIC_IPV4_ADDRESS, 0x40, ipv4, sizeof(ipv4));
 set_bytes(MetricId::METRIC_WIFI_MAC_ADDRESS, 0x04, mac, sizeof(mac));
 set_text(MetricId::METRIC_CHIP_MODEL, chip_model, sizeof(chip_model) - 1);
 set_gauge(MetricId::METRIC_CPU_FREQUENCY_MHZ, 240);
 set_text(MetricId::METRIC_RESET_REASON, reset_reason, sizeof(reset_reason) - 1);
 set_integer(MetricId::METRIC_WIFI_CONNECTED, 1);
 set_integer(MetricId::METRIC_WIFI_RSSI, -52);
 set_text(MetricId::METRIC_WIFI_SSID, ssid, sizeof(ssid) - 1);
 set_bytes(MetricId::METRIC_WIFI_BSSID, 0x04, bssid, sizeof(bssid));
 set_gauge(MetricId::METRIC_WIFI_CHANNEL, 6);
 set_gauge(MetricId::METRIC_INTERNAL_HEAP_TOTAL, 200000);
 set_gauge(MetricId::METRIC_INTERNAL_HEAP_FREE, 100000);
 set_gauge(MetricId::METRIC_INTERNAL_HEAP_MINIMUM_FREE, 80000);
 set_gauge(MetricId::METRIC_INTERNAL_HEAP_LARGEST_BLOCK, 64000);
 return snapshot;
}

bool run_request(const std::vector<uint8_t> &request, std::array<uint8_t, 512> *response, size_t *response_size,
                const MetricSnapshot &metrics = NO_METRICS) {
  constexpr char sys_descr[] = "ESPHome test (node)";
  constexpr char sys_contact[] = "operator";
  constexpr char sys_location[] = "home";
  return process_request(request.data(), request.size(), "secret", 6, sys_descr, sizeof(sys_descr) - 1, "node", 4,
                        sys_contact, sizeof(sys_contact) - 1, sys_location, sizeof(sys_location) - 1, metrics, 123,
                         response->data(), response->size(), response_size);
}

void test_supported_gets() {
  const std::array<uint8_t, 7> suffixes{{1, 2, 3, 4, 5, 6, 7}};
  for (size_t i = 0; i < suffixes.size(); i++) {
    const std::vector<uint8_t> oid{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, suffixes[i], 0x00};
    const auto request = make_request(0xA0, static_cast<int32_t>(100 + i), oid, nullptr, 0);
    std::array<uint8_t, 512> response{};
    size_t response_size = 0;
    assert(run_request(request, &response, &response_size));
    const ResponseFields decoded = decode_response(response.data(), response_size);
    assert(decoded.request_id == static_cast<int32_t>(100 + i));
    assert(decoded.error_status == 0 && decoded.error_index == 0);
    assert(decoded.oid.length == oid.size() &&
           std::memcmp(decoded.oid.value, oid.data(), oid.size()) == 0);
    if (suffixes[i] == 1) {
      constexpr char sys_descr[] = "ESPHome test (node)";
      assert(decoded.value.tag == 0x04 && decoded.value.length == sizeof(sys_descr) - 1);
      assert(std::memcmp(decoded.value.value, sys_descr, sizeof(sys_descr) - 1) == 0);
    } else if (suffixes[i] == 2) {
      const std::vector<uint8_t> expected{0x2B, 0x06, 0x01, 0x04, 0x01, 0x84, 0x95, 0x59};
      assert(decoded.value.tag == 0x06 && decoded.value.length == expected.size());
      assert(std::memcmp(decoded.value.value, expected.data(), expected.size()) == 0);
    } else if (suffixes[i] == 3) {
      assert(decoded.value.tag == 0x43 && decoded.value.length == 1 && decoded.value.value[0] == 123);
    } else if (suffixes[i] == 4) {
      assert(decoded.value.tag == 0x04 && decoded.value.length == 8);
      assert(std::memcmp(decoded.value.value, "operator", 8) == 0);
    } else if (suffixes[i] == 6) {
      assert(decoded.value.tag == 0x04 && decoded.value.length == 4);
      assert(std::memcmp(decoded.value.value, "home", 4) == 0);
    } else if (suffixes[i] == 7) {
      assert(decode_integer(decoded.value) == 72);
    } else {
      assert(decoded.value.tag == 0x04 && decoded.value.length == 4);
      assert(std::memcmp(decoded.value.value, "node", 4) == 0);
    }
  }
}

void test_invalid_community_is_silent() {
  const std::vector<uint8_t> oid{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00};
  const auto request = make_request(0xA0, 9, oid, nullptr, 0, 0x05, "secrex");
  std::array<uint8_t, 512> response{};
  size_t response_size = 999;
  assert(!process_request(request.data(), request.size(), "secret", 6, "descr", 5, "node", 4, "operator", 8, "home",
                          4, NO_METRICS, 0, response.data(), response.size(), &response_size));
  assert(response_size == 0);
}

void test_ipv4_client_allowlist() {
  const uint32_t allowed[] = {0xC0A80068, 0x0A000002};
  assert(is_ipv4_client_allowed(nullptr, 0, 0xC0A80068));
  assert(is_ipv4_client_allowed(allowed, 2, 0xC0A80068));
  assert(is_ipv4_client_allowed(allowed, 2, 0x0A000002));
  assert(!is_ipv4_client_allowed(allowed, 2, 0xC0A80069));
  assert(!is_ipv4_client_allowed(nullptr, 1, 0xC0A80068));
  assert(!is_ipv4_client_allowed(allowed, esphome::snmp::protocol::MAX_ALLOWED_CLIENTS + 1, 0xC0A80068));
}

void test_unsupported_request_types_are_dropped() {
  const std::vector<uint8_t> oid{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00};
  const auto request = make_request(0xA4, 17, oid, nullptr, 0);
  std::array<uint8_t, 512> response{};
  size_t response_size = 0;
  assert(!run_request(request, &response, &response_size));
  assert(response_size == 0);
}

void test_getnext_uses_numeric_oid_order_and_end_of_mib() {
  const std::vector<uint8_t> sys_descr{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00};
  const std::vector<uint8_t> sys_object_id{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x02, 0x00};
  const std::vector<uint8_t> sys_uptime{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x03, 0x00};
  const std::vector<uint8_t> sys_contact{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x04, 0x00};
  const std::vector<uint8_t> sys_name{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00};
  const std::vector<uint8_t> sys_location{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x06, 0x00};
  const std::vector<uint8_t> sys_services{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x07, 0x00};
  const std::vector<uint8_t> prefix{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01};

  const std::vector<std::pair<std::vector<uint8_t>, std::vector<uint8_t>>> cases = {
      {prefix, sys_descr},
      {sys_descr, sys_object_id},
      {sys_object_id, sys_uptime},
      {sys_uptime, sys_contact},
      {sys_contact, sys_name},
      {sys_name, sys_location},
      {sys_location, sys_services},
      {sys_services, sys_services}};
  for (size_t i = 0; i < cases.size(); i++) {
    const auto request = make_request(0xA1, static_cast<int32_t>(200 + i), cases[i].first, nullptr, 0);
    std::array<uint8_t, 512> response{};
    size_t response_size = 0;
    assert(run_request(request, &response, &response_size));
    const ResponseFields decoded = decode_response(response.data(), response_size);
    assert(decoded.error_status == 0 && decoded.bindings.size() == 1);
    assert(decoded.bindings[0].first == cases[i].second);
    if (i == cases.size() - 1) {
      assert(decoded.bindings[0].second.first == 0x82);
      assert(decoded.bindings[0].second.second.empty());
    } else {
      assert(decoded.bindings[0].second.first != 0x82);
    }
  }
}

void test_getbulk_non_repeaters_repetitions_and_end_of_mib() {
  const std::vector<uint8_t> sys_descr{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00};
  const std::vector<uint8_t> sys_uptime{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x03, 0x00};
  const std::vector<uint8_t> sys_contact{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x04, 0x00};
  const std::vector<uint8_t> sys_name{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00};
  const std::vector<uint8_t> sys_location{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x06, 0x00};
  const std::vector<uint8_t> sys_services{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x07, 0x00};
  const std::vector<RequestBinding> bindings = {
      {sys_descr, 0x05, {}}, {sys_descr, 0x05, {}}};
  const auto request = make_request_with_bindings(0xA5, 210, bindings, 1, 20);
  std::array<uint8_t, 512> response{};
  size_t response_size = 0;
  assert(run_request(request, &response, &response_size));
  const ResponseFields decoded = decode_response(response.data(), response_size);
  assert(decoded.error_status == 0 && decoded.bindings.size() == 7);
  assert(decoded.bindings[0].first == sys_uptime && decoded.bindings[0].second.first == 0x43);
  assert(decoded.bindings[1].first == sys_uptime && decoded.bindings[1].second.first == 0x43);
  assert(decoded.bindings[2].first == sys_contact && decoded.bindings[2].second.first == 0x04);
  assert(decoded.bindings[3].first == sys_name && decoded.bindings[3].second.first == 0x04);
  assert(decoded.bindings[4].first == sys_location && decoded.bindings[4].second.first == 0x04);
  assert(decoded.bindings[5].first == sys_services && decoded.bindings[5].second.first == 0x02);
  assert(decoded.bindings[6].first == sys_services && decoded.bindings[6].second.first == 0x82);
}

void test_getbulk_mixed_columns_continue_until_all_end() {
  const std::vector<uint8_t> sys_services_instance{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x07, 0x01};
  const std::vector<uint8_t> sys_location{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x06, 0x00};
  const std::vector<uint8_t> sys_services{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x07, 0x00};
  const std::vector<RequestBinding> bindings = {{sys_services_instance, 0x05, {}}, {sys_location, 0x05, {}}};
  const auto request = make_request_with_bindings(0xA5, 218, bindings, 0, 20);
  std::array<uint8_t, 512> response{};
  size_t response_size = 0;
  assert(run_request(request, &response, &response_size));
  const ResponseFields decoded = decode_response(response.data(), response_size);
  assert(decoded.error_status == 0 && decoded.bindings.size() == 4);
  assert(decoded.bindings[0].first == sys_services_instance && decoded.bindings[0].second.first == 0x82);
  assert(decoded.bindings[1].first == sys_services && decoded.bindings[1].second.first == 0x02);
  assert(decoded.bindings[1].second.second == std::vector<uint8_t>{72});
  assert(decoded.bindings[2].first == sys_services_instance && decoded.bindings[2].second.first == 0x82);
  assert(decoded.bindings[3].first == sys_services && decoded.bindings[3].second.first == 0x82);
}

void test_development_metrics_get_and_availability() {
  const MetricSnapshot metrics = make_test_metrics();
  const std::vector<uint8_t> version_oid = metric_oid(1, 1);
  const auto version_request = make_request(0xA0, 299, version_oid, nullptr, 0);
  std::array<uint8_t, 512> response{};
  size_t response_size = 0;
  assert(run_request(version_request, &response, &response_size, metrics));
  const ResponseFields version = decode_response(response.data(), response_size);
  constexpr char expected_version[] = "2026.12.2";
  assert(version.value.tag == 0x04 && version.value.length == sizeof(expected_version) - 1);
  assert(std::memcmp(version.value.value, expected_version, sizeof(expected_version) - 1) == 0);

  struct Case {
    uint32_t group;
    uint32_t id;
    uint8_t expected_tag;
  };
  const Case cases[] = {{1, 1, 0x04}, {1, 2, 0x04}, {1, 3, 0x04}, {1, 4, 0x40}, {1, 5, 0x04},
                        {1, 6, 0x04}, {1, 7, 0x42}, {1, 8, 0x04}, {2, 1, 0x02}, {2, 2, 0x02},
                        {2, 3, 0x04}, {2, 4, 0x04}, {2, 5, 0x42}, {3, 1, 0x42}, {3, 2, 0x42},
                        {3, 3, 0x42}, {3, 4, 0x42}};
  for (size_t i = 0; i < std::size(cases); i++) {
    const std::vector<uint8_t> oid = metric_oid(cases[i].group, cases[i].id);
    const auto request = make_request(0xA0, static_cast<int32_t>(300 + i), oid, nullptr, 0);
    assert(run_request(request, &response, &response_size, metrics));
    const ResponseFields decoded = decode_response(response.data(), response_size);
    assert(decoded.error_status == 0 && decoded.oid.length == oid.size());
    assert(std::memcmp(decoded.oid.value, oid.data(), oid.size()) == 0);
    assert(decoded.value.tag == cases[i].expected_tag);
  }

  const std::vector<uint8_t> rssi_oid = metric_oid(2, 2);
  const auto rssi_request = make_request(0xA0, 320, rssi_oid, nullptr, 0);
  assert(run_request(rssi_request, &response, &response_size, metrics));
  assert(decode_integer(decode_response(response.data(), response_size).value) == -52);

  const std::vector<uint8_t> hostname_oid = metric_oid(1, 3);
  const auto hostname_request = make_request(0xA0, 323, hostname_oid, nullptr, 0);
  assert(run_request(hostname_request, &response, &response_size, metrics));
  const ResponseFields hostname = decode_response(response.data(), response_size);
  assert(hostname.value.length == 9 && std::memcmp(hostname.value.value, "snmp-node", 9) == 0);

  const std::vector<uint8_t> ip_oid = metric_oid(1, 4);
  const auto ip_request = make_request(0xA0, 324, ip_oid, nullptr, 0);
  assert(run_request(ip_request, &response, &response_size, metrics));
  const ResponseFields ip = decode_response(response.data(), response_size);
  const uint8_t expected_ip[] = {192, 168, 1, 42};
  assert(ip.value.tag == 0x40 && ip.value.length == sizeof(expected_ip));
  assert(std::memcmp(ip.value.value, expected_ip, sizeof(expected_ip)) == 0);

  const std::vector<uint8_t> free_heap_oid = metric_oid(3, 2);
  const auto free_heap_request = make_request(0xA0, 325, free_heap_oid, nullptr, 0);
  assert(run_request(free_heap_request, &response, &response_size, metrics));
  assert(decode_unsigned_application(decode_response(response.data(), response_size).value, 0x42) == 100000);

  const std::vector<uint8_t> psram_oid = metric_oid(3, 5);
  const auto psram_request = make_request(0xA0, 321, psram_oid, nullptr, 0);
  assert(run_request(psram_request, &response, &response_size, metrics));
  const ResponseFields unavailable = decode_response(response.data(), response_size);
  assert(unavailable.error_status == 0 && unavailable.value.tag == 0x81);

  const std::vector<uint8_t> unknown_oid = metric_oid(1, 99);
  const auto unknown_request = make_request(0xA0, 322, unknown_oid, nullptr, 0);
  assert(run_request(unknown_request, &response, &response_size, metrics));
  const ResponseFields unknown = decode_response(response.data(), response_size);
  assert(unknown.error_status == 0 && unknown.value.tag == 0x80);

  const std::vector<uint8_t> invalid_instance_oid = metric_oid(1, 1, 1);
  const auto invalid_instance_request = make_request(0xA0, 326, invalid_instance_oid, nullptr, 0);
  assert(run_request(invalid_instance_request, &response, &response_size, metrics));
  const ResponseFields invalid_instance = decode_response(response.data(), response_size);
  assert(invalid_instance.error_status == 0 && invalid_instance.value.tag == 0x81);
}

void test_get_supports_more_than_eight_varbinds() {
  const MetricSnapshot metrics = make_test_metrics();
  const std::vector<RequestBinding> bindings = {
      {metric_oid(1, 1), 0x05, {}}, {metric_oid(1, 2), 0x05, {}}, {metric_oid(1, 3), 0x05, {}},
      {metric_oid(1, 4), 0x05, {}}, {metric_oid(1, 5), 0x05, {}}, {metric_oid(1, 6), 0x05, {}},
      {metric_oid(1, 7), 0x05, {}}, {metric_oid(1, 8), 0x05, {}}, {metric_oid(2, 1), 0x05, {}},
      {metric_oid(2, 2), 0x05, {}}};
  std::array<uint8_t, 512> response{};
  size_t response_size = 0;

  const auto eight_binding_request =
      make_request_with_bindings(0xA0, 328, std::vector<RequestBinding>(bindings.begin(), bindings.begin() + 8));
  assert(run_request(eight_binding_request, &response, &response_size, metrics));
  const ResponseFields eight_binding_response = decode_response(response.data(), response_size);
  assert(eight_binding_response.error_status == 0 && eight_binding_response.error_index == 0);
  assert(eight_binding_response.bindings.size() == 8);

  const auto ten_binding_request = make_request_with_bindings(0xA0, 329, bindings);
  assert(run_request(ten_binding_request, &response, &response_size, metrics));
  const ResponseFields ten_binding_response = decode_response(response.data(), response_size);
  assert(ten_binding_response.request_id == 329);
  assert(ten_binding_response.error_status == 0 && ten_binding_response.error_index == 0);
  assert(ten_binding_response.bindings.size() == bindings.size());
  for (size_t i = 0; i < bindings.size(); i++)
    assert(ten_binding_response.bindings[i].first == bindings[i].oid);

  const auto &cpu_frequency = ten_binding_response.bindings[6].second;
  const Element cpu_frequency_value{cpu_frequency.first, cpu_frequency.second.data(), cpu_frequency.second.size()};
  assert(decode_unsigned_application(cpu_frequency_value, 0x42) == 240);
  const auto &wifi_connected = ten_binding_response.bindings[8].second;
  const Element wifi_connected_value{wifi_connected.first, wifi_connected.second.data(), wifi_connected.second.size()};
  assert(decode_integer(wifi_connected_value) == 1);
  const auto &wifi_rssi = ten_binding_response.bindings[9].second;
  const Element wifi_rssi_value{wifi_rssi.first, wifi_rssi.second.data(), wifi_rssi.second.size()};
  assert(decode_integer(wifi_rssi_value) == -52);
}

void test_development_metrics_getnext_and_getbulk_order() {
  const MetricSnapshot metrics = make_test_metrics();
  const std::vector<uint8_t> sys_services{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x07, 0x00};
  const std::vector<std::vector<uint8_t>> expected = {
      metric_oid(1, 1), metric_oid(1, 2), metric_oid(1, 3), metric_oid(1, 4), metric_oid(1, 5),
      metric_oid(1, 6), metric_oid(1, 7), metric_oid(1, 8), metric_oid(2, 1), metric_oid(2, 2),
      metric_oid(2, 3), metric_oid(2, 4), metric_oid(2, 5), metric_oid(3, 1), metric_oid(3, 2),
      metric_oid(3, 3), metric_oid(3, 4)};
  std::vector<uint8_t> cursor = sys_services;
  std::array<uint8_t, 512> response{};
  size_t response_size = 0;
  for (const std::vector<uint8_t> &expected_oid : expected) {
    const auto request = make_request(0xA1, 330, cursor, nullptr, 0);
    assert(run_request(request, &response, &response_size, metrics));
    const ResponseFields decoded = decode_response(response.data(), response_size);
    assert(decoded.error_status == 0 && decoded.oid.length == expected_oid.size());
    assert(std::memcmp(decoded.oid.value, expected_oid.data(), expected_oid.size()) == 0);
    cursor = expected_oid;
  }

  const auto end_request = make_request(0xA1, 331, cursor, nullptr, 0);
  assert(run_request(end_request, &response, &response_size, metrics));
  const ResponseFields end = decode_response(response.data(), response_size);
  assert(end.error_status == 0 && end.value.tag == 0x82);

  const auto bulk_request =
      make_request_with_bindings(0xA5, 332, {{sys_services, 0x05, {}}}, 0, 3);
  assert(run_request(bulk_request, &response, &response_size, metrics));
  const ResponseFields bulk = decode_response(response.data(), response_size);
  assert(bulk.error_status == 0 && bulk.bindings.size() == 3);
  assert(bulk.bindings[0].first == expected[0]);
  assert(bulk.bindings[1].first == expected[1]);
  assert(bulk.bindings[2].first == expected[2]);
}

void test_getbulk_bounds_repetitions_and_response_size() {
  const std::vector<uint8_t> sys_descr{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00};
  const std::vector<RequestBinding> bindings = {{sys_descr, 0x05, {}}};
  const std::vector<RequestBinding> many_repeaters(8, bindings.front());
  const auto request = make_request_with_bindings(0xA5, 211, many_repeaters, 0, INT32_MAX);
  std::array<uint8_t, 512> response{};
  size_t response_size = 0;
  assert(process_request(request.data(), request.size(), "secret", 6, "descr", 5, "node", 4, "operator", 8, "home", 4,
                         NO_METRICS, 123, response.data(), response.size(), &response_size));
  const ResponseFields decoded = decode_response(response.data(), response_size);
  assert(response_size <= response.size());
  assert(decoded.error_status == 0 && decoded.bindings.size() == 16);

  response_size = 0;
  assert(process_request(request.data(), request.size(), "secret", 6, "descr", 5, "node", 4, "operator", 8, "home", 4,
                         NO_METRICS, 123, response.data(), 48, &response_size));
  assert(response_size <= 48);
  const ResponseFields bounded = decode_response(response.data(), response_size);
  assert(bounded.error_status == 0 && !bounded.bindings.empty());
  assert(bounded.bindings.size() < 16);

  const auto zero_repetitions = make_request_with_bindings(0xA5, 213, bindings, -1, -1);
  response_size = 0;
  assert(run_request(zero_repetitions, &response, &response_size));
  const ResponseFields empty = decode_response(response.data(), response_size);
  assert(empty.error_status == 0 && empty.bindings.empty());

  const auto non_repeaters_clamped = make_request_with_bindings(0xA5, 214, bindings, INT32_MAX, 0);
  response_size = 0;
  assert(run_request(non_repeaters_clamped, &response, &response_size));
  const ResponseFields clamped = decode_response(response.data(), response_size);
  assert(clamped.error_status == 0 && clamped.bindings.size() == 1);

  const auto all_non_repeaters = make_request_with_bindings(0xA5, 215, bindings, INT32_MAX, INT32_MAX);
  response_size = 0;
  assert(run_request(all_non_repeaters, &response, &response_size));
  const ResponseFields no_repeater_columns = decode_response(response.data(), response_size);
  assert(no_repeater_columns.error_status == 0 && no_repeater_columns.bindings.size() == 1);

  const auto no_varbinds = make_request_with_bindings(0xA5, 216, {}, 0, INT32_MAX);
  response_size = 0;
  assert(run_request(no_varbinds, &response, &response_size));
  const ResponseFields empty_bulk = decode_response(response.data(), response_size);
  assert(empty_bulk.error_status == 0 && empty_bulk.bindings.empty());
}

void test_empty_get_varbind_lists_return_empty_responses() {
  for (uint8_t pdu_tag : {static_cast<uint8_t>(0xA0), static_cast<uint8_t>(0xA1)}) {
    const auto request = make_request_with_bindings(pdu_tag, 217, {});
    std::array<uint8_t, 512> response{};
    size_t response_size = 0;
    assert(run_request(request, &response, &response_size));
    const ResponseFields decoded = decode_response(response.data(), response_size);
    assert(decoded.error_status == 0 && decoded.bindings.empty());
  }
}

void test_getnext_and_getbulk_reject_non_null_varbind_values() {
  const std::vector<uint8_t> oid{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00};
  const std::vector<RequestBinding> bindings = {{oid, 0x04, {'x'}}};
  std::array<uint8_t, 512> response{};
  size_t response_size = 999;
  for (uint8_t pdu_tag : {static_cast<uint8_t>(0xA1), static_cast<uint8_t>(0xA5)}) {
    const auto request = make_request_with_bindings(pdu_tag, 212, bindings, 0, 1);
    assert(!run_request(request, &response, &response_size));
    assert(response_size == 0);
  }
}

void test_malformed_packets_and_oids_are_dropped() {
  const std::vector<uint8_t> valid_oid{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00};
  auto truncated = make_request(0xA0, 10, valid_oid, nullptr, 0);
  truncated.pop_back();
  std::array<uint8_t, 512> response{};
  size_t response_size = 0;
  assert(!run_request(truncated, &response, &response_size));

  const std::vector<uint8_t> malformed_oid{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x80};
  for (uint8_t pdu_tag : {static_cast<uint8_t>(0xA0), static_cast<uint8_t>(0xA1), static_cast<uint8_t>(0xA5)}) {
    const auto malformed = make_request(pdu_tag, 11, malformed_oid, nullptr, 0);
    assert(!run_request(malformed, &response, &response_size));
  }
}

void test_unknown_oid_returns_exception() {
  const std::vector<uint8_t> unknown_oid{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x09, 0x00};
  const auto request = make_request(0xA0, 12, unknown_oid, nullptr, 0);
  std::array<uint8_t, 512> response{};
  size_t response_size = 0;
  assert(run_request(request, &response, &response_size));
  const ResponseFields decoded = decode_response(response.data(), response_size);
  assert(decoded.error_status == 0 && decoded.error_index == 0);
  assert(decoded.value.tag == 0x80 && decoded.value.length == 0);
}

void test_sysobjectid_returns_project_pen() {
  const std::vector<uint8_t> oid{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x02, 0x00};
  const auto request = make_request(0xA0, 18, oid, nullptr, 0);
  std::array<uint8_t, 512> response{};
  size_t response_size = 0;
  assert(run_request(request, &response, &response_size));
  const ResponseFields decoded = decode_response(response.data(), response_size);
  const std::vector<uint8_t> expected{0x2B, 0x06, 0x01, 0x04, 0x01, 0x84, 0x95, 0x59};
  assert(decoded.error_status == 0 && decoded.value.tag == 0x06 && decoded.value.length == expected.size());
  assert(std::memcmp(decoded.value.value, expected.data(), expected.size()) == 0);
}

void test_known_scalar_with_invalid_instance_returns_exception() {
  const std::vector<uint8_t> invalid_instance_oid{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x01};
  const auto request = make_request(0xA0, 16, invalid_instance_oid, nullptr, 0);
  std::array<uint8_t, 512> response{};
  size_t response_size = 0;
  assert(run_request(request, &response, &response_size));
  const ResponseFields decoded = decode_response(response.data(), response_size);
  assert(decoded.error_status == 0 && decoded.value.tag == 0x81 && decoded.value.length == 0);
}

void test_set_is_rejected() {
  const std::vector<uint8_t> oid{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00};
  const uint8_t value[] = {'x'};
  const auto request = make_request(0xA3, 13, oid, value, sizeof(value), 0x04);
  std::array<uint8_t, 512> response{};
  size_t response_size = 0;
  assert(run_request(request, &response, &response_size));
  const ResponseFields decoded = decode_response(response.data(), response_size);
  assert(decoded.error_status == 17 && decoded.error_index == 1);
  assert(decoded.value.tag == 0x04 && decoded.value.length == 1 && decoded.value.value[0] == 'x');

  const std::vector<uint8_t> metric = metric_oid(1, 1);
  const auto metric_request = make_request(0xA3, 327, metric, value, sizeof(value), 0x04);
  assert(run_request(metric_request, &response, &response_size));
  const ResponseFields metric_result = decode_response(response.data(), response_size);
  assert(metric_result.error_status == 17 && metric_result.error_index == 1);
}

void test_uptime_is_in_hundredths_of_a_second() {
  assert(uptime_to_timeticks(0) == 0);
  assert(uptime_to_timeticks(1000000) == 100);
  assert(uptime_to_timeticks(12345678) == 1234);
  assert(uptime_to_timeticks((static_cast<uint64_t>(UINT32_MAX) + 1) * 10000ULL) == 0);
}

void test_timeticks_uses_unsigned_ber_encoding() {
  const std::vector<uint8_t> oid{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x03, 0x00};
  const auto request = make_request(0xA0, 14, oid, nullptr, 0);
  const uint32_t tick_values[] = {128, 0x80000000};
  const uint8_t expected_first_bytes[][2] = {{0x00, 0x80}, {0x00, 0x80}};
  const size_t expected_lengths[] = {2, 5};

  for (size_t i = 0; i < 2; i++) {
    std::array<uint8_t, 512> response{};
    size_t response_size = 0;
    assert(process_request(request.data(), request.size(), "secret", 6, "descr", 5, "node", 4, "operator", 8, "home",
                           4, NO_METRICS, tick_values[i], response.data(), response.size(), &response_size));
    const ResponseFields decoded = decode_response(response.data(), response_size);
    assert(decoded.value.tag == 0x43 && decoded.value.length == expected_lengths[i]);
    assert(decoded.value.value[0] == expected_first_bytes[i][0]);
    if (i == 0)
      assert(decoded.value.value[1] == expected_first_bytes[i][1]);
    else
      assert(decoded.value.value[1] == 0x80 && decoded.value.value[2] == 0 && decoded.value.value[3] == 0 &&
             decoded.value.value[4] == 0);
  }
}

void test_long_ber_lengths_are_encoded() {
  const std::vector<uint8_t> oid{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00};
  const auto request = make_request(0xA0, 15, oid, nullptr, 0);
  const std::string description(180, 'x');
  std::array<uint8_t, 512> response{};
  size_t response_size = 0;
  assert(process_request(request.data(), request.size(), "secret", 6, description.data(), description.size(), "node",
                         4, "operator", 8, "home", 4, NO_METRICS, 123, response.data(), response.size(),
                         &response_size));
  const ResponseFields decoded = decode_response(response.data(), response_size);
  assert(decoded.error_status == 0 && decoded.value.tag == 0x04 && decoded.value.length == description.size());
  assert(std::memcmp(decoded.value.value, description.data(), description.size()) == 0);
}

}  // namespace

int main() {
  test_supported_gets();
  test_invalid_community_is_silent();
  test_ipv4_client_allowlist();
  test_unsupported_request_types_are_dropped();
  test_malformed_packets_and_oids_are_dropped();
  test_getnext_uses_numeric_oid_order_and_end_of_mib();
  test_getbulk_non_repeaters_repetitions_and_end_of_mib();
  test_getbulk_mixed_columns_continue_until_all_end();
  test_development_metrics_get_and_availability();
  test_get_supports_more_than_eight_varbinds();
  test_development_metrics_getnext_and_getbulk_order();
  test_getbulk_bounds_repetitions_and_response_size();
  test_getnext_and_getbulk_reject_non_null_varbind_values();
  test_empty_get_varbind_lists_return_empty_responses();
  test_unknown_oid_returns_exception();
  test_sysobjectid_returns_project_pen();
  test_known_scalar_with_invalid_instance_returns_exception();
  test_set_is_rejected();
  test_uptime_is_in_hundredths_of_a_second();
  test_timeticks_uses_unsigned_ber_encoding();
  test_long_ber_lengths_are_encoded();
  return 0;
}
