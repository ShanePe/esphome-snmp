#include "snmp_protocol.h"

#include <array>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

using esphome::snmp::protocol::process_request;
using esphome::snmp::protocol::uptime_to_timeticks;

namespace {

struct Element {
  uint8_t tag;
  const uint8_t *value;
  size_t length;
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

std::vector<uint8_t> make_request(uint8_t pdu_tag, int32_t request_id, const std::vector<uint8_t> &oid_content,
                                  const uint8_t *value, size_t value_length, uint8_t value_tag = 0x05,
                                  const char *community = "secret") {
  std::vector<uint8_t> varbind_content;
  append(&varbind_content, tlv(0x06, oid_content.data(), oid_content.size()));
  append(&varbind_content, tlv(value_tag, value, value_length));
  const auto varbind = tlv(0x30, varbind_content.data(), varbind_content.size());
  const auto varbind_list = tlv(0x30, varbind.data(), varbind.size());

  std::vector<uint8_t> pdu_content;
  append(&pdu_content, integer(request_id));
  append(&pdu_content, integer(0));
  append(&pdu_content, integer(0));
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

struct ResponseFields {
  int32_t request_id;
  int32_t error_status;
  int32_t error_index;
  Element oid;
  Element varbind;
  Element value;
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

  ResponseFields result{decode_integer(request_id), decode_integer(error_status), decode_integer(error_index), {}, {}, {}};
  if (bindings.length > 0) {
    size_t bindings_position = 0;
    assert(read_tlv(bindings.value, bindings.length, &bindings_position, &result.varbind));
    assert(result.varbind.tag == 0x30 && bindings_position == bindings.length);
    size_t varbind_position = 0;
    assert(read_tlv(result.varbind.value, result.varbind.length, &varbind_position, &result.oid) &&
           result.oid.tag == 0x06);
    assert(read_tlv(result.varbind.value, result.varbind.length, &varbind_position, &result.value));
    assert(varbind_position == result.varbind.length);
  }
  return result;
}

bool run_request(const std::vector<uint8_t> &request, std::array<uint8_t, 512> *response, size_t *response_size) {
  constexpr char sys_descr[] = "ESPHome test (node)";
  return process_request(request.data(), request.size(), "secret", 6, sys_descr, sizeof(sys_descr) - 1, "node", 4,
                         123, response->data(), response->size(), response_size);
}

void test_supported_gets() {
  const std::array<uint8_t, 3> suffixes{{1, 3, 5}};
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
    } else if (suffixes[i] == 3) {
      assert(decoded.value.tag == 0x43 && decoded.value.length == 1 && decoded.value.value[0] == 123);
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
  assert(!process_request(request.data(), request.size(), "secret", 6, "descr", 5, "node", 4, 0, response.data(),
                         response.size(), &response_size));
  assert(response_size == 0);
}

void test_unsupported_request_types_are_dropped() {
  const std::vector<uint8_t> oid{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00};
  const auto request = make_request(0xA1, 17, oid, nullptr, 0);
  std::array<uint8_t, 512> response{};
  size_t response_size = 0;
  assert(!run_request(request, &response, &response_size));
  assert(response_size == 0);
}

void test_malformed_packets_and_oids_are_dropped() {
  const std::vector<uint8_t> valid_oid{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00};
  auto truncated = make_request(0xA0, 10, valid_oid, nullptr, 0);
  truncated.pop_back();
  std::array<uint8_t, 512> response{};
  size_t response_size = 0;
  assert(!run_request(truncated, &response, &response_size));

  const std::vector<uint8_t> malformed_oid{0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x80};
  const auto malformed = make_request(0xA0, 11, malformed_oid, nullptr, 0);
  assert(!run_request(malformed, &response, &response_size));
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
    assert(process_request(request.data(), request.size(), "secret", 6, "descr", 5, "node", 4, tick_values[i],
                           response.data(), response.size(), &response_size));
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
  assert(process_request(request.data(), request.size(), "secret", 6, description.data(), description.size(), "node", 4,
                         123, response.data(), response.size(), &response_size));
  const ResponseFields decoded = decode_response(response.data(), response_size);
  assert(decoded.error_status == 0 && decoded.value.tag == 0x04 && decoded.value.length == description.size());
  assert(std::memcmp(decoded.value.value, description.data(), description.size()) == 0);
}

}  // namespace

int main() {
  test_supported_gets();
  test_invalid_community_is_silent();
  test_unsupported_request_types_are_dropped();
  test_malformed_packets_and_oids_are_dropped();
  test_unknown_oid_returns_exception();
  test_known_scalar_with_invalid_instance_returns_exception();
  test_set_is_rejected();
  test_uptime_is_in_hundredths_of_a_second();
  test_timeticks_uses_unsigned_ber_encoding();
  test_long_ber_lengths_are_encoded();
  return 0;
}
