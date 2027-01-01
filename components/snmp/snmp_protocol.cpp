#include "snmp_protocol.h"

#include <algorithm>
#include <array>
#include <climits>
#include <cstring>
#include <iterator>

namespace esphome {
namespace snmp {
namespace protocol {
namespace {

constexpr uint8_t BER_INTEGER = 0x02;
constexpr uint8_t BER_OCTET_STRING = 0x04;
constexpr uint8_t BER_NULL = 0x05;
constexpr uint8_t BER_OBJECT_IDENTIFIER = 0x06;
constexpr uint8_t BER_SEQUENCE = 0x30;
constexpr uint8_t BER_TIMETICKS = 0x43;
constexpr uint8_t BER_IP_ADDRESS = 0x40;
constexpr uint8_t BER_GAUGE32 = 0x42;
constexpr uint8_t BER_NO_SUCH_OBJECT = 0x80;
constexpr uint8_t BER_NO_SUCH_INSTANCE = 0x81;
constexpr uint8_t BER_END_OF_MIB_VIEW = 0x82;
constexpr uint8_t PDU_GET_REQUEST = 0xA0;
constexpr uint8_t PDU_GET_NEXT_REQUEST = 0xA1;
constexpr uint8_t PDU_RESPONSE = 0xA2;
constexpr uint8_t PDU_SET_REQUEST = 0xA3;
constexpr uint8_t PDU_GET_BULK_REQUEST = 0xA5;

constexpr uint32_t SNMP_ERROR_TOO_BIG = 1;
constexpr uint32_t SNMP_ERROR_GEN_ERR = 5;
constexpr uint32_t SNMP_ERROR_NOT_WRITABLE = 17;
constexpr size_t MAX_VARBINDS = 16;
constexpr size_t MAX_BULK_RESPONSE_VARBINDS = 16;
constexpr size_t MAX_OID_ARCS = 128;

struct Element {
  uint8_t tag;
  const uint8_t *value;
  size_t length;
};

class Reader {
 public:
  Reader(const uint8_t *data, size_t size) : data_(data), size_(size), position_(0) {}

  bool read_element(Element *element) {
    if (element == nullptr || this->position_ >= this->size_)
      return false;

    const uint8_t tag = this->data_[this->position_++];
    if ((tag & 0x1F) == 0x1F || this->position_ >= this->size_)
      return false;

    const uint8_t first_length = this->data_[this->position_++];
    size_t length = 0;
    if ((first_length & 0x80) == 0) {
      length = first_length;
    } else {
      const size_t length_octets = first_length & 0x7F;
      if (length_octets == 0 || length_octets > 2 || length_octets > this->size_ - this->position_)
        return false;
      for (size_t i = 0; i < length_octets; i++)
        length = (length << 8) | this->data_[this->position_++];
    }

    if (length > this->size_ - this->position_)
      return false;

    element->tag = tag;
    element->value = this->data_ + this->position_;
    element->length = length;
    this->position_ += length;
    return true;
  }

  bool done() const { return this->position_ == this->size_; }

 private:
  const uint8_t *data_;
  size_t size_;
  size_t position_;
};

class Writer {
 public:
  Writer(uint8_t *data, size_t capacity) : data_(data), capacity_(capacity), position_(0) {}

  bool write_tlv(uint8_t tag, const uint8_t *value, size_t length) {
    if (length > 0 && value == nullptr)
      return false;
    if (!this->write_byte(tag) || !this->write_length(length))
      return false;
    if (length > this->capacity_ - this->position_)
      return false;
    if (length > 0)
      std::memcpy(this->data_ + this->position_, value, length);
    this->position_ += length;
    return true;
  }

  bool write_raw(const uint8_t *value, size_t length) {
    if (length > this->capacity_ - this->position_ || (length > 0 && value == nullptr))
      return false;
    if (length > 0)
      std::memcpy(this->data_ + this->position_, value, length);
    this->position_ += length;
    return true;
  }

  bool write_integer(int32_t value) {
    const uint32_t bits = static_cast<uint32_t>(value);
    uint8_t bytes[4] = {static_cast<uint8_t>(bits >> 24), static_cast<uint8_t>(bits >> 16),
                        static_cast<uint8_t>(bits >> 8), static_cast<uint8_t>(bits)};
    size_t start = 0;
    while (start < 3 && ((bytes[start] == 0x00 && (bytes[start + 1] & 0x80) == 0) ||
                         (bytes[start] == 0xFF && (bytes[start + 1] & 0x80) != 0)))
      start++;
    return this->write_tlv(BER_INTEGER, bytes + start, sizeof(bytes) - start);
  }

  bool write_unsigned_application(uint8_t tag, uint32_t value) {
    uint8_t bytes[5] = {0, static_cast<uint8_t>(value >> 24), static_cast<uint8_t>(value >> 16),
                        static_cast<uint8_t>(value >> 8), static_cast<uint8_t>(value)};
    size_t start = 1;
    while (start < 4 && bytes[start] == 0)
      start++;
    if ((bytes[start] & 0x80) != 0)
      start--;
    return this->write_tlv(tag, bytes + start, sizeof(bytes) - start);
  }

  bool write_unsigned_timeticks(uint32_t value) { return this->write_unsigned_application(BER_TIMETICKS, value); }

  size_t size() const { return this->position_; }

 private:
  bool write_byte(uint8_t value) {
    if (this->position_ >= this->capacity_)
      return false;
    this->data_[this->position_++] = value;
    return true;
  }

  bool write_length(size_t length) {
    if (length < 0x80)
      return this->write_byte(static_cast<uint8_t>(length));

    size_t octets = 0;
    for (size_t value = length; value != 0; value >>= 8)
      octets++;
    if (octets > 2 || !this->write_byte(static_cast<uint8_t>(0x80 | octets)))
      return false;
    for (size_t i = octets; i > 0; i--)
      if (!this->write_byte(static_cast<uint8_t>(length >> ((i - 1) * 8))))
        return false;
    return true;
  }

  uint8_t *data_;
  size_t capacity_;
  size_t position_;
};

enum class SystemObject {
  UNKNOWN,
  NO_SUCH_INSTANCE,
  SYS_DESCR,
  SYS_OBJECT_ID,
  SYS_NAME,
  SYS_UPTIME,
  SYS_CONTACT,
  SYS_LOCATION,
  SYS_SERVICES,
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
};

struct VarBind {
  const uint8_t *oid;
  size_t oid_length;
  SystemObject object;
};

struct Request {
  int32_t request_id;
  uint8_t pdu_tag;
  int32_t non_repeaters;
  int32_t max_repetitions;
  size_t binding_count;
  bool too_many_bindings;
  const uint8_t *bindings;
  size_t bindings_length;
  std::array<VarBind, MAX_VARBINDS> varbinds;
};

constexpr uint32_t SYS_DESCR_ARCS[] = {1, 3, 6, 1, 2, 1, 1, 1, 0};
constexpr uint32_t SYS_OBJECT_ID_ARCS[] = {1, 3, 6, 1, 2, 1, 1, 2, 0};
constexpr uint32_t SYS_UPTIME_ARCS[] = {1, 3, 6, 1, 2, 1, 1, 3, 0};
constexpr uint32_t SYS_CONTACT_ARCS[] = {1, 3, 6, 1, 2, 1, 1, 4, 0};
constexpr uint32_t SYS_NAME_ARCS[] = {1, 3, 6, 1, 2, 1, 1, 5, 0};
constexpr uint32_t SYS_LOCATION_ARCS[] = {1, 3, 6, 1, 2, 1, 1, 6, 0};
constexpr uint32_t SYS_SERVICES_ARCS[] = {1, 3, 6, 1, 2, 1, 1, 7, 0};
constexpr int32_t SYS_SERVICES_VALUE = 72;

#define SNMP_METRIC_OID(name, group, id) \
  constexpr uint32_t name##_ARCS[] = {1, 3, 6, 1, 4, 1, PROJECT_PEN, 1, group, id, 0}
SNMP_METRIC_OID(ESPHOME_VERSION, 1, 1);
SNMP_METRIC_OID(ESP_IDF_VERSION, 1, 2);
SNMP_METRIC_OID(HOSTNAME, 1, 3);
SNMP_METRIC_OID(IPV4_ADDRESS, 1, 4);
SNMP_METRIC_OID(WIFI_MAC_ADDRESS, 1, 5);
SNMP_METRIC_OID(CHIP_MODEL, 1, 6);
SNMP_METRIC_OID(CPU_FREQUENCY_MHZ, 1, 7);
SNMP_METRIC_OID(RESET_REASON, 1, 8);
SNMP_METRIC_OID(WIFI_CONNECTED, 2, 1);
SNMP_METRIC_OID(WIFI_RSSI, 2, 2);
SNMP_METRIC_OID(WIFI_SSID, 2, 3);
SNMP_METRIC_OID(WIFI_BSSID, 2, 4);
SNMP_METRIC_OID(WIFI_CHANNEL, 2, 5);
SNMP_METRIC_OID(INTERNAL_HEAP_TOTAL, 3, 1);
SNMP_METRIC_OID(INTERNAL_HEAP_FREE, 3, 2);
SNMP_METRIC_OID(INTERNAL_HEAP_MINIMUM_FREE, 3, 3);
SNMP_METRIC_OID(INTERNAL_HEAP_LARGEST_BLOCK, 3, 4);
SNMP_METRIC_OID(PSRAM_TOTAL, 3, 5);
SNMP_METRIC_OID(PSRAM_FREE, 3, 6);
#undef SNMP_METRIC_OID

struct EncodedOid {
  std::array<uint8_t, 24> bytes{};
  size_t length{0};
};

constexpr EncodedOid encode_oid(const uint32_t *arcs, size_t arc_count) {
  EncodedOid result{};
  if (arcs == nullptr || arc_count < 2)
    return result;

  for (size_t arc_index = 0; arc_index < arc_count; arc_index++) {
    uint64_t subidentifier = arcs[arc_index];
    if (arc_index == 0) {
      if (arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39))
        return {};
      subidentifier = static_cast<uint64_t>(arcs[0]) * 40 + arcs[1];
      arc_index++;
    }

    std::array<uint8_t, 5> encoded{};
    size_t encoded_length = 0;
    do {
      encoded[encoded_length++] = static_cast<uint8_t>(subidentifier & 0x7F);
      subidentifier >>= 7;
    } while (subidentifier != 0 && encoded_length < encoded.size());
    if (subidentifier != 0 || encoded_length > result.bytes.size() - result.length)
      return {};

    for (size_t i = encoded_length; i > 0; i--) {
      uint8_t byte = encoded[i - 1];
      if (i > 1)
        byte |= 0x80;
      result.bytes[result.length++] = byte;
    }
  }
  return result;
}

constexpr uint32_t PROJECT_OBJECT_ID_ARCS[] = {1, 3, 6, 1, 4, 1, PROJECT_PEN};
constexpr EncodedOid PROJECT_OBJECT_ID = encode_oid(PROJECT_OBJECT_ID_ARCS, std::size(PROJECT_OBJECT_ID_ARCS));

struct ObjectDescriptor {
  const uint32_t *arcs;
  size_t arc_count;
  EncodedOid encoded_oid;
  SystemObject object;
};

#define SNMP_OBJECT(arcs, object) {arcs, std::size(arcs), encode_oid(arcs, std::size(arcs)), object}
constexpr ObjectDescriptor OBJECTS[] = {
    SNMP_OBJECT(SYS_DESCR_ARCS, SystemObject::SYS_DESCR),
    SNMP_OBJECT(SYS_OBJECT_ID_ARCS, SystemObject::SYS_OBJECT_ID),
    SNMP_OBJECT(SYS_UPTIME_ARCS, SystemObject::SYS_UPTIME),
    SNMP_OBJECT(SYS_CONTACT_ARCS, SystemObject::SYS_CONTACT),
    SNMP_OBJECT(SYS_NAME_ARCS, SystemObject::SYS_NAME),
    SNMP_OBJECT(SYS_LOCATION_ARCS, SystemObject::SYS_LOCATION),
    SNMP_OBJECT(SYS_SERVICES_ARCS, SystemObject::SYS_SERVICES),
    SNMP_OBJECT(ESPHOME_VERSION_ARCS, SystemObject::METRIC_ESPHOME_VERSION),
    SNMP_OBJECT(ESP_IDF_VERSION_ARCS, SystemObject::METRIC_ESP_IDF_VERSION),
    SNMP_OBJECT(HOSTNAME_ARCS, SystemObject::METRIC_HOSTNAME),
    SNMP_OBJECT(IPV4_ADDRESS_ARCS, SystemObject::METRIC_IPV4_ADDRESS),
    SNMP_OBJECT(WIFI_MAC_ADDRESS_ARCS, SystemObject::METRIC_WIFI_MAC_ADDRESS),
    SNMP_OBJECT(CHIP_MODEL_ARCS, SystemObject::METRIC_CHIP_MODEL),
    SNMP_OBJECT(CPU_FREQUENCY_MHZ_ARCS, SystemObject::METRIC_CPU_FREQUENCY_MHZ),
    SNMP_OBJECT(RESET_REASON_ARCS, SystemObject::METRIC_RESET_REASON),
    SNMP_OBJECT(WIFI_CONNECTED_ARCS, SystemObject::METRIC_WIFI_CONNECTED),
    SNMP_OBJECT(WIFI_RSSI_ARCS, SystemObject::METRIC_WIFI_RSSI),
    SNMP_OBJECT(WIFI_SSID_ARCS, SystemObject::METRIC_WIFI_SSID),
    SNMP_OBJECT(WIFI_BSSID_ARCS, SystemObject::METRIC_WIFI_BSSID),
    SNMP_OBJECT(WIFI_CHANNEL_ARCS, SystemObject::METRIC_WIFI_CHANNEL),
    SNMP_OBJECT(INTERNAL_HEAP_TOTAL_ARCS, SystemObject::METRIC_INTERNAL_HEAP_TOTAL),
    SNMP_OBJECT(INTERNAL_HEAP_FREE_ARCS, SystemObject::METRIC_INTERNAL_HEAP_FREE),
    SNMP_OBJECT(INTERNAL_HEAP_MINIMUM_FREE_ARCS, SystemObject::METRIC_INTERNAL_HEAP_MINIMUM_FREE),
    SNMP_OBJECT(INTERNAL_HEAP_LARGEST_BLOCK_ARCS, SystemObject::METRIC_INTERNAL_HEAP_LARGEST_BLOCK),
    SNMP_OBJECT(PSRAM_TOTAL_ARCS, SystemObject::METRIC_PSRAM_TOTAL),
    SNMP_OBJECT(PSRAM_FREE_ARCS, SystemObject::METRIC_PSRAM_FREE),
};
#undef SNMP_OBJECT

struct NextBinding {
  const uint8_t *oid;
  size_t oid_length;
  SystemObject object;
  bool end_of_mib;
};

bool read_signed_integer(const Element &element, int32_t *value) {
  if (value == nullptr || element.tag != BER_INTEGER || element.length == 0 || element.length > 5)
    return false;

  int64_t decoded = (element.value[0] & 0x80) != 0 ? -1 : 0;
  for (size_t i = 0; i < element.length; i++)
    decoded = decoded * 256 + element.value[i];
  if (decoded < INT32_MIN || decoded > INT32_MAX)
    return false;

  *value = static_cast<int32_t>(decoded);
  return true;
}

bool read_subidentifier(const uint8_t *data, size_t length, size_t *position, uint64_t maximum, uint64_t *value) {
  if (position == nullptr || value == nullptr || *position >= length)
    return false;

  uint64_t result = 0;
  bool first = true;
  while (*position < length) {
    const uint8_t byte = data[(*position)++];
    if (first && byte == 0x80)
      return false;
    first = false;
    if (result > (maximum - (byte & 0x7F)) / 128)
      return false;
    result = result * 128 + (byte & 0x7F);
    if ((byte & 0x80) == 0) {
      *value = result;
      return true;
    }
  }
  return false;
}

bool decode_oid(const uint8_t *data, size_t length, std::array<uint32_t, MAX_OID_ARCS> *arcs, size_t *arc_count) {
  if (data == nullptr || arcs == nullptr || arc_count == nullptr || length == 0)
    return false;

  size_t position = 0;
  size_t count = 0;
  bool first = true;
  while (position < length) {
    uint64_t subidentifier = 0;
    const uint64_t maximum = first ? static_cast<uint64_t>(UINT32_MAX) + 80 : UINT32_MAX;
    if (!read_subidentifier(data, length, &position, maximum, &subidentifier))
      return false;

    if (first) {
      const uint32_t first_arc = subidentifier < 40 ? 0 : (subidentifier < 80 ? 1 : 2);
      const uint64_t second_arc = subidentifier - static_cast<uint64_t>(first_arc) * 40;
      if (second_arc > UINT32_MAX)
        return false;
      (*arcs)[count++] = first_arc;
      (*arcs)[count++] = static_cast<uint32_t>(second_arc);
      first = false;
    } else {
      if (count >= MAX_OID_ARCS)
        return false;
      (*arcs)[count++] = static_cast<uint32_t>(subidentifier);
    }
  }
  *arc_count = count;
  return count >= 2;
}

bool is_metric_object(SystemObject object) {
  return object >= SystemObject::METRIC_ESPHOME_VERSION && object <= SystemObject::METRIC_PSRAM_FREE;
}

size_t metric_index(SystemObject object) {
  return static_cast<size_t>(object) - static_cast<size_t>(SystemObject::METRIC_ESPHOME_VERSION);
}

SystemObject classify_oid(const uint8_t *data, size_t length) {
  std::array<uint32_t, MAX_OID_ARCS> arcs{};
  size_t count = 0;
  if (!decode_oid(data, length, &arcs, &count))
    return SystemObject::UNKNOWN;

  constexpr uint32_t base[] = {1, 3, 6, 1, 2, 1, 1};
  if (count < 8 || !std::equal(std::begin(base), std::end(base), arcs.begin()))
    return SystemObject::UNKNOWN;

  SystemObject object = SystemObject::UNKNOWN;
  switch (arcs[7]) {
    case 1:
      object = SystemObject::SYS_DESCR;
      break;
    case 2:
      object = SystemObject::SYS_OBJECT_ID;
      break;
    case 3:
      object = SystemObject::SYS_UPTIME;
      break;
    case 4:
      object = SystemObject::SYS_CONTACT;
      break;
    case 5:
      object = SystemObject::SYS_NAME;
      break;
    case 6:
      object = SystemObject::SYS_LOCATION;
      break;
    case 7:
      object = SystemObject::SYS_SERVICES;
      break;
    default:
      return SystemObject::UNKNOWN;
  }
  if (count == 9 && arcs[8] == 0)
    return object;
  return SystemObject::NO_SUCH_INSTANCE;
}

SystemObject classify_metric_oid(const uint8_t *data, size_t length) {
  std::array<uint32_t, MAX_OID_ARCS> arcs{};
  size_t count = 0;
  if (!decode_oid(data, length, &arcs, &count))
    return SystemObject::UNKNOWN;

  for (const ObjectDescriptor &object : OBJECTS) {
    if (!is_metric_object(object.object) || count != object.arc_count)
      continue;
    if (std::equal(arcs.begin(), arcs.begin() + count, object.arcs))
      return object.object;
    if (std::equal(object.arcs, object.arcs + object.arc_count - 1, arcs.begin()))
      return SystemObject::NO_SUCH_INSTANCE;
  }
  return SystemObject::UNKNOWN;
}

bool parse_request(const uint8_t *data, size_t size, const char *community, size_t community_size, Request *request) {
  if (data == nullptr || request == nullptr || size == 0 || size > MAX_DATAGRAM_SIZE || community == nullptr ||
      community_size == 0 || community_size > MAX_COMMUNITY_LENGTH)
    return false;

  Reader datagram(data, size);
  Element message;
  if (!datagram.read_element(&message) || message.tag != BER_SEQUENCE || !datagram.done())
    return false;
  Reader fields(message.value, message.length);

  Element version;
  int32_t decoded_version = 0;
  if (!fields.read_element(&version) || !read_signed_integer(version, &decoded_version) || decoded_version != 1)
    return false;

  Element incoming_community;
  if (!fields.read_element(&incoming_community) || incoming_community.tag != BER_OCTET_STRING ||
      incoming_community.length != community_size ||
      std::memcmp(incoming_community.value, community, community_size) != 0)
    return false;

  Element pdu;
  if (!fields.read_element(&pdu) || !fields.done() ||
      (pdu.tag != PDU_GET_REQUEST && pdu.tag != PDU_GET_NEXT_REQUEST && pdu.tag != PDU_SET_REQUEST &&
       pdu.tag != PDU_GET_BULK_REQUEST))
    return false;
  Reader pdu_fields(pdu.value, pdu.length);
  Element integer;
  if (!pdu_fields.read_element(&integer) || !read_signed_integer(integer, &request->request_id))
    return false;

  int32_t request_error_status = -1;
  int32_t request_error_index = -1;
  if (!pdu_fields.read_element(&integer) || !read_signed_integer(integer, &request_error_status) ||
      !pdu_fields.read_element(&integer) || !read_signed_integer(integer, &request_error_index))
    return false;
  if (pdu.tag == PDU_GET_BULK_REQUEST) {
    request->non_repeaters = std::max<int32_t>(0, request_error_status);
    request->max_repetitions = std::max<int32_t>(0, request_error_index);
  } else if (request_error_status != 0 || request_error_index != 0) {
    return false;
  }

  Element binding_list;
  if (!pdu_fields.read_element(&binding_list) || binding_list.tag != BER_SEQUENCE || !pdu_fields.done())
    return false;

  request->pdu_tag = pdu.tag;
  request->binding_count = 0;
  request->too_many_bindings = false;
  request->bindings = binding_list.value;
  request->bindings_length = binding_list.length;

  Reader bindings(binding_list.value, binding_list.length);
  while (!bindings.done()) {
    Element binding;
    if (!bindings.read_element(&binding) || binding.tag != BER_SEQUENCE)
      return false;
    Reader binding_fields(binding.value, binding.length);

    Element oid;
    Element binding_value;
    if (!binding_fields.read_element(&oid) || oid.tag != BER_OBJECT_IDENTIFIER ||
        !binding_fields.read_element(&binding_value) || !binding_fields.done())
      return false;

    std::array<uint32_t, MAX_OID_ARCS> decoded_arcs{};
    size_t decoded_arc_count = 0;
    if (!decode_oid(oid.value, oid.length, &decoded_arcs, &decoded_arc_count))
      return false;

    if ((request->pdu_tag == PDU_GET_REQUEST || request->pdu_tag == PDU_GET_NEXT_REQUEST ||
         request->pdu_tag == PDU_GET_BULK_REQUEST) &&
        (binding_value.tag != BER_NULL || binding_value.length != 0))
      return false;

    if (request->binding_count < MAX_VARBINDS) {
      VarBind &stored = request->varbinds[request->binding_count];
      stored.oid = oid.value;
      stored.oid_length = oid.length;
      stored.object = classify_oid(oid.value, oid.length);
      if (stored.object == SystemObject::UNKNOWN)
        stored.object = classify_metric_oid(oid.value, oid.length);
    } else {
      request->too_many_bindings = true;
    }
    request->binding_count++;
  }
  return true;
}

bool encode_response(int32_t request_id, uint32_t error_status, uint32_t error_index, const char *community,
                     size_t community_size, const uint8_t *bindings, size_t bindings_length, uint8_t *response,
                     size_t response_capacity, size_t *response_size) {
  std::array<uint8_t, MAX_DATAGRAM_SIZE> pdu_content{};
  Writer pdu(pdu_content.data(), pdu_content.size());
  if (!pdu.write_integer(request_id) || !pdu.write_integer(static_cast<int32_t>(error_status)) ||
      !pdu.write_integer(static_cast<int32_t>(error_index)) ||
      !pdu.write_tlv(BER_SEQUENCE, bindings, bindings_length))
    return false;

  std::array<uint8_t, MAX_DATAGRAM_SIZE> message_content{};
  Writer message(message_content.data(), message_content.size());
  const uint8_t version = 1;
  if (!message.write_tlv(BER_INTEGER, &version, sizeof(version)) ||
      !message.write_tlv(BER_OCTET_STRING, reinterpret_cast<const uint8_t *>(community), community_size) ||
      !message.write_tlv(PDU_RESPONSE, pdu_content.data(), pdu.size()))
    return false;

  Writer output(response, response_capacity);
  if (!output.write_tlv(BER_SEQUENCE, message_content.data(), message.size()))
    return false;
  *response_size = output.size();
  return true;
}

int compare_oid(const uint32_t *left, size_t left_count, const uint32_t *right, size_t right_count) {
  const size_t common_count = std::min(left_count, right_count);
  for (size_t i = 0; i < common_count; i++) {
    if (left[i] < right[i])
      return -1;
    if (left[i] > right[i])
      return 1;
  }
  if (left_count < right_count)
    return -1;
  return left_count > right_count ? 1 : 0;
}

const ObjectDescriptor *find_next_object(const uint8_t *oid, size_t oid_length, const MetricSnapshot &metrics) {
  std::array<uint32_t, MAX_OID_ARCS> arcs{};
  size_t arc_count = 0;
  if (!decode_oid(oid, oid_length, &arcs, &arc_count))
    return nullptr;

  for (const ObjectDescriptor &object : OBJECTS) {
    if (compare_oid(arcs.data(), arc_count, object.arcs, object.arc_count) < 0 &&
        (!is_metric_object(object.object) || metrics.values[metric_index(object.object)].available))
      return &object;
  }
  return nullptr;
}

NextBinding advance_binding(const uint8_t *oid, size_t oid_length, bool already_ended, const MetricSnapshot &metrics) {
  if (already_ended)
    return {oid, oid_length, SystemObject::UNKNOWN, true};

  const ObjectDescriptor *next = find_next_object(oid, oid_length, metrics);
  if (next == nullptr)
    return {oid, oid_length, SystemObject::UNKNOWN, true};
  return {next->encoded_oid.bytes.data(), next->encoded_oid.length, next->object, false};
}

bool write_binding_value(Writer *item, SystemObject object, bool end_of_mib, const char *sys_descr,
                         size_t sys_descr_size, const char *sys_name, size_t sys_name_size, const char *sys_contact,
                         size_t sys_contact_size, const char *sys_location, size_t sys_location_size,
                         const MetricSnapshot &metrics, uint32_t uptime_ticks) {
  if (end_of_mib)
    return item->write_tlv(BER_END_OF_MIB_VIEW, nullptr, 0);

  if (is_metric_object(object)) {
    const MetricValue &metric = metrics.values[metric_index(object)];
    if (!metric.available)
      return item->write_tlv(BER_NO_SUCH_INSTANCE, nullptr, 0);
    if (metric.ber_tag == BER_OCTET_STRING || metric.ber_tag == BER_IP_ADDRESS)
      return item->write_tlv(metric.ber_tag, metric.bytes, metric.length);
    if (metric.ber_tag == BER_INTEGER)
      return item->write_integer(metric.signed_value);
    if (metric.ber_tag == BER_GAUGE32)
      return item->write_unsigned_application(BER_GAUGE32, metric.unsigned_value);
    return false;
  }

  switch (object) {
    case SystemObject::SYS_DESCR:
      return item->write_tlv(BER_OCTET_STRING, reinterpret_cast<const uint8_t *>(sys_descr), sys_descr_size);
    case SystemObject::SYS_OBJECT_ID:
      return item->write_tlv(BER_OBJECT_IDENTIFIER, PROJECT_OBJECT_ID.bytes.data(), PROJECT_OBJECT_ID.length);
    case SystemObject::SYS_NAME:
      return item->write_tlv(BER_OCTET_STRING, reinterpret_cast<const uint8_t *>(sys_name), sys_name_size);
    case SystemObject::SYS_UPTIME:
      return item->write_unsigned_timeticks(uptime_ticks);
    case SystemObject::SYS_CONTACT:
      return item->write_tlv(BER_OCTET_STRING, reinterpret_cast<const uint8_t *>(sys_contact), sys_contact_size);
    case SystemObject::SYS_LOCATION:
      return item->write_tlv(BER_OCTET_STRING, reinterpret_cast<const uint8_t *>(sys_location), sys_location_size);
    case SystemObject::SYS_SERVICES:
      return item->write_integer(SYS_SERVICES_VALUE);
    case SystemObject::UNKNOWN:
      return item->write_tlv(BER_NO_SUCH_OBJECT, nullptr, 0);
    case SystemObject::NO_SUCH_INSTANCE:
      return item->write_tlv(BER_NO_SUCH_INSTANCE, nullptr, 0);
    default:
      break;
  }
  return false;
}

bool append_response_binding(int32_t request_id, const char *community, size_t community_size,
                             const uint8_t *oid, size_t oid_length, SystemObject object, bool end_of_mib,
                             const char *sys_descr, size_t sys_descr_size, const char *sys_name,
                             size_t sys_name_size, const char *sys_contact, size_t sys_contact_size,
                             const char *sys_location, size_t sys_location_size, uint32_t uptime_ticks,
                             const MetricSnapshot &metrics,
                             uint8_t *bindings_buffer, size_t *bindings_size, uint8_t *response,
                             size_t response_capacity, size_t *response_size) {
  std::array<uint8_t, MAX_DATAGRAM_SIZE> item_content{};
  Writer item(item_content.data(), item_content.size());
  if (!item.write_tlv(BER_OBJECT_IDENTIFIER, oid, oid_length) ||
      !write_binding_value(&item, object, end_of_mib, sys_descr, sys_descr_size, sys_name, sys_name_size, sys_contact,
                           sys_contact_size, sys_location, sys_location_size, metrics, uptime_ticks))
    return false;

  std::array<uint8_t, MAX_DATAGRAM_SIZE> encoded_binding{};
  Writer binding(encoded_binding.data(), encoded_binding.size());
  if (!binding.write_tlv(BER_SEQUENCE, item_content.data(), item.size()))
    return false;

  std::array<uint8_t, MAX_DATAGRAM_SIZE> candidate_bindings{};
  Writer bindings(candidate_bindings.data(), candidate_bindings.size());
  if (!bindings.write_raw(bindings_buffer, *bindings_size) ||
      !bindings.write_raw(encoded_binding.data(), binding.size()))
    return false;

  std::array<uint8_t, MAX_DATAGRAM_SIZE> candidate_response{};
  size_t candidate_response_size = 0;
  if (!encode_response(request_id, 0, 0, community, community_size, candidate_bindings.data(), bindings.size(),
                       candidate_response.data(), std::min(response_capacity, candidate_response.size()),
                       &candidate_response_size))
    return false;

  std::memcpy(bindings_buffer, candidate_bindings.data(), bindings.size());
  *bindings_size = bindings.size();
  std::memcpy(response, candidate_response.data(), candidate_response_size);
  *response_size = candidate_response_size;
  return true;
}

}  // namespace

bool process_request(const uint8_t *request_data, size_t request_size, const char *community, size_t community_size,
                     const char *sys_descr, size_t sys_descr_size, const char *sys_name, size_t sys_name_size,
                     const char *sys_contact, size_t sys_contact_size, const char *sys_location,
                     size_t sys_location_size, const MetricSnapshot &metrics, uint32_t uptime_ticks,
                     uint8_t *response, size_t response_capacity, size_t *response_size) {
  if (response_size == nullptr)
    return false;
  *response_size = 0;
  if (response == nullptr || response_capacity == 0 || sys_descr == nullptr || sys_name == nullptr)
    return false;

  Request request{};
  if (!parse_request(request_data, request_size, community, community_size, &request))
    return false;

  if (request.too_many_bindings) {
    return encode_response(request.request_id, SNMP_ERROR_TOO_BIG, 0, community, community_size, nullptr, 0, response,
                           response_capacity, response_size);
  }

  if (request.pdu_tag == PDU_SET_REQUEST) {
    const uint32_t error_status = request.binding_count == 0 ? SNMP_ERROR_GEN_ERR : SNMP_ERROR_NOT_WRITABLE;
    const uint32_t error_index = request.binding_count == 0 ? 0 : 1;
    if (encode_response(request.request_id, error_status, error_index, community, community_size, request.bindings,
                        request.bindings_length, response, response_capacity, response_size))
      return true;
    return encode_response(request.request_id, SNMP_ERROR_TOO_BIG, 0, community, community_size, nullptr, 0, response,
                           response_capacity, response_size);
  }

  std::array<uint8_t, MAX_DATAGRAM_SIZE> binding_content{};
  size_t binding_size = 0;
  size_t output_count = 0;

  if (request.pdu_tag == PDU_GET_REQUEST || request.pdu_tag == PDU_GET_NEXT_REQUEST) {
    for (size_t i = 0; i < request.binding_count; i++) {
      const VarBind &input = request.varbinds[i];
      const NextBinding output = request.pdu_tag == PDU_GET_REQUEST
                                     ? NextBinding{input.oid, input.oid_length, input.object, false}
                                     : advance_binding(input.oid, input.oid_length, false, metrics);
      if (!append_response_binding(request.request_id, community, community_size, output.oid, output.oid_length,
                                   output.object, output.end_of_mib, sys_descr, sys_descr_size, sys_name,
                                   sys_name_size, sys_contact, sys_contact_size, sys_location, sys_location_size,
                                   uptime_ticks, metrics, binding_content.data(), &binding_size, response,
                                   response_capacity, response_size))
        return encode_response(request.request_id, SNMP_ERROR_TOO_BIG, 0, community, community_size, nullptr, 0,
                               response, response_capacity, response_size);
      output_count++;
    }
    return output_count > 0 ||
           encode_response(request.request_id, 0, 0, community, community_size, nullptr, 0, response,
                           response_capacity, response_size);
  }

  const size_t non_repeaters =
      std::min(static_cast<size_t>(request.non_repeaters), request.binding_count);
  for (size_t i = 0; i < non_repeaters; i++) {
    const VarBind &input = request.varbinds[i];
    const NextBinding output = advance_binding(input.oid, input.oid_length, false, metrics);
    if (!append_response_binding(request.request_id, community, community_size, output.oid, output.oid_length,
                                 output.object, output.end_of_mib, sys_descr, sys_descr_size, sys_name, sys_name_size,
                                 sys_contact, sys_contact_size, sys_location, sys_location_size, uptime_ticks,
                                 metrics, binding_content.data(), &binding_size, response, response_capacity,
                                 response_size)) {
      if (output_count == 0)
        return encode_response(request.request_id, SNMP_ERROR_TOO_BIG, 0, community, community_size, nullptr, 0,
                               response, response_capacity, response_size);
      return true;
    }
    output_count++;
  }

  if (non_repeaters >= request.binding_count)
    return output_count > 0 ||
           encode_response(request.request_id, 0, 0, community, community_size, nullptr, 0, response,
                           response_capacity, response_size);

  std::array<NextBinding, MAX_VARBINDS> repeaters{};
  for (size_t i = non_repeaters; i < request.binding_count; i++) {
    repeaters[i] = {request.varbinds[i].oid, request.varbinds[i].oid_length, SystemObject::UNKNOWN, false};
  }

  for (int32_t repetition = 0;
       repetition < request.max_repetitions && output_count < MAX_BULK_RESPONSE_VARBINDS; repetition++) {
    bool all_repeaters_ended = true;
    for (size_t i = non_repeaters; i < request.binding_count; i++) {
      repeaters[i] =
          advance_binding(repeaters[i].oid, repeaters[i].oid_length, repeaters[i].end_of_mib, metrics);
      const NextBinding &output = repeaters[i];
      if (!append_response_binding(request.request_id, community, community_size, output.oid, output.oid_length,
                                   output.object, output.end_of_mib, sys_descr, sys_descr_size, sys_name,
                                   sys_name_size, sys_contact, sys_contact_size, sys_location, sys_location_size,
                                   uptime_ticks, metrics, binding_content.data(), &binding_size, response,
                                   response_capacity, response_size)) {
        if (output_count == 0)
          return encode_response(request.request_id, SNMP_ERROR_TOO_BIG, 0, community, community_size, nullptr, 0,
                                 response, response_capacity, response_size);
        return true;
      }
      output_count++;
      if (!output.end_of_mib)
        all_repeaters_ended = false;
      if (output_count >= MAX_BULK_RESPONSE_VARBINDS)
        break;
    }
    if (all_repeaters_ended)
      break;
  }
  return output_count > 0 ||
         encode_response(request.request_id, 0, 0, community, community_size, nullptr, 0, response,
                         response_capacity, response_size);
}

bool is_ipv4_client_allowed(const uint32_t *allowed_clients, size_t allowed_count,
                            uint32_t source_address_host_order) {
  if (allowed_count == 0)
    return true;
  if (allowed_clients == nullptr || allowed_count > MAX_ALLOWED_CLIENTS)
    return false;
  for (size_t i = 0; i < allowed_count; i++)
    if (allowed_clients[i] == source_address_host_order)
      return true;
  return false;
}

uint32_t uptime_to_timeticks(uint64_t uptime_microseconds) {
  return static_cast<uint32_t>(uptime_microseconds / 10000ULL);
}

}  // namespace protocol
}  // namespace snmp
}  // namespace esphome
