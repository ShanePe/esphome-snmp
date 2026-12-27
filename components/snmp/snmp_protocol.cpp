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
constexpr uint8_t BER_NO_SUCH_OBJECT = 0x80;
constexpr uint8_t BER_NO_SUCH_INSTANCE = 0x81;
constexpr uint8_t PDU_GET_REQUEST = 0xA0;
constexpr uint8_t PDU_RESPONSE = 0xA2;
constexpr uint8_t PDU_SET_REQUEST = 0xA3;

constexpr uint32_t SNMP_ERROR_TOO_BIG = 1;
constexpr uint32_t SNMP_ERROR_GEN_ERR = 5;
constexpr uint32_t SNMP_ERROR_NOT_WRITABLE = 17;
constexpr size_t MAX_VARBINDS = 8;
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

  bool write_unsigned_timeticks(uint32_t value) {
    uint8_t bytes[5] = {0, static_cast<uint8_t>(value >> 24), static_cast<uint8_t>(value >> 16),
                        static_cast<uint8_t>(value >> 8), static_cast<uint8_t>(value)};
    size_t start = 1;
    while (start < 4 && bytes[start] == 0)
      start++;
    if ((bytes[start] & 0x80) != 0)
      start--;
    return this->write_tlv(BER_TIMETICKS, bytes + start, sizeof(bytes) - start);
  }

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

enum class SystemObject { UNKNOWN, NO_SUCH_INSTANCE, SYS_DESCR, SYS_NAME, SYS_UPTIME };

struct VarBind {
  const uint8_t *oid;
  size_t oid_length;
  SystemObject object;
};

struct Request {
  int32_t request_id;
  uint8_t pdu_tag;
  size_t binding_count;
  bool too_many_bindings;
  const uint8_t *bindings;
  size_t bindings_length;
  std::array<VarBind, MAX_VARBINDS> varbinds;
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
    case 3:
      object = SystemObject::SYS_UPTIME;
      break;
    case 5:
      object = SystemObject::SYS_NAME;
      break;
    default:
      return SystemObject::UNKNOWN;
  }
  if (count == 9 && arcs[8] == 0)
    return object;
  return SystemObject::NO_SUCH_INSTANCE;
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
      (pdu.tag != PDU_GET_REQUEST && pdu.tag != PDU_SET_REQUEST))
    return false;
  Reader pdu_fields(pdu.value, pdu.length);
  Element integer;
  if (!pdu_fields.read_element(&integer) || !read_signed_integer(integer, &request->request_id))
    return false;

  int32_t request_error_status = -1;
  int32_t request_error_index = -1;
  if (!pdu_fields.read_element(&integer) || !read_signed_integer(integer, &request_error_status) ||
      !pdu_fields.read_element(&integer) || !read_signed_integer(integer, &request_error_index) ||
      request_error_status != 0 || request_error_index != 0)
    return false;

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

    if (request->pdu_tag == PDU_GET_REQUEST &&
        (binding_value.tag != BER_NULL || binding_value.length != 0))
      return false;

    if (request->binding_count < MAX_VARBINDS) {
      VarBind &stored = request->varbinds[request->binding_count];
      stored.oid = oid.value;
      stored.oid_length = oid.length;
      stored.object = classify_oid(oid.value, oid.length);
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

bool append_get_bindings(const Request &request, const char *sys_descr, size_t sys_descr_size, const char *sys_name,
                         size_t sys_name_size, uint32_t uptime_ticks, uint8_t *buffer, size_t capacity,
                         size_t *size) {
  std::array<uint8_t, MAX_DATAGRAM_SIZE> binding_content{};
  Writer bindings(binding_content.data(), binding_content.size());
  std::array<uint8_t, MAX_DATAGRAM_SIZE> item_content{};

  for (size_t i = 0; i < request.binding_count; i++) {
    const VarBind &binding = request.varbinds[i];
    Writer item(item_content.data(), item_content.size());
    if (!item.write_tlv(BER_OBJECT_IDENTIFIER, binding.oid, binding.oid_length))
      return false;

    bool value_written = false;
    switch (binding.object) {
      case SystemObject::SYS_DESCR:
        value_written = item.write_tlv(BER_OCTET_STRING, reinterpret_cast<const uint8_t *>(sys_descr), sys_descr_size);
        break;
      case SystemObject::SYS_NAME:
        value_written = item.write_tlv(BER_OCTET_STRING, reinterpret_cast<const uint8_t *>(sys_name), sys_name_size);
        break;
      case SystemObject::SYS_UPTIME:
        value_written = item.write_unsigned_timeticks(uptime_ticks);
        break;
      case SystemObject::UNKNOWN:
        value_written = item.write_tlv(BER_NO_SUCH_OBJECT, nullptr, 0);
        break;
      case SystemObject::NO_SUCH_INSTANCE:
        value_written = item.write_tlv(BER_NO_SUCH_INSTANCE, nullptr, 0);
        break;
    }
    if (!value_written || !bindings.write_tlv(BER_SEQUENCE, item_content.data(), item.size()))
      return false;
  }

  if (bindings.size() > capacity)
    return false;
  if (bindings.size() > 0)
    std::memcpy(buffer, binding_content.data(), bindings.size());
  *size = bindings.size();
  return true;
}

}  // namespace

bool process_request(const uint8_t *request_data, size_t request_size, const char *community, size_t community_size,
                     const char *sys_descr, size_t sys_descr_size, const char *sys_name, size_t sys_name_size,
                     uint32_t uptime_ticks, uint8_t *response, size_t response_capacity, size_t *response_size) {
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
  if (!append_get_bindings(request, sys_descr, sys_descr_size, sys_name, sys_name_size, uptime_ticks,
                           binding_content.data(), binding_content.size(), &binding_size) ||
      !encode_response(request.request_id, 0, 0, community, community_size, binding_content.data(), binding_size,
                       response, response_capacity, response_size)) {
    return encode_response(request.request_id, SNMP_ERROR_TOO_BIG, 0, community, community_size, nullptr, 0, response,
                           response_capacity, response_size);
  }
  return true;
}

uint32_t uptime_to_timeticks(uint64_t uptime_microseconds) {
  return static_cast<uint32_t>(uptime_microseconds / 10000ULL);
}

}  // namespace protocol
}  // namespace snmp
}  // namespace esphome
