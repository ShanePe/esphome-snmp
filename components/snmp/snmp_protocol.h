#pragma once

#include <cstddef>
#include <cstdint>

namespace esphome {
namespace snmp {
namespace protocol {

constexpr size_t MAX_DATAGRAM_SIZE = 512;
constexpr size_t MAX_COMMUNITY_LENGTH = 64;

bool process_request(const uint8_t *request, size_t request_size, const char *community, size_t community_size,
                     const char *sys_descr, size_t sys_descr_size, const char *sys_name, size_t sys_name_size,
                     const char *sys_contact, size_t sys_contact_size, const char *sys_location,
                     size_t sys_location_size, uint32_t uptime_ticks, uint8_t *response, size_t response_capacity,
                     size_t *response_size);

uint32_t uptime_to_timeticks(uint64_t uptime_microseconds);

}  // namespace protocol
}  // namespace snmp
}  // namespace esphome
