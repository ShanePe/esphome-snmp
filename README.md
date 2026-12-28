# ESPHome Native SNMP Agent

A standalone, read-only SNMP v2c external component for ESP32 devices using ESP-IDF. It uses ESPHome's component lifecycle and the ESP-IDF BSD socket API; it does not depend on Arduino or Home Assistant.

## Installation

Add the component to an ESPHome configuration:

```yaml
external_components:
  - source: github://ShanePe/esphome-snmp
    components: [snmp]

snmp:
  community: !secret snmp_community
  contact: "Shane"
  location: "Home"
  port: 161
```

Define `snmp_community` in the ESPHome `secrets.yaml` file. Do not commit the community value to a public configuration repository. The community is required and must be 1–64 UTF-8 bytes; the optional port defaults to UDP 161.

See [`examples/esp32.yaml`](examples/esp32.yaml) for a complete minimal ESP32/ESP-IDF configuration. The component requires ESP32, ESP-IDF, and Wi-Fi.

## Security

SNMP v2c sends the community string in clear text and does not provide encryption or strong authentication. Use a unique community string and restrict access to a trusted, isolated network. The agent silently drops requests with an invalid community and never logs the configured value. All implemented operations are read-only; SET requests are rejected.

## Supported objects

This implementation currently answers SNMP v2c GET, GETNEXT, and GETBULK requests for:

| OID | Object | Value |
|---|---|---|
| `1.3.6.1.2.1.1.1.0` | `sysDescr.0` | ESPHome version and runtime node name |
| `1.3.6.1.2.1.1.3.0` | `sysUpTime.0` | Device uptime in TimeTicks (hundredths of a second) |
| `1.3.6.1.2.1.1.4.0` | `sysContact.0` | Configured contact |
| `1.3.6.1.2.1.1.5.0` | `sysName.0` | Runtime ESPHome node name |
| `1.3.6.1.2.1.1.6.0` | `sysLocation.0` | Configured location |
| `1.3.6.1.2.1.1.7.0` | `sysServices.0` | `72` (host providing application services) |

GETNEXT and GETBULK traverse these six scalar OIDs in numeric lexicographic order. GETNEXT beyond the final supported OID and exhausted GETBULK repeater columns return `endOfMibView`. GETBULK honors non-repeaters and max-repetitions, stopping after a complete repetition in which all repeater columns are exhausted. Responses are bounded to 16 varbinds and the 512-byte packet buffer; results are truncated at those limits. Negative GETBULK parameters are treated as zero. Unknown but well-formed OIDs in GET requests return the SNMPv2 `noSuchObject` exception; a known scalar with an invalid instance returns `noSuchInstance`. Malformed packets and invalid communities are silently discarded. Other request types are unsupported, and SET requests are rejected as read-only. Contact and location must be printable ASCII and are encoded as SNMP DisplayString values.

`sysObjectID.0` and project-specific device, Wi-Fi, and memory metrics are deferred until the project receives its own IANA Private Enterprise Number (PEN). The agent does not assign project metrics to an unallocated or borrowed OID subtree.

The receive path processes at most one bounded datagram per ESPHome loop, uses a fixed 512-byte packet buffer, and closes/reopens its socket across network disconnects. Uptime is measured from the ESP-IDF monotonic timer and is independent of Wi-Fi sessions.

At startup, ESPHome configuration logs include `Protocol operations: GET, GETNEXT, GETBULK` as a firmware capability marker. The agent does not log per-request traffic or the community value.

## Tests

The focused protocol test is a standalone C++ test and can be run with a C++17 compiler:

```sh
g++ -std=c++17 -Wall -Wextra -Werror -pedantic -I components/snmp tests/snmp_protocol_test.cpp components/snmp/snmp_protocol.cpp -o snmp_protocol_test
./snmp_protocol_test
```

It covers GET, GETNEXT ordering and end-of-MIB behavior, bounded GETBULK traversal, malformed requests, invalid communities, SET rejection, and uptime encoding.

The configuration bounds have focused Python unit tests:

```sh
python -B -m unittest discover -s tests -p "test_*.py"
```

An ESPHome 2026.12.2 firmware compile should also be run in an ESPHome/ESP-IDF environment before deploying. This repository does not include device deployment configuration or automatically flash firmware.
