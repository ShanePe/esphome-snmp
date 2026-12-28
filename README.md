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
  allowed_clients: [192.168.0.104]
```

Define `snmp_community` in the ESPHome `secrets.yaml` file. Do not commit the community value to a public configuration repository. The community is required and must be 1–64 UTF-8 bytes; the optional port defaults to UDP 161.

See [`examples/esp32.yaml`](examples/esp32.yaml) for a complete minimal ESP32/ESP-IDF configuration. The component requires ESP32, ESP-IDF, and Wi-Fi.

## Security

SNMP v2c sends the community string in clear text and does not provide encryption or strong authentication. Use a unique community string and restrict access to a trusted, isolated network. The agent silently drops requests with an invalid community and never logs the configured value. All implemented operations are read-only; SET requests are rejected.

`allowed_clients` optionally limits requests to up to eight IPv4 source addresses. The example allows only `192.168.0.104`; omit the setting or provide an empty list to preserve the default behavior of allowing any source. Entries must be IPv4 literals; DNS hostnames/FQDNs such as `convertatron4.home.lan` are rejected, so use a DHCP reservation or static IP for a named client and list that address. Addresses are validated and duplicates rejected at configuration time. Packets from other source addresses are silently dropped before SNMP packet or community parsing and are not logged. This is only source-IP filtering: it does not authenticate clients, encrypt SNMP v2c, or prevent spoofing by a host able to forge traffic on the network. Keep the agent on a trusted network and use network segmentation/firewall rules as appropriate.

## Supported objects

This implementation currently answers SNMP v2c GET, GETNEXT, and GETBULK requests for:

| OID | Object | Value |
|---|---|---|
| `1.3.6.1.2.1.1.1.0` | `sysDescr.0` | DisplayString: ESPHome version and runtime node name |
| `1.3.6.1.2.1.1.3.0` | `sysUpTime.0` | TimeTicks: device uptime in hundredths of a second |
| `1.3.6.1.2.1.1.4.0` | `sysContact.0` | DisplayString: configured contact |
| `1.3.6.1.2.1.1.5.0` | `sysName.0` | DisplayString: runtime ESPHome node name |
| `1.3.6.1.2.1.1.6.0` | `sysLocation.0` | DisplayString: configured location |
| `1.3.6.1.2.1.1.7.0` | `sysServices.0` | INTEGER (0..127): `72` (transport and application layers) |

GETNEXT and GETBULK traverse these six scalar OIDs in numeric lexicographic order. GETNEXT beyond the final supported OID and exhausted GETBULK repeater columns return `endOfMibView`. GETBULK honors non-repeaters and max-repetitions, stopping after a complete repetition in which all repeater columns are exhausted. Responses are bounded to 16 varbinds and the 512-byte packet buffer; results are truncated at those limits. Negative GETBULK parameters are treated as zero. Unknown but well-formed OIDs in GET requests return the SNMPv2 `noSuchObject` exception; a known scalar with an invalid instance returns `noSuchInstance`. Malformed packets and invalid communities are silently discarded. Other request types are unsupported, and SET requests are rejected as read-only. Contact and location must be printable ASCII and are encoded as SNMP DisplayString values.

## Temporary development metrics

For development testing only, device-specific metrics currently use the temporary root `1.3.6.1.4.1.42424242.1`. The numeric identifier was checked against the IANA Private Enterprise Numbers registry on 2026-12-28 and was not listed there. It is **not assigned to this project**, is not globally unique, and may collide with another use. Do not rely on this root for production deployments. Replace it with the project's assigned PEN when available; doing so changes every development metric OID.

The development subtree is read-only and contains:

| OID suffix below the temporary root | Value |
|---|---|
| `.1.1.1.0` | ESPHome version (string) |
| `.1.1.2.0` | ESP-IDF version (string) |
| `.1.1.3.0` | Wi-Fi station hostname (string) |
| `.1.1.4.0` | IPv4 address (SNMP IpAddress) |
| `.1.1.5.0` | Wi-Fi station MAC address (six octets) |
| `.1.1.6.0` | Chip model (string) |
| `.1.1.7.0` | CPU frequency in MHz (Gauge32) |
| `.1.1.8.0` | Most recent reset reason (string) |
| `.1.2.1.0` | Wi-Fi connected state (`1` connected, `0` disconnected) |
| `.1.2.2.0` | Associated access point RSSI in dBm (Integer) |
| `.1.2.3.0` | Associated access point SSID (octets) |
| `.1.2.4.0` | Associated access point BSSID (six octets) |
| `.1.2.5.0` | Associated access point channel (Gauge32) |
| `.1.3.1.0` | Internal heap total bytes (Gauge32) |
| `.1.3.2.0` | Internal heap free bytes (Gauge32) |
| `.1.3.3.0` | Internal heap minimum free bytes since boot (Gauge32) |
| `.1.3.4.0` | Largest internal heap free block bytes (Gauge32) |
| `.1.3.5.0` | PSRAM total bytes (Gauge32), only when PSRAM exists |
| `.1.3.6.0` | PSRAM free bytes (Gauge32), only when PSRAM exists |

Wi-Fi association details return `noSuchInstance` while the station is not associated; GETNEXT and GETBULK skip unavailable metrics. PSRAM objects behave the same way when no PSRAM is present. `sysObjectID.0` remains deferred until the project has its own registered PEN; the temporary development root is not used to claim a stable product identity.

## MIB and LibreNMS

[`mibs/ESPHOME-SNMP-MIB`](mibs/ESPHOME-SNMP-MIB) defines the custom scalar objects and their ASN.1 types, units, and availability conditions. Standard system objects remain defined by `SNMPv2-MIB` and are not redefined in the project MIB. The temporary root is `1.3.6.1.4.1.42424242.1`; `42424242` is only a development placeholder, is not assigned to this project, and is not guaranteed to be unique. Do not treat these OIDs as stable or use them for public/production monitoring. Before such use, replace the placeholder with the project's assigned PEN consistently in `TEMPORARY_DEV_OID_SUBTREE_ID` in `components/snmp/snmp_protocol.h`, this MIB's module identity, and the LibreNMS definitions.

LibreNMS-specific discovery and polling definitions are maintained separately in [`ShanePe/librenms-custom`](https://github.com/ShanePe/librenms-custom). This repository contains the MIB and ESPHome agent only; it does not modify LibreNMS core or ship LibreNMS OS definitions.

The receive path processes at most one bounded datagram per ESPHome loop and uses a fixed 512-byte packet buffer. Metrics are sampled once per second and served from a fixed-size snapshot; the socket closes/reopens across network disconnects. Uptime is measured from the ESP-IDF monotonic timer and is independent of Wi-Fi sessions.

At startup, ESPHome configuration logs include `Protocol operations: GET, GETNEXT, GETBULK` as a firmware capability marker. The agent does not log per-request traffic or the community value.

## Tests

The focused protocol test is a standalone C++ test and can be run with a C++17 compiler:

```sh
g++ -std=c++17 -Wall -Wextra -Werror -pedantic -I components/snmp tests/snmp_protocol_test.cpp components/snmp/snmp_protocol.cpp -o snmp_protocol_test
./snmp_protocol_test
```

It covers standard and temporary development metric GETs, GETNEXT ordering and end-of-MIB behavior, bounded GETBULK traversal, unavailable metrics, malformed requests, invalid communities, SET rejection, and uptime encoding.

The configuration bounds have focused Python unit tests:

```sh
python -B -m unittest discover -s tests -p "test_*.py"
```

An ESPHome 2026.12.2 firmware compile should also be run in an ESPHome/ESP-IDF environment before deploying. This repository does not include device deployment configuration or automatically flash firmware.
