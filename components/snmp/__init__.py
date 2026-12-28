import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.const import CONF_ID

from .config_helpers import validate_bounded_utf8_string, validate_printable_ascii_string

DOMAIN = "snmp"
DEPENDENCIES = ["wifi"]

snmp_ns = cg.esphome_ns.namespace(DOMAIN)
SNMPComponent = snmp_ns.class_("SNMPComponent", cg.Component)

MAX_COMMUNITY_LENGTH = 64
MAX_METADATA_LENGTH = 255


def _validate(value, maximum, *, non_empty=False):
    value = cv.string_strict(value)
    try:
        return validate_bounded_utf8_string(value, maximum, non_empty=non_empty)
    except ValueError as err:
        raise cv.Invalid(str(err)) from err


def validate_community(value):
    return _validate(value, MAX_COMMUNITY_LENGTH, non_empty=True)


def validate_metadata(value):
    value = cv.string_strict(value)
    try:
        return validate_printable_ascii_string(value, MAX_METADATA_LENGTH)
    except ValueError as err:
        raise cv.Invalid(str(err)) from err


CONFIG_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(SNMPComponent),
            cv.Required("community"): validate_community,
            cv.Optional("contact", default=""): validate_metadata,
            cv.Optional("location", default=""): validate_metadata,
            cv.Optional("port", default=161): cv.int_range(min=1, max=65535),
        }
    ),
    cv.only_on(["esp32"]),
    cv.only_with_framework("esp-idf"),
)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    cg.add(var.set_community(config["community"]))
    cg.add(var.set_contact(config["contact"]))
    cg.add(var.set_location(config["location"]))
    cg.add(var.set_port(config["port"]))
    await cg.register_component(var, config)
