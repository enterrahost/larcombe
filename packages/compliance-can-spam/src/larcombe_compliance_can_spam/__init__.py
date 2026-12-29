"""CAN-SPAM compliance module for Larcombe.

The module declaring the CAN-SPAM policy rules is implemented in G4. Until
then the package carries its version and a loadable placeholder entry point
so discovery wiring is tested from G0.
"""

__version__ = "0.1.0"

MODULE_METADATA = {
    "id": "can-spam",
    "version": __version__,
    "jurisdictions": ("US",),
    "strictness": 10,
    "sticky_mark": None,
    "contract_version": "1",
    "policy_schema": {
        "type": "object",
        "additionalProperties": False,
        "required": ["postal_address", "opt_out_line"],
        "properties": {
            "postal_address": {"type": "string", "maxLength": 500},
            "opt_out_line": {"type": "string", "maxLength": 500},
            "sender_name": {"type": "string", "maxLength": 200},
        },
    },
}


def get_module():
    """Return the compliance module object.

    The real module object is added in G4. The placeholder returns ``None``
    so the declared ``larcombe.compliance`` entry point is loadable without
    claiming any policy behaviour yet.
    """
    return None
