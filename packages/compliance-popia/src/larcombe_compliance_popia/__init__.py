"""POPIA consent-mode compliance module for Larcombe.

The module declaring the POPIA policy rules is implemented in G4. Until
then the package carries its version and a loadable placeholder entry point
so discovery wiring is tested from G0.
"""

__version__ = "0.1.0"

MODULE_METADATA = {
    "id": "popia",
    "version": __version__,
    "jurisdictions": ("ZA",),
    "strictness": 50,
    "sticky_mark": "popia",
    "contract_version": "1",
    "policy_schema": {
        "type": "object",
        "additionalProperties": False,
        "required": ["legal_name", "postal_address", "opt_out_line"],
        "properties": {
            "legal_name": {"type": "string", "maxLength": 200},
            "postal_address": {"type": "string", "maxLength": 500},
            "opt_out_line": {"type": "string", "maxLength": 500},
            "registration_number": {"type": "string", "maxLength": 200},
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
