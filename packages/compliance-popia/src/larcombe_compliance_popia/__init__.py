"""POPIA consent-mode compliance module for Larcombe.

The module declaring the POPIA policy rules is implemented in G4. Until
then the package carries its version and a loadable placeholder entry point
so discovery wiring is tested from G0.
"""

__version__ = "0.1.0"


def get_module():
    """Return the compliance module object.

    The real module object is added in G4. The placeholder returns ``None``
    so the declared ``larcombe.compliance`` entry point is loadable without
    claiming any policy behaviour yet.
    """
    return None
