"""Larcombe Sender App.

The tenant-side worker that pulls leases over outbound HTTPS, sends through
the tenant's own SMTP provider and reports delivery outcomes. It holds the
tenant's provider credentials locally and never listens for inbound
connections; the control plane never receives those credentials.
"""

__version__ = "0.1.0"
