"""enrich: add context to UDM events as they come in (Phase 8).

Contract: `enrich(event, enrichment) -> UdmEvent`. Enrichment only adds fields; it never changes or
removes a value a parser wrote. `enrichment` holds the open context files (`Enrichment`, made by
`context.ContextFiles.refresh` once per inbox pass); with nothing open, the event comes back as it
was. Rules: docs/architecture.md, "Enrichment (Phase 8)".

- `geoip.py` (Block 8.1b): country, state, city and ASN for public addresses.
- `context.py` (Block 8.1c): keeps the files open, opens them again when they change, and picks the
  credit line the GeoIP licence asks for.
"""

from hunter_killer.enrich.context import Enrichment
from hunter_killer.udm import UdmEvent

__all__ = ["Enrichment", "enrich"]


def enrich(event: UdmEvent, enrichment: Enrichment) -> UdmEvent:
    """`event` with every context `enrichment` has added. The event passed in is not changed."""
    return enrichment.apply(event)
