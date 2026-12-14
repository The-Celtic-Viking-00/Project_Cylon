"""udm: the Unified Data Model, the one shape every normalized event takes.

Contract: parsers produce `UdmEvent` objects; storage and search consume them.
`make_event_id` builds the repeatable `metadata.id`; `canonical_json` builds the CloudTrail text
it hashes.
The fixed lists (enums) in `udm.enums` are the only allowed values for their fields.
"""

from hunter_killer.udm.enums import (
    Action,
    ApplicationProtocol,
    AuthType,
    Direction,
    EventType,
    IpProtocol,
    LogType,
    Mechanism,
    ResourceType,
    Severity,
)
from hunter_killer.udm.event_id import canonical_json, make_event_id
from hunter_killer.udm.models import UdmEvent

__all__ = [
    "Action",
    "ApplicationProtocol",
    "AuthType",
    "Direction",
    "EventType",
    "IpProtocol",
    "LogType",
    "Mechanism",
    "ResourceType",
    "Severity",
    "UdmEvent",
    "canonical_json",
    "make_event_id",
]
