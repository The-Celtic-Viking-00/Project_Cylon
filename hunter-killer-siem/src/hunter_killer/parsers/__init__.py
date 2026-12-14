"""parsers: one parser per log type, raw text in, UDM out.

Contract: parse(raw: RawLog) -> list[UdmEvent] (0 or 1 events in Phase 3). A record that cannot
be parsed raises ParseError (parsers/errors.py) with the reason; it must never crash the pipeline.
metadata.id, log_type and ingested_timestamp are filled from the RawLog by one shared helper:
base_metadata (parsers/common.py). to_event(raw, fields) builds the UdmEvent and turns a pydantic
ValidationError (and only that) into ParseError. PARSERS maps each LogType to its parse function.
parse_cloudtrail (parsers/cloudtrail.py) registers itself as PARSERS[AWS_CLOUDTRAIL];
parse_nix_system (parsers/nix_system.py) as PARSERS[NIX_SYSTEM]; parse_vpc_flow
(parsers/vpc_flow.py, Phase 7) as PARSERS[AWS_VPC_FLOW]; parse_winevtlog (parsers/winevtlog.py,
Phase 7) as PARSERS[WINEVTLOG], which also takes `tz` for NXLog's zone-less times. parse_auditd
(parsers/auditd.py, Phase 10) as PARSERS[AUDITD], for audit.log lines in inbox/AUDITD/; parse_wazuh
(parsers/wazuh.py, Phase 10) as PARSERS[WAZUH], for alerts.json lines in inbox/WAZUH/;
parse_route53 (parsers/route53.py, Phase 11) as PARSERS[AWS_ROUTE_53], for Resolver query log JSON
lines; parse_suricata_eve (parsers/suricata.py, Phase 12) as PARSERS[SURICATA_EVE], for eve.json
lines in inbox/SURICATA_EVE/; parse_bro_json (parsers/zeek.py, Block 12.8) as PARSERS[BRO_JSON] and
parse_velociraptor (parsers/velociraptor.py, Block 12.9) as PARSERS[VELOCIRAPTOR], for their JSON
lines; parse_guardduty (parsers/guardduty.py, Block 13.10) as PARSERS[GUARDDUTY], for exported
findings (JSON lines). The syslog parser also takes a keyword, tz (HK_SYSLOG_TZ, default
UTC), which the runner passes (Don, 2026-12-10).

ParseError is a plain Exception (not ValueError); its reason is non-empty text, cut to 1,024
characters.

Status: being built in Phase 3 (ParseError done in Block 2, common.py in Block 7a.1,
cloudtrail.py in 7a-7c, nix_system.py in 8a-8c; see docs/current-focus.md).
This docstring is the module contract: change docs/architecture.md first, then here.
"""

# Importing each parser module adds it to PARSERS (it registers itself at import),
# so the name is never used here (F401 "unused import" is switched off for that line).
from hunter_killer.parsers import auditd as _auditd  # noqa: F401
from hunter_killer.parsers import cloudtrail as _cloudtrail  # noqa: F401
from hunter_killer.parsers import guardduty as _guardduty  # noqa: F401
from hunter_killer.parsers import nix_system as _nix_system  # noqa: F401
from hunter_killer.parsers import route53 as _route53  # noqa: F401
from hunter_killer.parsers import suricata as _suricata  # noqa: F401
from hunter_killer.parsers import velociraptor as _velociraptor  # noqa: F401
from hunter_killer.parsers import vpc_flow as _vpc_flow  # noqa: F401
from hunter_killer.parsers import wazuh as _wazuh  # noqa: F401
from hunter_killer.parsers import windows_firewall as _windows_firewall  # noqa: F401
from hunter_killer.parsers import winevtlog as _winevtlog  # noqa: F401
from hunter_killer.parsers import zeek as _zeek  # noqa: F401
from hunter_killer.parsers.common import PARSERS, Parser, base_metadata, to_event
from hunter_killer.parsers.errors import ParseError

__all__ = ["PARSERS", "ParseError", "Parser", "base_metadata", "to_event"]
