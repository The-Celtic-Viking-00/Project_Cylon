"""Fixed lists (enums) for UDM fields.

What a fixed list is
--------------------
A `StrEnum` is a closed set of allowed words. A field typed with one accepts only those words.
So a parser that writes "High" instead of "HIGH", or "USER_LOGON" instead of "USER_LOGIN",
is stopped with an error when the event is created, instead of storing a value that no search
will ever match.

Rules for this file
-------------------
- Every list must match `docs/udm-subset.md` exactly. `tests/test_udm_enums.py` reads the doc
  and fails if a value is missing here or added here without the doc.
- Names and spellings are Google's own UDM ones, so queries learned here work in SecOps.
- Each member's name equals its text (`Severity.HIGH == "HIGH"`), so code and stored data read
  the same.
"""

from enum import StrEnum


class EventType(StrEnum):
    """`metadata.event_type`: what kind of thing happened. The 52 values in docs/udm-subset.md."""

    USER_LOGIN = "USER_LOGIN"
    USER_LOGOUT = "USER_LOGOUT"
    USER_RESOURCE_ACCESS = "USER_RESOURCE_ACCESS"
    USER_RESOURCE_CREATION = "USER_RESOURCE_CREATION"
    USER_RESOURCE_DELETION = "USER_RESOURCE_DELETION"
    USER_RESOURCE_UPDATE_PERMISSIONS = "USER_RESOURCE_UPDATE_PERMISSIONS"
    NETWORK_CONNECTION = "NETWORK_CONNECTION"
    STATUS_UPDATE = "STATUS_UPDATE"
    GENERIC_EVENT = "GENERIC_EVENT"
    PROCESS_LAUNCH = "PROCESS_LAUNCH"
    NETWORK_DNS = "NETWORK_DNS"
    NETWORK_HTTP = "NETWORK_HTTP"  # Phase 12: a web request a sensor saw (Suricata http)
    # Five more for Windows event logs (Phase 7, Block 7.4, 2026-12-12), all real UDM values.
    USER_CREATION = "USER_CREATION"
    USER_DELETION = "USER_DELETION"
    GROUP_MODIFICATION = "GROUP_MODIFICATION"
    SYSTEM_AUDIT_LOG_WIPE = "SYSTEM_AUDIT_LOG_WIPE"
    SERVICE_CREATION = "SERVICE_CREATION"
    # 32 more for the lab sources (Phase 10, Block 10.1, 2026-12-13), checked against SecOps'
    # EventType reference: Sysmon, PowerShell, Task Scheduler, services, Defender, auditd, Wazuh.
    PROCESS_TERMINATION = "PROCESS_TERMINATION"
    PROCESS_MODULE_LOAD = "PROCESS_MODULE_LOAD"
    PROCESS_INJECTION = "PROCESS_INJECTION"
    PROCESS_OPEN = "PROCESS_OPEN"
    PROCESS_UNCATEGORIZED = "PROCESS_UNCATEGORIZED"
    FILE_CREATION = "FILE_CREATION"
    FILE_MODIFICATION = "FILE_MODIFICATION"
    FILE_DELETION = "FILE_DELETION"
    REGISTRY_CREATION = "REGISTRY_CREATION"
    REGISTRY_MODIFICATION = "REGISTRY_MODIFICATION"
    REGISTRY_DELETION = "REGISTRY_DELETION"
    SCHEDULED_TASK_CREATION = "SCHEDULED_TASK_CREATION"
    SCHEDULED_TASK_MODIFICATION = "SCHEDULED_TASK_MODIFICATION"
    SCHEDULED_TASK_DELETION = "SCHEDULED_TASK_DELETION"
    SCHEDULED_TASK_ENABLE = "SCHEDULED_TASK_ENABLE"
    SCHEDULED_TASK_DISABLE = "SCHEDULED_TASK_DISABLE"
    SCHEDULED_TASK_UNCATEGORIZED = "SCHEDULED_TASK_UNCATEGORIZED"
    SERVICE_START = "SERVICE_START"
    SERVICE_STOP = "SERVICE_STOP"
    SERVICE_MODIFICATION = "SERVICE_MODIFICATION"
    SERVICE_UNSPECIFIED = "SERVICE_UNSPECIFIED"
    SCAN_FILE = "SCAN_FILE"
    SCAN_HOST = "SCAN_HOST"
    SETTING_MODIFICATION = "SETTING_MODIFICATION"
    STATUS_STARTUP = "STATUS_STARTUP"
    STATUS_SHUTDOWN = "STATUS_SHUTDOWN"
    STATUS_HEARTBEAT = "STATUS_HEARTBEAT"
    USER_UNCATEGORIZED = "USER_UNCATEGORIZED"
    USER_CHANGE_PASSWORD = "USER_CHANGE_PASSWORD"  # noqa: S105 (an event type, not a secret)
    USER_CHANGE_PERMISSIONS = "USER_CHANGE_PERMISSIONS"
    GROUP_CREATION = "GROUP_CREATION"
    GROUP_DELETION = "GROUP_DELETION"
    # Three for firewall events (Phase 12, Block 12.1, 2026-12-13), real UDM values.
    SETTING_CREATION = "SETTING_CREATION"
    SETTING_DELETION = "SETTING_DELETION"
    NETWORK_UNCATEGORIZED = "NETWORK_UNCATEGORIZED"


class LogType(StrEnum):
    """`metadata.log_type`: which kind of log the event came from (the ingestion label).

    Attached to its field in Phase 1, Block 5.
    """

    AWS_CLOUDTRAIL = "AWS_CLOUDTRAIL"
    NIX_SYSTEM = "NIX_SYSTEM"
    AWS_VPC_FLOW = "AWS_VPC_FLOW"
    WINEVTLOG = "WINEVTLOG"
    AUDITD = "AUDITD"
    AWS_ROUTE_53 = "AWS_ROUTE_53"
    WAZUH = "WAZUH"  # Phase 10: Wazuh's alerts.json, from inbox/WAZUH/ or over syslog
    WINDOWS_FIREWALL = "WINDOWS_FIREWALL"  # Phase 12: pfirewall.log, from inbox/WINDOWS_FIREWALL/
    SURICATA_EVE = "SURICATA_EVE"  # Phase 12: Suricata's eve.json, from its inbox or over syslog
    BRO_JSON = "BRO_JSON"  # Phase 12, Block 12.8: Zeek's JSON logs, from its inbox or over syslog
    VELOCIRAPTOR = "VELOCIRAPTOR"  # Phase 12, Block 12.9: Velociraptor rows (our own format)
    GUARDDUTY = "GUARDDUTY"  # Phase 13, Block 13.10: AWS GuardDuty findings exported to S3


class Action(StrEnum):
    """`security_result.action`: was it allowed or stopped? Our parsers use only ALLOW and BLOCK."""

    UNKNOWN_ACTION = "UNKNOWN_ACTION"
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    ALLOW_WITH_MODIFICATION = "ALLOW_WITH_MODIFICATION"
    QUARANTINE = "QUARANTINE"
    FAIL = "FAIL"
    CHALLENGE = "CHALLENGE"


class Severity(StrEnum):
    """`security_result.severity`: how serious the event or finding is."""

    UNKNOWN_SEVERITY = "UNKNOWN_SEVERITY"
    INFORMATIONAL = "INFORMATIONAL"
    ERROR = "ERROR"
    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AuthType(StrEnum):
    """`extensions.auth.type`: what kind of system the login was to.

    Attached to its field in Phase 1, Block 4.
    """

    AUTHTYPE_UNSPECIFIED = "AUTHTYPE_UNSPECIFIED"
    MACHINE = "MACHINE"
    SSO = "SSO"
    VPN = "VPN"
    PHYSICAL = "PHYSICAL"
    TACACS = "TACACS"


class Mechanism(StrEnum):
    """`extensions.auth.mechanism`: how the user proved who they are.

    Attached to its field in Phase 1, Block 4.
    """

    MECHANISM_UNSPECIFIED = "MECHANISM_UNSPECIFIED"
    # The security linter sees the word PASSWORD and suspects a stored secret. It is only
    # the name of a login method, so this one warning (S105) is switched off for this line.
    USERNAME_PASSWORD = "USERNAME_PASSWORD"  # noqa: S105
    OTP = "OTP"
    HARDWARE_KEY = "HARDWARE_KEY"
    LOCAL = "LOCAL"
    REMOTE = "REMOTE"
    REMOTE_INTERACTIVE = "REMOTE_INTERACTIVE"
    MECHANISM_OTHER = "MECHANISM_OTHER"
    BADGE_READER = "BADGE_READER"
    NETWORK = "NETWORK"
    BATCH = "BATCH"
    SERVICE = "SERVICE"
    UNLOCK = "UNLOCK"
    NETWORK_CLEAR_TEXT = "NETWORK_CLEAR_TEXT"
    NEW_CREDENTIALS = "NEW_CREDENTIALS"
    INTERACTIVE = "INTERACTIVE"
    CACHED_INTERACTIVE = "CACHED_INTERACTIVE"
    CACHED_REMOTE_INTERACTIVE = "CACHED_REMOTE_INTERACTIVE"
    CACHED_UNLOCK = "CACHED_UNLOCK"
    BIOMETRIC = "BIOMETRIC"
    WEARABLE = "WEARABLE"


class IpProtocol(StrEnum):
    """`network.ip_protocol`: the IP-level protocol. Parsers turn numbers into names (6 -> TCP)."""

    UNKNOWN_IP_PROTOCOL = "UNKNOWN_IP_PROTOCOL"
    ICMP = "ICMP"
    IGMP = "IGMP"
    TCP = "TCP"
    UDP = "UDP"
    IP6IN4 = "IP6IN4"
    GRE = "GRE"
    ESP = "ESP"
    ICMP6 = "ICMP6"
    EIGRP = "EIGRP"
    ETHERIP = "ETHERIP"
    PIM = "PIM"
    VRRP = "VRRP"
    SCTP = "SCTP"


class Direction(StrEnum):
    """`network.direction`: which way the traffic went."""

    UNKNOWN_DIRECTION = "UNKNOWN_DIRECTION"
    INBOUND = "INBOUND"
    OUTBOUND = "OUTBOUND"
    BROADCAST = "BROADCAST"


class ApplicationProtocol(StrEnum):
    """`network.application_protocol`: the app-level protocol. A v1 subset of UDM's long list."""

    UNKNOWN_APPLICATION_PROTOCOL = "UNKNOWN_APPLICATION_PROTOCOL"
    DNS = "DNS"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    SSH = "SSH"
    FTP = "FTP"
    SFTP = "SFTP"
    TELNET = "TELNET"
    SMB = "SMB"
    RDP = "RDP"
    NTP = "NTP"
    LDAP = "LDAP"
    KRB5 = "KRB5"
    SMTP = "SMTP"
    IMAP = "IMAP"
    POP3 = "POP3"
    DHCP = "DHCP"
    QUIC = "QUIC"


class ResourceType(StrEnum):
    """`resource.resource_type`: what kind of cloud thing was touched. A v1 subset of UDM's list.

    Attached to its field in Phase 1, Block 3.
    """

    UNSPECIFIED = "UNSPECIFIED"
    STORAGE_BUCKET = "STORAGE_BUCKET"
    STORAGE_OBJECT = "STORAGE_OBJECT"
    VIRTUAL_MACHINE = "VIRTUAL_MACHINE"
    ACCESS_POLICY = "ACCESS_POLICY"
    SERVICE_ACCOUNT = "SERVICE_ACCOUNT"
    CREDENTIAL = "CREDENTIAL"
    USER = "USER"
    DATABASE = "DATABASE"
    TABLE = "TABLE"
    VPC_NETWORK = "VPC_NETWORK"
    SUBNET = "SUBNET"
    FIREWALL_RULE = "FIREWALL_RULE"
    FUNCTION = "FUNCTION"
    CLOUD_PROJECT = "CLOUD_PROJECT"
    SETTING = "SETTING"
    IMAGE = "IMAGE"
    SNAPSHOT = "SNAPSHOT"
    VOLUME = "VOLUME"
    LOAD_BALANCER = "LOAD_BALANCER"
