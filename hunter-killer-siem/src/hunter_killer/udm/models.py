"""UDM (Unified Data Model) classes for Hunter-Killer.

Why this file exists
--------------------
Every log source speaks its own format. A parser's job is to translate each raw log
into ONE shared shape: a UDM event. Once everything is UDM, search and hunting
only need to understand one format. That is the core idea behind Google SecOps, and the
field names below follow real UDM so what you learn here carries over.

How it is built
---------------
We use *pydantic*: you describe the shape of the data as a Python class with type hints,
and pydantic checks every value when an object is created. Bad data is rejected loudly
at the door instead of causing strange bugs later.
"""

# `from __future__ import annotations` lets type hints refer to classes defined later in the file.
from __future__ import annotations

from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator

# The fixed lists live in their own file. Importing them here keeps old imports working:
# `from hunter_killer.udm.models import EventType` still finds the same class.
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

# The largest count: 2^63 - 1, what DuckDB's BIGINT holds and search compares (P7-fix).
MAX_COUNT = 2**63 - 1


class _UdmBase(BaseModel):
    """Shared settings for every UDM class.

    extra="forbid": an unknown field name is an error, so a misspelled field
    (for example `hostnme`) cannot slip through. Unmapped data belongs in `additional`.
    """

    model_config = ConfigDict(extra="forbid")


class User(_UdmBase):
    userid: str | None = None
    email_addresses: list[str] = Field(default_factory=list)
    # Phase 10: a Windows account's security ID, such as "S-1-5-18" (the SYSTEM account).
    windows_sid: str | None = None


class File(_UdmBase):
    full_path: str | None = None
    # Hashes as the source writes them (Phase 10 adds md5 and sha1, from Sysmon's `Hashes`).
    md5: str | None = None
    sha1: str | None = None
    sha256: str | None = None


class ParentProcess(_UdmBase):
    """`<noun>.process.parent_process` (Phase 10): the parent of the noun's process.

    In UDM a parent is a whole `Process`, which could hold its own parent, and so on forever.
    This class has the same fields but no `parent_process`, so the model stops at one level and
    the search field map (which walks the model) stays finite.
    """

    pid: str | None = None
    command_line: str | None = None
    file: File | None = None
    product_specific_process_id: str | None = None


class Process(_UdmBase):
    # Text, not a number: UDM stores pid as a string, so every parser must write "1234".
    # A number is rejected rather than converted, so searches never see a mix of the two.
    pid: str | None = None
    command_line: str | None = None
    file: File | None = None
    # Phase 10: a product's own key for the process, such as Sysmon's ProcessGuid written as
    # "SYSMON:{...}". Unlike a pid, it is never reused, so it joins one process's events.
    product_specific_process_id: str | None = None
    parent_process: ParentProcess | None = None


class Registry(_UdmBase):
    """`<noun>.registry` (Phase 10): a Windows registry key, a value under it, and its data."""

    registry_key: str | None = None
    registry_value_name: str | None = None
    registry_value_data: str | None = None


class Location(_UdmBase):
    """A place. UDM uses this one shape in two spots, so we do too:

    - `<noun>.location.name`: where the thing is, such as the AWS Region "us-east-2".
    - `<noun>.ip_geo_artifact[].location`: where an IP address is (Phase 8 GeoIP fills
      `country_or_region`, `state` and `city`, in English).
    """

    name: str | None = None
    country_or_region: str | None = None
    state: str | None = None  # Phase 8: a state, province or other region inside the country
    city: str | None = None  # Phase 8


class Resource(_UdmBase):
    """A cloud thing that was used or changed, such as an S3 bucket or an IAM policy.

    `resource_type` is the current UDM field; the old `type` field is deprecated in UDM and is
    rejected here as an unknown field.
    """

    name: str | None = None
    resource_type: ResourceType | None = None


def _plain_address(
    address: IPv4Address | IPv6Address | None,
) -> IPv4Address | IPv6Address | None:
    """Reject an IPv6 address with a scope (the part after "%"); see `Noun._no_scoped_ipv6`."""
    # Only IPv6 has a scope; `isinstance` checks the kind before `.scope_id` is read.
    if isinstance(address, IPv6Address) and address.scope_id is not None:
        raise ValueError("a scoped IPv6 address (such as fe80::1%eth0) is not accepted")
    return address


class GeoNetwork(_UdmBase):
    """Who holds an IP address block (Phase 8, from an ASN database).

    In UDM this is the `Network` shape. Only its two fields that describe an address are kept
    here; the rest (protocol, bytes, DNS ...) never describes a looked-up address.
    """

    # Text, as in UDM: the AS number's digits, such as "64500". At most 10 digits (the largest
    # ASN, 4294967295, has 10). `[0-9]` and not `\d`: `\d` would also take digits such as "６".
    asn: str | None = Field(default=None, pattern=r"^[0-9]{1,10}$")
    organization_name: str | None = None


class IpGeoArtifact(_UdmBase):
    """One geolocation result for one IP address. Filled by enrichment in Phase 8."""

    ip: IPvAnyAddress | None = None  # the address that was looked up
    location: Location | None = None
    network: GeoNetwork | None = None

    @field_validator("ip", mode="after")
    @classmethod
    def _no_scoped_ipv6(
        cls, value: IPv4Address | IPv6Address | None
    ) -> IPv4Address | IPv6Address | None:
        return _plain_address(value)


class Label(_UdmBase):
    """One key and value, such as owner = "Don". UDM keeps labels as a list of these."""

    key: str = Field(min_length=1)  # required and never empty: a label is found by its key
    value: str  # required, but may be empty (an empty cell is still what the CSV says)


class Attribute(_UdmBase):
    """Extra facts about an asset. Phase 8 fills `labels` from the asset CSV."""

    labels: list[Label] = Field(default_factory=list)


class Asset(_UdmBase):
    """What the SIEM knows about a machine from the asset CSV (Phase 8), not from the log.

    The owner and how critical the machine is are labels: UDM has no field of their own for
    them, and the owner of a machine is not the user who acted, so it never goes in `user`.
    """

    hostname: str | None = None
    asset_id: str | None = None
    category: str | None = None  # the CSV's role, such as "web server"
    attribute: Attribute | None = None


class Noun(_UdmBase):
    """A machine, user or resource involved in the event.

    The same shape is reused for principal (who did it), target (what it was done to),
    src (source, when different from principal) and observer (the sensor that saw it).
    `ip` is a list because one machine can have several addresses (a "repeated field" in UDM).
    """

    hostname: str | None = None
    # The program involved, such as "sshd", or the AWS service, such as "s3.amazonaws.com".
    application: str | None = None
    ip: list[IPvAnyAddress] = Field(default_factory=list)
    # strict=True: a real whole number only. "22", 22.0 and True are rejected (see Network).
    port: int | None = Field(default=None, ge=0, le=65535, strict=True)
    mac: list[str] = Field(default_factory=list)
    # Phase 10: the Windows domain or workgroup of the noun's account, such as "LAB".
    administrative_domain: str | None = None
    user: User | None = None
    process: Process | None = None
    file: File | None = None  # Phase 10: a file the event is about (not a running program)
    registry: Registry | None = None  # Phase 10
    resource: Resource | None = None
    url: str | None = None  # Phase 12, Block 12.4a: a web address, such as Suricata's http.url
    location: Location | None = None
    # A list, as in UDM: one IP address can have more than one geolocation result.
    ip_geo_artifact: list[IpGeoArtifact] = Field(default_factory=list)
    asset: Asset | None = None  # Phase 8: from the asset CSV, never from the log itself

    # Block P1-fix (Don, 2026-12-11). An IPv6 address may carry a "scope" after a "%", such as
    # fe80::1%eth0, and Python accepts almost any text there, even HTML. Don chose to reject such an
    # address, so `ip` only ever holds a plain address. The record becomes a parse error with its
    # raw text kept, so nothing is lost. `mode="after"`: this runs once pydantic has turned each
    # text into an address object, so `.scope_id` can be read.
    @field_validator("ip", mode="after")
    @classmethod
    def _no_scoped_ipv6(
        cls, value: list[IPv4Address | IPv6Address]
    ) -> list[IPv4Address | IPv6Address]:
        """Reject an IPv6 address with a scope (the part after "%")."""
        for address in value:
            _plain_address(address)
        return value


class Metadata(_UdmBase):
    """Facts about the event itself: its ID, type, times and where it came from."""

    # Required, with no default. Parsers must build it with `udm.make_event_id`, so the same
    # record always gets the same ID and storage can skip duplicates. A random fallback would
    # quietly store a file twice if it were read twice.
    # `pattern` is a regular expression the text must match: exactly 64 characters, each 0-9 or
    # a-f, from start (^) to end ($). That is what make_event_id returns, so a UUID such as
    # CloudTrail's eventID put here by mistake is rejected.
    id: str = Field(pattern=r"^[0-9a-f]{64}$")
    # The source's own ID, such as CloudTrail's `eventID`. Never used as `id`.
    product_log_id: str | None = None
    event_type: EventType
    event_timestamp: datetime
    ingested_timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    # Which kind of log, and so which parser, made this event. One of the 6 labels.
    log_type: LogType
    vendor_name: str | None = None
    product_name: str | None = None
    product_event_type: str | None = None
    description: str | None = None

    # Block P1-fix (Don, 2026-12-11). `mode="before"` runs on the value as given, before pydantic
    # converts it. Left alone, pydantic reads 1700000000 (or the text "1700000000") as a Unix time,
    # 2023-11-14. Our parsers always hand over a real datetime, so a number here is a parser bug,
    # and it must fail instead of being stored as a real time. ISO text still passes.
    @field_validator("event_timestamp", "ingested_timestamp", mode="before")
    @classmethod
    def _not_a_number(cls, value: object) -> object:
        """Refuse numbers and number-only text; pass everything else on to pydantic."""
        # `bool` is a kind of `int` in Python, so True is caught here too.
        if isinstance(value, int | float):
            raise ValueError("a time must be a date and time, not a number")
        if isinstance(value, str):
            try:
                float(value)  # succeeds for "1700000000", " 5 ", "1.5e9": text that is a number
            except ValueError:
                return value  # not a number: let pydantic read it as ISO text
            raise ValueError("a time must be a date and time, not a number")
        return value

    # A validator is a function pydantic runs on a field when an object is created.
    @field_validator("event_timestamp", "ingested_timestamp")
    @classmethod
    def _must_have_timezone(cls, value: datetime) -> datetime:
        """Reject times without a timezone and convert the rest to UTC.

        A SIEM compares times from many machines. A time with no timezone is ambiguous,
        so we refuse it rather than guess.
        """
        if value.tzinfo is None:
            raise ValueError("timestamp must include a timezone (use UTC)")
        # Block P1-fix (Don, 2026-12-11). Python's dates run from year 1 to year 9999. A time at
        # the very edge with an offset, such as 0001-01-01T00:00:00+05:00, falls outside that
        # range once moved to UTC, and Python raises OverflowError. pydantic only reports
        # ValueError as a bad value, so without this one hostile line held back a whole file.
        try:
            return value.astimezone(UTC)
        except OverflowError:
            raise ValueError("timestamp is outside the years 1 to 9999 once moved to UTC") from None


class Http(_UdmBase):
    """Web request details, at `network.http`."""

    # The client program that made the request, such as "aws-cli/2.15.0" (CloudTrail userAgent).
    user_agent: str | None = None
    # Phase 12, Block 12.4a: what Suricata sees of a web request.
    method: str | None = None  # GET, POST...
    referral_url: str | None = None
    # The HTTP status, such as 200 or 404. UDM types it int32; a status is 3 digits, so 0 to 999.
    response_code: int | None = Field(default=None, ge=0, le=999, strict=True)


class Certificate(_UdmBase):
    """A TLS certificate's names (Phase 12), at `network.tls.server.certificate`."""

    subject: str | None = None
    issuer: str | None = None


class TlsClient(_UdmBase):
    """The TLS client's side (Phase 12): the name it asked for, its fingerprint."""

    server_name: str | None = None  # SNI: the host name the client asked for, in clear text
    ja3: str | None = None  # the MD5 fingerprint of the client hello


class TlsServer(_UdmBase):
    """The TLS server's side (Phase 12)."""

    ja3s: str | None = None
    certificate: Certificate | None = None


class Tls(_UdmBase):
    """TLS details, at `network.tls` (Phase 12, Block 12.4a)."""

    version: str | None = None  # such as "TLS 1.3"
    client: TlsClient | None = None
    server: TlsServer | None = None


class Question(_UdmBase):
    """One question in a DNS lookup: the name being looked up."""

    name: str | None = None
    # Phase 11: the record type asked for, as DNS numbers it (A = 1, TXT = 16, AAAA = 28). UDM
    # types it uint32; a DNS type is 16 bits, so 0 to 65535. Strict: "16" and True are refused.
    type: int | None = Field(default=None, ge=0, le=65535, strict=True)


class Answer(_UdmBase):
    """One answer to a DNS lookup (Phase 10): the address or name it returned."""

    data: str | None = None
    type: int | None = Field(default=None, ge=0, le=65535, strict=True)  # Phase 11, as Question


class Dns(_UdmBase):
    """DNS lookup details, at `network.dns`. Filled by Sysmon 22 (Phase 10) and Route 53."""

    # A list, as in UDM: one DNS message can ask several questions.
    questions: list[Question] = Field(default_factory=list)
    answers: list[Answer] = Field(default_factory=list)  # Phase 10
    # Phase 10: the DNS response code, 0 = no error, 3 = no such name. Strict, like the counts.
    response_code: int | None = Field(default=None, ge=0, le=65535, strict=True)


class Network(_UdmBase):
    # Fixed lists, not free text: "tcp" or "Tcp" is rejected, only "TCP" is allowed.
    ip_protocol: IpProtocol | None = None
    application_protocol: ApplicationProtocol | None = None
    direction: Direction | None = None
    # Counts. strict=True means real whole numbers only: without it, pydantic quietly turns
    # "10", " 10 " and 10.0 into 10, and True into 1, which would store a parser bug as a real
    # count. Parsers convert text with int() themselves, where a bad value is a clear error.
    # le=MAX_COUNT (P7-fix): search compares numbers as DuckDB BIGINT; a bigger count could be
    # stored but never found by a number hunt such as `network.sent_bytes > 1000`.
    sent_bytes: int | None = Field(default=None, ge=0, le=MAX_COUNT, strict=True)
    received_bytes: int | None = Field(default=None, ge=0, le=MAX_COUNT, strict=True)
    sent_packets: int | None = Field(default=None, ge=0, le=MAX_COUNT, strict=True)
    received_packets: int | None = Field(default=None, ge=0, le=MAX_COUNT, strict=True)  # 12.4a
    # Phase 12, Block 12.4a: IDs that join the events of one connection. `session_id` is the
    # sensor's own (Suricata's flow_id); `community_id` is the same for every sensor that saw it.
    session_id: str | None = None
    community_id: str | None = None
    http: Http | None = None
    dns: Dns | None = None
    tls: Tls | None = None


class SecurityResult(_UdmBase):
    """The outcome of the event: was it allowed or blocked, and how serious is it."""

    # A list, as in UDM: one result can carry several actions. Parsers write one, such as
    # ["BLOCK"]. Plain "BLOCK" (not in a list) is rejected, so every event has the same shape.
    # A search such as `security_result.action = "BLOCK"` matches if ANY value matches.
    action: list[Action] = Field(default_factory=list)
    severity: Severity | None = None
    summary: str | None = None
    # Phase 10: what another detector said, such as a Wazuh rule or a Defender finding.
    description: str | None = None
    rule_name: str | None = None
    rule_id: str | None = None
    category_details: list[str] = Field(default_factory=list)  # a list, as in UDM
    threat_name: str | None = None


class Authentication(_UdmBase):
    """Login details, at `extensions.auth`. UDM expects these on `USER_LOGIN` events.

    The model does not *require* them: checking that every login carries them is the parser's
    job, proven by the Phase 3 sample tests. Values are the ones settled in Phase 1, Block 0.
    """

    # What kind of system the login was to. One value. (`type` is the real UDM field name.)
    type: AuthType | None = None
    # How the user proved who they are. A list, as in UDM; parsers write one value, such as
    # ["USERNAME_PASSWORD"]. Plain text (not in a list) is rejected.
    mechanism: list[Mechanism] = Field(default_factory=list)


class Extensions(_UdmBase):
    """Extra detail for some event types. v1 has only `auth` (login details)."""

    auth: Authentication | None = None


class UdmEvent(_UdmBase):
    """One normalized event: the unit that storage and search work on."""

    metadata: Metadata
    principal: Noun = Field(default_factory=Noun)
    target: Noun = Field(default_factory=Noun)
    src: Noun | None = None
    intermediary: Noun | None = None  # Phase 12, Block 12.3: a hop between (VPC Flow NAT)
    observer: Noun | None = None
    network: Network | None = None
    security_result: list[SecurityResult] = Field(default_factory=list)
    extensions: Extensions | None = None
    additional: dict[str, str] = Field(default_factory=dict)
