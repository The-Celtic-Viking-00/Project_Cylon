"""Tests for auditd records: Phase 10, Block 10.10.

Rules: docs/log-sources.md, "auditd, the Linux audit system". The sample files
(tests/samples/AUDITD/audit.log and tests/samples/NIX_SYSTEM/audit.log) prove real lines and one
of each row; these tests check the edges one at a time.
"""

import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import duckdb
import pytest

from hunter_killer.config import Settings
from hunter_killer.ingest import RawLog
from hunter_killer.parsers import PARSERS, ParseError
from hunter_killer.parsers.auditd import (
    AUDIT_PROGRAMS,
    _command_line,
    _decode,
    _is_argument,
    _pairs,
    audit_fields,
    parse_auditd,
    read_record,
)
from hunter_killer.parsers.nix_system import parse_nix_system
from hunter_killer.runner import INGESTIBLE, LINE_FILES, ingest_file
from hunter_killer.storage.connection import connect
from hunter_killer.storage.schema import create_schema
from hunter_killer.udm import Action, EventType, LogType, UdmEvent

T = datetime(2026, 12, 13, 9, 0, tzinfo=UTC)
HEADER = "<182>1 2026-12-13T08:13:06.285176+00:00 web1 audispd - - -  "
HEAD = "type=USER_LOGIN msg=audit(1797149586.671:1984): "


def _raw(text: str, log_type: LogType) -> RawLog:
    return RawLog(
        text=text,
        log_type=log_type,
        source_file="audit.log",
        record_index=1,
        occurrence=1,
        received_at=T,
    )


def _file(record: str) -> UdmEvent:
    [event] = parse_auditd(_raw(record, LogType.AUDITD))
    return event


def _syslog(message: str, *, header: str = HEADER) -> UdmEvent:
    [event] = parse_nix_system(_raw(header + message, LogType.NIX_SYSTEM))
    return event


def _fields(record: str) -> dict[str, object]:
    found = read_record(record)
    assert found is not None
    return audit_fields(found)


# --- the record head -----------------------------------------------------------------------------


def test_the_head_gives_time_type_id_and_node() -> None:
    record = read_record("node=lnx01 type=EOE msg=audit(1797149586.282:1978):")
    assert record is not None
    assert record.type == "EOE"
    assert record.time == datetime(2026, 12, 13, 8, 13, 6, 282000, tzinfo=UTC)
    assert record.event_id == "1797149586.282:1978"
    assert record.node == "lnx01"
    assert record.values == {}


def test_an_unknown_numbered_type_is_kept() -> None:
    event = _file("type=UNKNOWN[1334] msg=audit(1797149586.282:1): a=1")
    assert event.metadata.product_event_type == "UNKNOWN[1334]"
    assert event.metadata.event_type is EventType.GENERIC_EVENT


@pytest.mark.parametrize(
    "text",
    [
        "type=EOE msg=audit(1797149586.28:1):",  # two digits of milliseconds
        "type=EOE msg=audit(1797149586:1):",  # no milliseconds
        "type=EOE msg=audit(1234567890123.000:1):",  # 13 digits of seconds
        "type=EOE msg=audit(1.000:123456789012345678901):",  # a 21-digit serial
        "type=eoe msg=audit(1.000:1):",  # small letters
        "type= msg=audit(1.000:1):",
        "type=EOE msg=audit(1.000:1)",  # no colon
        " type=EOE msg=audit(1.000:1):",  # a space in front
        "node= type=EOE msg=audit(1.000:1):",
        "type=" + "A" * 65 + " msg=audit(1.000:1):",
        "",
    ],
)
def test_a_text_that_is_not_a_record_head(text: str) -> None:
    assert read_record(text) is None


def test_a_time_python_cannot_hold_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match="out of range"):
        read_record("type=EOE msg=audit(999999999999.000:1):")


def test_an_audit_file_line_that_is_not_a_record_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match="not an audit record"):
        _file("hello")


def test_parse_auditd_refuses_another_log_type() -> None:
    with pytest.raises(ValueError, match="parse_auditd got"):
        parse_auditd(_raw("type=EOE msg=audit(1.000:1):", LogType.NIX_SYSTEM))


def test_auditd_is_registered_and_ingestible() -> None:
    assert PARSERS[LogType.AUDITD] is parse_auditd
    assert LogType.AUDITD in LINE_FILES
    assert LogType.AUDITD in INGESTIBLE


# --- key=value reading ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("a=1 b=\"two words\" c='x=y z'", {"a": "1", "b": '"two words"', "c": "'x=y z'"}),
        ("avc:  denied  { read } for pid=5", {"pid": "5"}),  # bare words skipped
        ("a=1 a=2", {"a": "1"}),  # the first wins
        ("=x b=1", {"b": "1"}),  # no key
        ("a=1\x1dB=2", {"a": "1", "B": "2"}),  # the ENRICHED separator
        ('a="no end b=2', {"a": '"no end b=2'}),  # a cut record: the quote runs to the end
        ("a= b=1", {"a": "", "b": "1"}),
        ("", {}),
        ("   ", {}),
        ("word", {}),
    ],
)
def test_pairs(body: str, expected: dict[str, str]) -> None:
    assert _pairs(body) == expected


def test_reading_pairs_is_not_slow() -> None:
    hostile = 'a="' * 100_000 + " b=" * 100_000 + "'" * 100_000
    start = time.perf_counter()
    _pairs(hostile)
    assert time.perf_counter() - start < 2  # noqa: PLR2004 - one pass


@pytest.mark.parametrize(
    ("record_type", "values", "expected"),
    [
        ("X", {"proctitle": "6869"}, {"proctitle": "hi"}),
        ("X", {"proctitle": "6869006869"}, {"proctitle": "hi hi"}),  # NUL between arguments
        ("X", {"acct": "6869"}, {"acct": "hi"}),
        ("X", {"acct": '"6869"'}, {"acct": "6869"}),  # quoted: as written
        ("X", {"acct": "'6869'"}, {"acct": "6869"}),
        ("X", {"acct": "dead"}, {"acct": "dead"}),  # small letters: not auditd's hex
        ("X", {"acct": "686"}, {"acct": "686"}),  # odd length
        ("X", {"acct": "ZZ"}, {"acct": "ZZ"}),
        ("X", {"acct": "FF"}, {"acct": "�"}),  # not UTF-8
        ("X", {"uid": "6869"}, {"uid": "6869"}),  # not a field auditd encodes
        ("X", {"a1": "6869"}, {"a1": "6869"}),  # a SYSCALL's a1 is a pointer
        ("EXECVE", {"a1": "6869"}, {"a1": "hi"}),
        ("EXECVE", {"a1[0]": "6869"}, {"a1[0]": "hi"}),
        ("EXECVE", {"argc": "6869"}, {"argc": "6869"}),
        ("X", {"acct": '"no end'}, {"acct": "no end"}),
        ("X", {"acct": '"'}, {"acct": ""}),
        ("X", {"acct": ""}, {"acct": ""}),
    ],
)
def test_decode(record_type: str, values: dict[str, str], expected: dict[str, str]) -> None:
    assert _decode(record_type, values) == expected


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        ("a0", True),
        ("a12", True),
        ("a1[0]", True),
        ("a1[10]", True),
        ("a1[]", False),
        ("a1[x]", False),
        ("a1[0", False),
        ("a1[٣]", False),  # an Arabic-Indic digit
        ("a", False),
        ("ab", False),
        ("a1_len", False),
        ("a12345678", False),  # more than 7 digits
    ],
)
def test_is_argument(key: str, expected: bool) -> None:  # noqa: FBT001
    assert _is_argument(key) is expected


def test_a_user_space_msg_is_read_as_more_values() -> None:
    record = read_record(HEAD + 'pid=5 msg=\'op=x pid=6 acct="bob" res=success\' UID="root"')
    assert record is not None
    assert record.values == {
        "pid": "5",
        "UID": "root",
        "op": "x",
        "msg.pid": "6",  # the outer pid was there first
        "acct": "bob",
        "res": "success",
    }


# --- who did it -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ids", "expected"),
    [
        ('auid=1000 uid=0 AUID="don" UID="root"', "don"),
        ("auid=1000 uid=0", "1000"),
        ('auid=4294967295 uid=0 AUID="unset" UID="root"', "root"),
        ("auid=-1 uid=33", "33"),
        ("auid=4294967295", None),
        ("", None),
    ],
)
def test_the_actor(ids: str, expected: str | None) -> None:
    event = _file(f"type=SERVICE_START msg=audit(1.000:1): {ids}")
    user = event.principal.user
    assert (user.userid if user else None) == expected


def test_a_login_has_no_actor_and_its_program_is_on_the_target() -> None:
    event = _file(HEAD + 'pid=7 auid=1000 msg=\'acct="bob" exe="/usr/sbin/sshd" res=failed\'')
    assert event.principal.user is None
    assert event.target.process is not None
    assert event.target.process.pid == "7"
    assert event.target.process.file is not None
    assert event.target.process.file.full_path == "/usr/sbin/sshd"
    assert event.additional["auid"] == "1000"  # kept


# --- SYSCALL --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "launch"),
    [
        ("arch=c000003e syscall=59", True),
        ("arch=c000003e syscall=322", True),
        ("arch=c00000b7 syscall=221", True),
        ("arch=40000003 syscall=11", True),
        ("arch=40000003 syscall=358", True),
        ("arch=c000003e syscall=221", False),  # aarch64's number on x86_64
        ("arch=c00000b7 syscall=59", False),
        ("arch=ffff syscall=59", False),  # an arch we don't know
        ("syscall=59", False),
        ("arch=c000003e syscall=257 SYSCALL=execve", True),  # the enriched name wins
        ("arch=c000003e syscall=59 SYSCALL=openat", False),
    ],
)
def test_which_syscalls_start_a_program(values: str, launch: bool) -> None:  # noqa: FBT001
    event = _file(f'type=SYSCALL msg=audit(1.000:1): {values} pid=9 ppid=8 exe="/bin/x"')
    expected = EventType.PROCESS_LAUNCH if launch else EventType.GENERIC_EVENT
    assert event.metadata.event_type is expected
    process = event.target.process if launch else event.principal.process
    assert process is not None
    assert process.pid == "9"


@pytest.mark.parametrize(
    ("success", "action"),
    [
        ("success=yes", Action.ALLOW),
        ("success=no", Action.BLOCK),
        ("success=maybe", None),
        ("", None),
    ],
)
def test_a_launch_says_if_it_worked(success: str, action: Action | None) -> None:
    event = _file(f"type=SYSCALL msg=audit(1.000:1): SYSCALL=execve {success}")
    assert [a for r in event.security_result for a in r.action] == ([action] if action else [])


@pytest.mark.parametrize("pid", ["x", "-1", "12345678901", ""])
def test_a_pid_that_is_not_digits_stays_in_additional(pid: str) -> None:
    event = _file(f'type=SYSCALL msg=audit(1.000:1): SYSCALL=execve pid={pid} exe="/bin/x"')
    assert event.target.process is not None
    assert event.target.process.pid is None
    if pid:
        assert event.additional["pid"] == pid


@pytest.mark.parametrize("exe", ["?", "(null)", '""'])
def test_an_exe_with_no_path_is_not_a_file(exe: str) -> None:
    event = _file(f"type=USER_CMD msg=audit(1.000:1): msg='exe={exe} cmd=\"id\"'")
    process = event.principal.process
    assert process is None or process.file is None


# --- EXECVE ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "line"),
    [
        ('argc=2 a0="ls" a1="-la"', "ls -la"),
        ('argc=2 a0="ls" a1_len=4 a1[0]="-l" a1[1]="a"', "ls -la"),
        ("argc=1 a0=6C73202D6C61", "ls -la"),  # hex: the argument holds a space
        ('argc=3 a0="ls" a2="x"', "ls"),  # a gap: the record was cut
        ('argc=1 a0="ls" a1="extra"', "ls"),  # only argc arguments
        ('argc=0 a0="ls"', None),
        ('argc=x a0="ls"', None),
        ('a0="ls"', None),
        ("argc=2", None),
    ],
)
def test_an_execve_command_line(values: str, line: str | None) -> None:
    event = _file(f"type=EXECVE msg=audit(1.000:1): {values}")
    assert event.metadata.event_type is EventType.PROCESS_LAUNCH
    process = event.target.process
    assert (process.command_line if process else None) == line


def test_a_forged_argc_does_not_loop() -> None:
    values = {"argc": "9999999999", "a0": "x"}
    start = time.perf_counter()
    assert _command_line(values) == "x"
    assert time.perf_counter() - start < 0.5  # noqa: PLR2004


def test_execve_arguments_leave_additional_but_argc_stays() -> None:
    event = _file('type=EXECVE msg=audit(1.000:1): argc=1 a0="ls"')
    assert event.additional.get("a0") is None
    assert event.additional["argc"] == "1"


# --- user-space records ---------------------------------------------------------------------------


def _user_space(record_type: str, inner: str) -> UdmEvent:
    return _file(f"type={record_type} msg=audit(1.000:1): pid=5 uid=0 auid=1000 msg='{inner}'")


@pytest.mark.parametrize(
    ("res", "action"),
    [("success", Action.ALLOW), ("1", Action.ALLOW), ("failed", Action.BLOCK), ("0", Action.BLOCK)],
)
def test_res_gives_the_action(res: str, action: Action) -> None:
    event = _user_space("USER_CHAUTHTOK", f'acct="bob" res={res}')
    assert event.security_result[0].action == [action]


def test_an_unknown_res_gives_no_action() -> None:
    assert _user_space("USER_CHAUTHTOK", 'acct="bob" res=maybe').security_result == []


def test_res_is_read_only_for_the_mapped_user_space_types() -> None:
    assert _user_space("USER_ACCT", 'acct="bob" res=success').security_result == []
    assert _file("type=CONFIG_CHANGE msg=audit(1.000:1): res=1").security_result == []


@pytest.mark.parametrize(
    ("inner", "ip", "host"),
    [
        ("addr=203.0.113.9 hostname=evil.lab", ["203.0.113.9"], "evil.lab"),
        ("addr=? hostname=?", [], None),
        ("addr=203.0.113.9 hostname=203.0.113.9", ["203.0.113.9"], None),
        ("addr=203.0.113.9 hostname=198.51.100.1", ["203.0.113.9"], None),  # an IP is no name
        ("addr=::ffff:203.0.113.9", ["::ffff:203.0.113.9"], None),
        ("addr=fe80::1%eth0", ["fe80::1"], None),  # the zone goes to additional (P3-fix)
        ("addr=10.0.0.1%eth0", [], None),  # a zone on IPv4 is not an address: kept as written
        ("hostname=evil.lab", [], "evil.lab"),
        ("addr=evil.lab hostname=evil.lab", [], "evil.lab"),  # a name in addr stays there too
    ],
)
def test_where_a_login_came_from(inner: str, ip: list[str], host: str | None) -> None:
    event = _user_space("USER_LOGIN", f'acct="bob" {inner} res=success')
    assert [str(a) for a in event.principal.ip] == ip
    assert event.principal.hostname == host


def test_a_login_zone_is_kept() -> None:
    event = _user_space("USER_LOGIN", 'acct="bob" addr=fe80::1%eth0 res=success')
    assert event.additional["principal_ip_zone"] == "eth0"
    assert "addr" not in event.additional


def test_a_login_with_an_unknown_account_has_no_target_user() -> None:
    event = _user_space("USER_AUTH", 'acct="?" res=failed')
    assert event.metadata.event_type is EventType.USER_LOGIN
    assert event.target.user is None
    assert event.extensions is not None
    assert event.extensions.auth is not None


def test_a_new_user_without_acct_takes_the_id() -> None:
    assert _user_space("ADD_USER", "op=add-user id=1002 res=success").target.user is not None
    assert _user_space("ADD_USER", "op=add-user res=success").target.user is None
    event = _user_space("DEL_USER", 'acct="bob" id=1002 res=success')
    assert event.target.user is not None
    assert event.target.user.userid == "bob"
    assert event.additional["id"] == "1002"


def test_a_group_record_without_acct_has_no_group_name() -> None:
    event = _user_space("ADD_GROUP", "op=add-group id=1003 res=success")
    assert event.metadata.event_type is EventType.GROUP_CREATION
    assert "group_name" not in event.additional
    assert event.target.user is None


def test_a_service_record_without_unit_has_no_target() -> None:
    event = _user_space("SERVICE_STOP", "res=success")
    assert event.metadata.event_type is EventType.SERVICE_STOP
    assert event.target.application is None


def test_an_empty_proctitle_gives_no_command_line() -> None:
    event = _file("type=PROCTITLE msg=audit(1.000:1): proctitle=")
    assert event.metadata.event_type is EventType.PROCESS_UNCATEGORIZED
    assert event.target.process is None


def test_the_audit_event_id_cannot_be_forged() -> None:
    event = _file("type=EOE msg=audit(1.000:2): audit_event_id=forged")
    assert event.additional["audit_event_id"] == "1.000:2"


# --- over syslog ----------------------------------------------------------------------------------


@pytest.mark.parametrize("program", sorted(AUDIT_PROGRAMS))
def test_every_audit_program_is_read(program: str) -> None:
    header = HEADER.replace(" audispd ", f" {program} ")
    event = _syslog("type=EOE msg=audit(1797149586.282:1978):", header=header)
    assert event.metadata.product_name == "auditd"
    assert event.metadata.event_timestamp == datetime(2026, 12, 13, 8, 13, 6, 282000, tzinfo=UTC)
    assert event.additional["syslog_time"] == "2026-12-13T08:13:06.285176+00:00"


def test_another_program_sending_a_record_is_an_ordinary_line() -> None:
    header = HEADER.replace(" audispd ", " sshd ")
    event = _syslog("type=EOE msg=audit(1797149586.282:1978):", header=header)
    assert event.metadata.product_name == "sshd"
    assert "audit_event_id" not in event.additional


def test_an_audispd_line_that_is_not_a_record_is_an_ordinary_line() -> None:
    event = _syslog("audispd: queue is full")
    assert event.metadata.product_name == "audispd"
    assert event.metadata.product_event_type == "generic"


def test_a_bad_time_over_syslog_is_a_parse_error() -> None:
    with pytest.raises(ParseError, match="out of range"):
        _syslog("type=EOE msg=audit(999999999999.000:1):")


def test_node_wins_over_the_header_host() -> None:
    event = _syslog("node=lnx01 type=EOE msg=audit(1.000:1):")
    assert event.principal.hostname == "lnx01"
    assert event.additional["syslog_host"] == "web1"  # P10-fix (F1): the sender is always kept


def test_a_forged_sender_is_kept_apart() -> None:
    event = _syslog("type=EOE msg=audit(1.000:1): syslog_host=siem01")
    assert event.additional["syslog_host"] == "web1"
    assert event.additional["syslog_host#2"] == "siem01"


def test_an_audit_file_record_has_no_sender() -> None:
    assert "syslog_host" not in _file("node=lnx01 type=EOE msg=audit(1.000:1):").additional


def test_a_login_host_goes_to_target_over_syslog() -> None:
    event = _syslog(HEAD + "msg='acct=\"bob\" res=success'")
    assert event.target.hostname == "web1"
    assert event.principal.hostname is None


def test_the_header_pid_and_wire_facts_are_kept() -> None:
    header = HEADER.replace(" audispd - ", " audispd 612 ")
    event = _syslog("type=EOE msg=audit(1.000:1): syslog_pid=forged", header=header)
    assert event.additional["syslog_pid"] == "612"
    assert event.additional["syslog_pid#2"] == "forged"  # P10-fix: kept apart, not lost
    assert event.additional["syslog_facility"] == "local6"


# --- an audit.log in inbox/AUDITD/ ----------------------------------------------------------------


def test_an_audit_log_in_the_inbox_is_read_and_stored(tmp_path: Path) -> None:
    settings = Settings(
        db_path=tmp_path / "hk.duckdb",
        inbox_dir=tmp_path / "inbox",
        archive_dir=tmp_path / "archive",
        rejected_dir=tmp_path / "rejected",
        inbox_settle_seconds=5,
    )
    path = settings.inbox_dir / "AUDITD" / "audit.log"
    path.parent.mkdir(parents=True)
    path.write_text(
        'type=EXECVE msg=audit(1797149586.282:1978): argc=1 a0="id"\nnot a record\n',
        encoding="utf-8",
    )
    start = datetime(2026, 12, 13, 9, 0, tzinfo=UTC)
    stamp = (start - timedelta(minutes=5)).timestamp()
    os.utime(path, (stamp, stamp))
    con = connect(settings.db_path)
    create_schema(con)
    try:
        result = ingest_file(path, LogType.AUDITD, settings=settings, con=con, started_at=start)
        assert (result.stored, result.failed) == (1, 1)
        row = con.execute("SELECT log_type FROM events").fetchone()
        assert row == ("AUDITD",)
    finally:
        con.close()
    assert isinstance(con, duckdb.DuckDBPyConnection)
