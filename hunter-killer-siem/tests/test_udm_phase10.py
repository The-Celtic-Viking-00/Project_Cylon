"""Tests for the UDM fields Phase 10 adds (Block 10.1): `docs/udm-subset.md`, "Nouns", "Network"
and "Result". Every name is real UDM; Sysmon, Defender, auditd and Wazuh fill them.
"""

from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from hunter_killer.udm import EventType, LogType, UdmEvent, make_event_id


def _event(**sections: Any) -> dict[str, Any]:
    return {
        "metadata": {
            "id": make_event_id("WINEVTLOG", "a Sysmon event", 1),
            "event_type": "PROCESS_LAUNCH",
            "event_timestamp": datetime(2026, 12, 13, 2, 14, tzinfo=UTC),
            "log_type": "WINEVTLOG",
        },
        **sections,
    }


def _error_places(data: dict[str, Any]) -> list[tuple[str | int, ...]]:
    with pytest.raises(ValidationError) as caught:
        UdmEvent.model_validate(data)
    return [error["loc"] for error in caught.value.errors()]


def test_a_sysmon_process_launch_loads() -> None:
    """Sysmon 1, the way Block 10.2 will write it: parent in principal, new program in target."""
    event = UdmEvent.model_validate(
        _event(
            principal={
                "hostname": "EC2AMAZ-MHT49LP",
                "administrative_domain": "NT AUTHORITY",
                "user": {"userid": "SYSTEM", "windows_sid": "S-1-5-18"},
                "process": {
                    "pid": "1384",
                    "command_line": "svchost.exe -k netsvcs -p -s Schedule",
                    "file": {"full_path": "C:\\Windows\\System32\\svchost.exe"},
                    "product_specific_process_id": "SYSMON:{181e0e61-fd9d-6b1d-2000-00000000a602}",
                    "parent_process": {"pid": "640", "file": {"full_path": "services.exe"}},
                },
            },
            target={
                "process": {
                    "pid": "4388",
                    "file": {
                        "full_path": "C:\\Windows\\System32\\powershell.exe",
                        "md5": "dd6f4b7818a253887b8ea86515f6fb7d",
                        "sha1": "a" * 40,
                        "sha256": "b" * 64,
                    },
                }
            },
        )
    )
    process = event.principal.process
    assert process is not None and process.parent_process is not None
    assert process.parent_process.pid == "640"
    assert process.product_specific_process_id is not None
    assert event.principal.administrative_domain == "NT AUTHORITY"
    assert event.principal.user is not None and event.principal.user.windows_sid == "S-1-5-18"
    target = event.target.process
    assert target is not None and target.file is not None
    assert (target.file.md5, target.file.sha1) == ("dd6f4b7818a253887b8ea86515f6fb7d", "a" * 40)


def test_the_parent_process_has_no_parent_of_its_own() -> None:
    """One level only: a parent's parent is an unknown field, so the model never nests forever."""
    places = _error_places(
        _event(principal={"process": {"parent_process": {"parent_process": {"pid": "1"}}}})
    )
    assert places == [("principal", "process", "parent_process", "parent_process")]


def test_file_and_registry_nouns_load() -> None:
    event = UdmEvent.model_validate(
        _event(
            target={
                "file": {"full_path": "C:\\Users\\Public\\x.exe", "sha256": "c" * 64},
                "registry": {
                    "registry_key": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                    "registry_value_name": "Updater",
                    "registry_value_data": "C:\\Users\\Public\\x.exe",
                },
            }
        )
    )
    assert event.target.file is not None and event.target.file.full_path is not None
    assert event.target.registry is not None
    assert event.target.registry.registry_value_name == "Updater"


def test_dns_answers_and_response_code_load() -> None:
    event = UdmEvent.model_validate(
        _event(
            network={
                "dns": {
                    "questions": [{"name": "example.com"}],
                    "answers": [{"data": "192.0.2.10"}, {"data": "192.0.2.11"}],
                    "response_code": 0,
                }
            }
        )
    )
    assert event.network is not None and event.network.dns is not None
    assert [a.data for a in event.network.dns.answers] == ["192.0.2.10", "192.0.2.11"]
    assert event.network.dns.response_code == 0


@pytest.mark.parametrize("bad", ["0", 0.0, True, -1, 65536])
def test_response_code_is_a_whole_number_from_0_to_65535(bad: Any) -> None:
    places = _error_places(_event(network={"dns": {"response_code": bad}}))
    assert places == [("network", "dns", "response_code")]


def test_new_security_result_fields_load() -> None:
    event = UdmEvent.model_validate(
        _event(
            security_result=[
                {
                    "rule_name": "technique_id=T1059.001,technique_name=PowerShell",
                    "rule_id": "5710",
                    "category_details": ["sshd", "authentication_failed"],
                    "threat_name": "Trojan:Win32/Example",
                    "description": "a finding",
                }
            ]
        )
    )
    result = event.security_result[0]
    assert result.category_details == ["sshd", "authentication_failed"]
    assert (result.rule_id, result.threat_name) == ("5710", "Trojan:Win32/Example")


def test_category_details_is_a_list() -> None:
    places = _error_places(_event(security_result=[{"category_details": "sshd"}]))
    assert places == [("security_result", 0, "category_details")]


@pytest.mark.parametrize(
    "name",
    [
        "PROCESS_TERMINATION",
        "REGISTRY_MODIFICATION",
        "SCHEDULED_TASK_CREATION",
        "SCAN_FILE",
        "STATUS_HEARTBEAT",
        "GROUP_DELETION",
    ],
)
def test_phase10_event_types_exist(name: str) -> None:
    assert EventType(name).value == name


def test_wazuh_is_a_log_type() -> None:
    assert LogType("WAZUH").value == "WAZUH"
