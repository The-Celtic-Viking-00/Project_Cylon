"""Tests for `config`: `HK_DB_PATH` (Phase 1) and the eight Phase 3 settings (Phase 3, Block 1).

Settings come from three places, strongest first: an environment variable, then a `.env` file
in the current folder, then the default written in `config.py`.
"""

import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from hunter_killer.config import Settings, get_settings


# A fixture is a helper pytest runs before a test. `autouse=True` runs this one before EVERY test
# in this file. `monkeypatch` changes things for one test only and undoes them afterwards.
@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep each test away from the real machine: no HK_ setting from your shell, and the
    current folder is an empty temporary one, so a real `.env` cannot change any result."""
    for name in list(os.environ):  # list(): we change os.environ while going through it
        if name.startswith("HK_"):
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)


def _write_env(text: str) -> None:
    """Write a `.env` file in the (temporary) current folder."""
    Path(".env").write_text(text, encoding="utf-8")


def test_default_db_path() -> None:
    assert get_settings().db_path == Path("data/hunter_killer.duckdb")


def test_environment_variable_sets_db_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HK_DB_PATH", "/srv/hk/events.duckdb")
    assert get_settings().db_path == Path("/srv/hk/events.duckdb")


def test_env_file_sets_db_path() -> None:
    _write_env("HK_DB_PATH=lab/events.duckdb\n")
    assert get_settings().db_path == Path("lab/events.duckdb")


def test_environment_variable_beats_env_file(monkeypatch: pytest.MonkeyPatch) -> None:
    _write_env("HK_DB_PATH=from_file.duckdb\n")
    monkeypatch.setenv("HK_DB_PATH", "from_env.duckdb")
    assert get_settings().db_path == Path("from_env.duckdb")


def test_misspelled_setting_in_env_file_is_rejected() -> None:
    """A typo must not quietly fall back to the default database."""
    _write_env("HK_DB_PTH=lab/events.duckdb\n")
    with pytest.raises(ValidationError) as caught:
        get_settings()
    found = [(error["loc"], error["type"]) for error in caught.value.errors()]
    assert (("hk_db_pth",), "extra_forbidden") in found, found


@pytest.mark.parametrize("empty", ["", "   "])
def test_empty_db_path_is_rejected(monkeypatch: pytest.MonkeyPatch, empty: str) -> None:
    """An empty path would quietly become "." (the current folder), not a database file."""
    monkeypatch.setenv("HK_DB_PATH", empty)
    with pytest.raises(ValidationError) as caught:
        get_settings()
    found = [(error["loc"], error["type"]) for error in caught.value.errors()]
    assert (("db_path",), "value_error") in found, found


def test_only_settings_up_to_phase_8_exist() -> None:
    """Each setting is added in the phase that first needs it (docs/architecture.md)."""
    assert set(Settings.model_fields) == {
        "rules_dir",  # Phase 5, Block 5.0 (built after Phase 8)
        "rule_interval_seconds",
        "max_rule_events",
        "geoip_db",  # Phase 8, Block 8.0
        "asn_db",
        "assets_csv",
        "retention_days",
        "raw_retention_days",
        "backup_dir",
        "backup_keep",
        "syslog_host",  # Phase 7, Block 7.0
        "syslog_port",
        "syslog_rate",
        "syslog_max_connections",
        "api_host",  # Phase 6, Block 6.0
        "api_port",
        "search_timeout_seconds",
        "db_memory_mb",
        "max_search_results",  # Phase 4, Block 4.8
        "db_path",
        "inbox_dir",
        "archive_dir",
        "rejected_dir",
        "inbox_poll_seconds",
        "inbox_settle_seconds",
        "syslog_tz",
        "max_record_bytes",
        "max_file_mb",
    }


# --- Phase 3 settings (Block 1) --------------------------------------------------------------


def _errors(monkeypatch: pytest.MonkeyPatch, **values: str) -> list[tuple[object, str, str]]:
    """Set HK_<NAME>=value for each one, load the settings, and return (place, kind, message)
    of every error. Fails the test if loading did NOT fail."""
    for name, value in values.items():
        monkeypatch.setenv(f"HK_{name.upper()}", value)
    with pytest.raises(ValidationError) as caught:
        get_settings()
    return [(e["loc"], e["type"], e["msg"]) for e in caught.value.errors()]


def test_phase_3_defaults() -> None:
    s = get_settings()
    assert s.inbox_dir == Path("data/inbox")
    assert s.archive_dir == Path("data/archive")
    assert s.rejected_dir == Path("data/rejected")
    assert s.inbox_poll_seconds == 10
    assert s.inbox_settle_seconds == 5
    assert s.syslog_tz == "UTC"
    assert s.max_record_bytes == 262_144  # 256 KiB
    assert s.max_file_mb == 100


def test_each_phase_3_setting_can_be_set(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in {
        "INBOX_DIR": "/srv/hk/in",
        "ARCHIVE_DIR": "/srv/hk/archive",
        "REJECTED_DIR": "/srv/hk/rejected",
        "INBOX_POLL_SECONDS": "30",
        "INBOX_SETTLE_SECONDS": "0",  # 0 is allowed: read a file as soon as it is seen
        "SYSLOG_TZ": "Europe/London",
        "MAX_RECORD_BYTES": "1024",
        "MAX_FILE_MB": "5",
    }.items():
        monkeypatch.setenv(f"HK_{name}", value)
    s = get_settings()
    assert (s.inbox_dir, s.archive_dir, s.rejected_dir) == (
        Path("/srv/hk/in"),
        Path("/srv/hk/archive"),
        Path("/srv/hk/rejected"),
    )
    assert (s.inbox_poll_seconds, s.inbox_settle_seconds) == (30, 0)
    assert (s.syslog_tz, s.max_record_bytes, s.max_file_mb) == ("Europe/London", 1024, 5)


def test_phase_3_settings_load_from_env_file() -> None:
    _write_env("HK_SYSLOG_TZ=America/New_York\nHK_MAX_FILE_MB=7\n")
    s = get_settings()
    assert (s.syslog_tz, s.max_file_mb) == ("America/New_York", 7)


@pytest.mark.parametrize(
    ("name", "value", "kind"),
    [
        ("inbox_poll_seconds", "abc", "int_parsing"),
        ("inbox_poll_seconds", "1.5", "int_parsing"),
        ("inbox_poll_seconds", "0", "greater_than"),
        ("inbox_settle_seconds", "-1", "greater_than_equal"),
        ("max_record_bytes", "0", "greater_than"),
        ("max_file_mb", "-5", "greater_than"),
        ("max_file_mb", "lots", "int_parsing"),
    ],
)
def test_a_bad_number_is_rejected(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str, kind: str
) -> None:
    found = [(place, k) for place, k, _ in _errors(monkeypatch, **{name: value})]
    assert ((name,), kind) in found, found


@pytest.mark.parametrize("folder", ["inbox_dir", "archive_dir", "rejected_dir"])
@pytest.mark.parametrize("empty", ["", "   "])
def test_an_empty_folder_is_rejected(
    monkeypatch: pytest.MonkeyPatch, folder: str, empty: str
) -> None:
    found = _errors(monkeypatch, **{folder: empty})
    assert ((folder,), "value_error") in [(place, k) for place, k, _ in found], found
    env_name = f"HK_{folder.upper()}"
    assert any(f"{env_name} is empty; give a folder path" in msg for _, _, msg in found), found


@pytest.mark.parametrize(
    "zone",
    [
        "Not/AZone",
        "utc",  # works on a Mac (its disk ignores case) but not on Linux: refused everywhere
        "",
        "../etc/passwd",
    ],
)
def test_an_unknown_time_zone_is_rejected(monkeypatch: pytest.MonkeyPatch, zone: str) -> None:
    found = _errors(monkeypatch, syslog_tz=zone)
    assert (("syslog_tz",), "value_error") in [(place, k) for place, k, _ in found], found
    assert any("is not a time zone name" in msg for _, _, msg in found), found


@pytest.mark.parametrize(
    ("inbox", "archive", "rejected", "message"),
    [
        (
            "data/inbox",
            "data/inbox",
            "data/rejected",
            "HK_INBOX_DIR and HK_ARCHIVE_DIR are the same folder",
        ),
        (
            "data/inbox",
            "data/rejected",
            "data/rejected",
            "HK_ARCHIVE_DIR and HK_REJECTED_DIR are the same folder",
        ),
        (  # the same folder written two ways is still the same folder
            "data/inbox",
            "data/archive",
            "data/../data/inbox",
            "HK_INBOX_DIR and HK_REJECTED_DIR are the same folder",
        ),
        (
            "data/inbox",
            "data/inbox/archive",
            "data/rejected",
            "HK_ARCHIVE_DIR is inside HK_INBOX_DIR",
        ),
        (
            "data/archive/inbox",
            "data/archive",
            "data/rejected",
            "HK_INBOX_DIR is inside HK_ARCHIVE_DIR",
        ),
    ],
)
def test_folders_that_overlap_are_rejected(
    monkeypatch: pytest.MonkeyPatch, inbox: str, archive: str, rejected: str, message: str
) -> None:
    found = _errors(monkeypatch, inbox_dir=inbox, archive_dir=archive, rejected_dir=rejected)
    assert [(place, k) for place, k, _ in found] == [((), "value_error")], found
    assert message in found[0][2], found


def test_folders_side_by_side_are_fine(monkeypatch: pytest.MonkeyPatch) -> None:
    # "data/inbox2" starts with the text "data/inbox" but is not inside it.
    monkeypatch.setenv("HK_INBOX_DIR", "data/inbox")
    monkeypatch.setenv("HK_ARCHIVE_DIR", "data/inbox2")
    assert get_settings().archive_dir == Path("data/inbox2")


def test_a_record_cap_bigger_than_the_file_cap_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    found = _errors(monkeypatch, max_file_mb="1", max_record_bytes="1048577")
    assert [(place, k) for place, k, _ in found] == [((), "value_error")], found
    message = "HK_MAX_RECORD_BYTES (1048577) is larger than HK_MAX_FILE_MB (1 MB = 1048576 bytes)"
    assert message in found[0][2], found


def test_a_record_cap_equal_to_the_file_cap_is_fine(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HK_MAX_FILE_MB", "1")
    monkeypatch.setenv("HK_MAX_RECORD_BYTES", "1048576")
    assert get_settings().max_record_bytes == 1_048_576


# --- Phase 4 setting (Block 4.8) --------------------------------------------------------------


def test_max_search_results_defaults_to_ten_thousand() -> None:
    assert get_settings().max_search_results == 10_000


def test_max_search_results_can_be_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HK_MAX_SEARCH_RESULTS", "50")
    assert get_settings().max_search_results == 50


@pytest.mark.parametrize("bad", ["0", "-1", "ten", "1.5"])
def test_max_search_results_must_be_a_whole_number_above_zero(
    monkeypatch: pytest.MonkeyPatch, bad: str
) -> None:
    places = [place for place, _, _ in _errors(monkeypatch, max_search_results=bad)]
    assert ("max_search_results",) in places


# --- Phase 6 settings (Block 6.0) --------------------------------------------------------------


def test_phase_6_defaults() -> None:
    settings = get_settings()
    assert settings.api_host == "127.0.0.1"
    assert settings.api_port == 8000
    assert settings.search_timeout_seconds == 30
    assert settings.db_memory_mb == 1024


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.5", "::1", "localhost"])
def test_api_host_may_be_any_loopback_address(monkeypatch: pytest.MonkeyPatch, host: str) -> None:
    monkeypatch.setenv("HK_API_HOST", host)
    assert get_settings().api_host == host


# 0.0.0.0 and :: are "every network card": exactly what must be refused (so S104 is expected).
NOT_LOOPBACK = ["0.0.0.0", "::", "192.168.1.10", "10.0.0.1", "example.com", "", " 127.0.0.1"]  # noqa: S104


# The last three also mean this machine, but in forms the Host check (6.3) can't match simply.
@pytest.mark.parametrize("host", [*NOT_LOOPBACK, "fe80::1", "::ffff:127.0.0.1", "::1%lo", "0::1"])
def test_api_host_must_be_this_machine_only(monkeypatch: pytest.MonkeyPatch, host: str) -> None:
    # 0.0.0.0 means "every network card": the page would be open to the whole network (Don: no).
    found = _errors(monkeypatch, api_host=host)
    assert [(place, kind) for place, kind, _ in found] == [(("api_host",), "value_error")], found
    assert "HK_API_HOST" in found[0][2] and "loopback" in found[0][2]


@pytest.mark.parametrize(
    ("name", "good", "bad"),
    [
        ("api_port", ["1024", "8000", "65535"], ["0", "80", "1023", "65536", "eighty"]),
        ("search_timeout_seconds", ["1", "300"], ["0", "-1", "301", "1.5"]),
        ("db_memory_mb", ["64", "65536"], ["0", "63", "65537", "lots"]),
    ],
)
def test_phase_6_numbers_have_ranges(
    monkeypatch: pytest.MonkeyPatch, name: str, good: list[str], bad: list[str]
) -> None:
    for value in good:
        monkeypatch.setenv(f"HK_{name.upper()}", value)
        assert getattr(get_settings(), name) == int(value)
    for value in bad:
        places = [place for place, _, _ in _errors(monkeypatch, **{name: value})]
        assert (name,) in places, (value, places)


# --- Phase 7 settings (Block 7.0) --------------------------------------------------------------


def test_phase_7_defaults() -> None:
    settings = get_settings()
    assert settings.syslog_host == "127.0.0.1"
    assert settings.syslog_port == 5514
    assert settings.syslog_rate == 1000
    assert settings.syslog_max_connections == 32


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.9", "::1", "localhost"])
def test_syslog_host_may_be_any_loopback_address(
    monkeypatch: pytest.MonkeyPatch, host: str
) -> None:
    monkeypatch.setenv("HK_SYSLOG_HOST", host)
    assert get_settings().syslog_host == host


@pytest.mark.parametrize("host", [*NOT_LOOPBACK, "fe80::1", "::ffff:127.0.0.1", "::1%lo"])
def test_syslog_host_must_be_this_machine_only(monkeypatch: pytest.MonkeyPatch, host: str) -> None:
    # The listener has no login either: on a network card, anyone could write log lines.
    found = _errors(monkeypatch, syslog_host=host)
    assert [(place, kind) for place, kind, _ in found] == [(("syslog_host",), "value_error")], found
    assert "HK_SYSLOG_HOST" in found[0][2] and "loopback" in found[0][2]


@pytest.mark.parametrize(
    ("name", "good", "bad"),
    [
        ("syslog_port", ["1024", "5514", "65535"], ["0", "514", "1023", "65536", "syslog"]),
        ("syslog_rate", ["1", "100000"], ["0", "-5", "100001", "1.5"]),
        ("syslog_max_connections", ["1", "256"], ["0", "257", "many"]),
    ],
)
def test_phase_7_numbers_have_ranges(
    monkeypatch: pytest.MonkeyPatch, name: str, good: list[str], bad: list[str]
) -> None:
    for value in good:
        monkeypatch.setenv(f"HK_{name.upper()}", value)
        assert getattr(get_settings(), name) == int(value)
    for value in bad:
        places = [place for place, _, _ in _errors(monkeypatch, **{name: value})]
        assert (name,) in places, (value, places)


def test_the_syslog_port_is_not_the_web_port(monkeypatch: pytest.MonkeyPatch) -> None:
    # Both listen on TCP: one port can't serve both, and the second would fail at start-up.
    monkeypatch.setenv("HK_API_PORT", "6000")
    found = _errors(monkeypatch, syslog_port="6000")
    assert any("HK_SYSLOG_PORT" in message and "HK_API_PORT" in message for _, _, message in found)


# --- Phase 8 settings (Block 8.0) --------------------------------------------------------------


def test_phase_8_defaults() -> None:
    settings = get_settings()
    # The three context files are off until a path is given: the SIEM runs without them.
    assert settings.geoip_db is None
    assert settings.asn_db is None
    assert settings.assets_csv is None
    assert settings.retention_days == 30
    assert settings.raw_retention_days == 90
    assert settings.backup_dir == Path("data/backups")
    assert settings.backup_keep == 7


def test_phase_8_paths_can_be_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HK_GEOIP_DB", "geo/dbip-city-lite.mmdb")
    monkeypatch.setenv("HK_ASN_DB", "geo/dbip-asn-lite.mmdb")
    monkeypatch.setenv("HK_ASSETS_CSV", "assets.csv")
    monkeypatch.setenv("HK_BACKUP_DIR", "/srv/hk-backups")
    settings = get_settings()
    assert settings.geoip_db == Path("geo/dbip-city-lite.mmdb")
    assert settings.asn_db == Path("geo/dbip-asn-lite.mmdb")
    assert settings.assets_csv == Path("assets.csv")
    assert settings.backup_dir == Path("/srv/hk-backups")


@pytest.mark.parametrize("name", ["geoip_db", "asn_db", "assets_csv", "backup_dir"])
@pytest.mark.parametrize("empty", ["", "   "])
def test_an_empty_phase_8_path_is_rejected(
    monkeypatch: pytest.MonkeyPatch, name: str, empty: str
) -> None:
    # Path("") would quietly mean the current folder. For the optional files, leaving the setting
    # out is how to turn them off, so a blank value is more likely a mistake.
    found = _errors(monkeypatch, **{name: empty})
    assert [(place, kind) for place, kind, _ in found] == [((name,), "value_error")], found
    assert f"HK_{name.upper()}" in found[0][2]
    # The optional files say how to turn them off; the backup folder is never off.
    assert ("leave it out" in found[0][2]) == (name != "backup_dir"), found


@pytest.mark.parametrize(
    ("name", "good", "bad"),
    [
        ("retention_days", ["1", "30", "90"], ["0", "-1", "3651", "1.5", "month"]),
        ("raw_retention_days", ["90", "3650"], ["0", "3651", "x"]),
        ("backup_keep", ["1", "7", "365"], ["0", "366", "-7", "all"]),
    ],
)
def test_phase_8_numbers_have_ranges(
    monkeypatch: pytest.MonkeyPatch, name: str, good: list[str], bad: list[str]
) -> None:
    for value in good:
        monkeypatch.setenv(f"HK_{name.upper()}", value)
        assert getattr(get_settings(), name) == int(value)
    for value in bad:
        places = [place for place, _, _ in _errors(monkeypatch, **{name: value})]
        assert (name,) in places, (value, places)


def test_raw_files_are_kept_at_least_as_long_as_events(monkeypatch: pytest.MonkeyPatch) -> None:
    # `reprocess` re-reads the raw file of a stored event, so the file must outlive the event.
    monkeypatch.setenv("HK_RETENTION_DAYS", "60")
    found = _errors(monkeypatch, raw_retention_days="59")
    assert any(
        "HK_RAW_RETENTION_DAYS" in message and "HK_RETENTION_DAYS" in message
        for _, _, message in found
    ), found


def test_raw_days_equal_to_event_days_is_fine(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HK_RETENTION_DAYS", "45")
    monkeypatch.setenv("HK_RAW_RETENTION_DAYS", "45")
    assert get_settings().raw_retention_days == 45


@pytest.mark.parametrize(
    ("other", "backup", "message"),
    [
        ("HK_INBOX_DIR", "data/inbox", "same folder"),
        ("HK_ARCHIVE_DIR", "data/archive/backups", "inside"),
        ("HK_REJECTED_DIR", "data/rejected/../rejected", "same folder"),
        # A backup folder holding the inbox would also hold every new log file.
        ("HK_INBOX_DIR", "data", "inside"),
    ],
)
def test_the_backup_folder_stays_apart_from_the_inbox_folders(
    monkeypatch: pytest.MonkeyPatch, other: str, backup: str, message: str
) -> None:
    found = _errors(monkeypatch, backup_dir=backup)
    assert any(
        "HK_BACKUP_DIR" in text and other in text and message in text for _, _, text in found
    ), found


def test_the_backup_folder_beside_the_others_is_fine(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HK_BACKUP_DIR", "data/backups")
    assert get_settings().backup_dir == Path("data/backups")


@pytest.mark.parametrize("name", ["geoip_db", "asn_db", "assets_csv", "backup_dir"])
def test_a_nul_character_in_a_phase_8_path_is_rejected(name: str) -> None:
    # Block 8.0 review: an environment variable can't hold a NUL, but a `.env` file can. Without
    # this check the optional files were accepted and only failed later, when first opened.
    _write_env(f"HK_{name.upper()}=geo\x00ip.mmdb\n")
    with pytest.raises(ValidationError) as caught:
        get_settings()
    found = [(e["loc"], e["msg"]) for e in caught.value.errors()]
    assert [place for place, _ in found] == [(name,)], found
    assert f"HK_{name.upper()}" in found[0][1] and "NUL" in found[0][1]


# --- Phase 5 (Block 5.0): detection rule settings -------------------------------------------------


def test_phase_5_defaults() -> None:
    settings = get_settings()
    assert settings.rules_dir == Path("rules")
    assert settings.rule_interval_seconds == 60
    assert settings.max_rule_events == 25_000


@pytest.mark.parametrize(
    ("name", "good", "bad"),
    [
        ("rule_interval_seconds", ["10", "60", "3600"], ["9", "0", "3601", "1.5", "minute"]),
        ("max_rule_events", ["1", "100000", "1000000"], ["0", "-1", "1000001", "many"]),
    ],
)
def test_phase_5_numbers_have_ranges(
    monkeypatch: pytest.MonkeyPatch, name: str, good: list[str], bad: list[str]
) -> None:
    for value in good:
        monkeypatch.setenv(f"HK_{name.upper()}", value)
        assert getattr(get_settings(), name) == int(value)
    for value in bad:
        places = [place for place, _, _ in _errors(monkeypatch, **{name: value})]
        assert (name,) in places, (value, places)


@pytest.mark.parametrize("empty", ["", "   "])
def test_an_empty_rules_folder_is_rejected(monkeypatch: pytest.MonkeyPatch, empty: str) -> None:
    found = _errors(monkeypatch, rules_dir=empty)
    assert [(place, kind) for place, kind, _ in found] == [(("rules_dir",), "value_error")]
    assert "HK_RULES_DIR" in found[0][2]


def test_a_nul_character_in_the_rules_folder_is_rejected() -> None:
    _write_env("HK_RULES_DIR=ru" + chr(0) + "les\n")  # chr(0) is NUL: no such byte in this file
    with pytest.raises(ValidationError) as caught:
        get_settings()
    assert "NUL" in str(caught.value)


@pytest.mark.parametrize(
    ("other", "rules", "message"),
    [
        ("HK_INBOX_DIR", "data/inbox/RULES", "inside"),
        ("HK_ARCHIVE_DIR", "data/archive", "same folder"),
        ("HK_BACKUP_DIR", "data/backups/rules", "inside"),
        ("HK_INBOX_DIR", "data", "inside"),
    ],
)
def test_the_rules_folder_stays_apart_from_the_data_folders(
    monkeypatch: pytest.MonkeyPatch, other: str, rules: str, message: str
) -> None:
    found = _errors(monkeypatch, rules_dir=rules)
    assert any(
        "HK_RULES_DIR" in text and other in text and message in text for _, _, text in found
    ), found


def test_the_rules_folder_can_be_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HK_RULES_DIR", "/srv/hk-rules")
    assert get_settings().rules_dir == Path("/srv/hk-rules")
