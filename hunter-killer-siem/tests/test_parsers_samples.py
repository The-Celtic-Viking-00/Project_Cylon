"""The sample test: every raw sample must give exactly the events in its `.udm.json`.

Rules (docs/log-sources.md, "Sample logs"):

- Raw samples live in `tests/samples/<LOG_TYPE>/`; each has a hand-written `<name>.udm.json` next to
  it with the list of events the parser must produce, in order.
- The expected files leave out `metadata.id` and `metadata.ingested_timestamp`. This test
  rebuilds each ID itself with `make_event_id`, so a broken ID recipe can't hide in the files.
- Expected values are written by hand from the mapping tables, never by running the parser.
- The expected files grow block by block (7a.2 metadata, 7b who did it, 7c the rest).
- Since 7c.3 the test reads each sample the way the runner will (Block 9): `read_file` (unzips a
  gzip by its first two bytes), then the digest check on the path below the log-type folder (a
  digest is skipped, never split), then split, then parse.
- Expected errors go in a third file, `<name>.errors.json`: a list of `[record number, reason]`,
  where record number 0 means the whole file. No errors file means no errors are expected, so
  every sample is also checked for errors nobody wrote down.
- Syslog samples (NIX_SYSTEM, from 8a) are read at T with the parser's default timezone, UTC.
  So are the Windows samples (WINEVTLOG, Block 7.5d), whose NXLog times have no zone.
  Blank lines are skipped by the splitter and appear in neither file.
"""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from hunter_killer.ingest import (
    SplitResult,
    is_cloudtrail_digest,
    read_file,
    split_cloudtrail,
    split_json_lines,
    split_lines,
    split_vpc_flow,
    split_w3c,
    split_winevtlog,
)
from hunter_killer.parsers import PARSERS, ParseError
from hunter_killer.udm import LogType, make_event_id

SAMPLES = Path(__file__).parent / "samples"
T = datetime(2026, 12, 10, 4, 0, tzinfo=UTC)
MAX_RECORD_BYTES = 262_144  # the default HK_MAX_RECORD_BYTES (256 KiB)
MAX_FILE_BYTES = 100 * 1024 * 1024  # the default HK_MAX_FILE_MB (100 MB)
EXPECTED_SUFFIXES = (".udm.json", ".errors.json")  # files the test reads, not raw samples


def _split(log_type: LogType, data: bytes, name: str) -> SplitResult:
    if log_type is LogType.AWS_CLOUDTRAIL:
        return split_cloudtrail(
            data, source_file=name, received_at=T, max_record_bytes=MAX_RECORD_BYTES
        )
    # AUDITD (Block 10.10), WAZUH (Block 10.11), SURICATA_EVE (Block 12.4), BRO_JSON (12.8) and
    # VELOCIRAPTOR (12.9) files are lines too.
    if log_type in (
        LogType.NIX_SYSTEM,
        LogType.AUDITD,
        LogType.WAZUH,
        LogType.SURICATA_EVE,
        LogType.BRO_JSON,
        LogType.VELOCIRAPTOR,
    ):
        return split_lines(
            data,
            log_type=log_type,
            source_file=name,
            received_at=T,
            max_record_bytes=MAX_RECORD_BYTES,
        )
    if log_type is LogType.AWS_VPC_FLOW:  # Phase 7, Block 7.2c
        return split_vpc_flow(
            data, source_file=name, received_at=T, max_record_bytes=MAX_RECORD_BYTES
        )
    if log_type is LogType.WINEVTLOG:  # Phase 7: JSON lines (7.5d) or event XML (7.8b)
        return split_winevtlog(
            data, source_file=name, received_at=T, max_record_bytes=MAX_RECORD_BYTES
        )
    # Phase 11, Block 11.3: strict JSON lines; GuardDuty's exported findings too (Block 13.10).
    if log_type in (LogType.AWS_ROUTE_53, LogType.GUARDDUTY):
        return split_json_lines(
            data,
            log_type=log_type,
            source_file=name,
            received_at=T,
            max_record_bytes=MAX_RECORD_BYTES,
        )
    if log_type is LogType.WINDOWS_FIREWALL:  # Phase 12, Block 12.2: W3C with #Fields
        return split_w3c(
            data,
            log_type=log_type,
            source_file=name,
            received_at=T,
            max_record_bytes=MAX_RECORD_BYTES,
        )
    raise NotImplementedError(f"no sample splitter for {log_type} yet")


def _samples() -> list[Any]:
    found = []
    for folder in sorted(SAMPLES.iterdir()):
        if not folder.is_dir():
            continue
        log_type = LogType(folder.name)  # the folder name is the log type label
        # rglob("*") walks every subfolder too, such as CloudTrail-Digest/.
        for raw_path in sorted(folder.rglob("*")):
            if not raw_path.is_file() or raw_path.name.startswith("."):
                continue
            if raw_path.name.endswith(EXPECTED_SUFFIXES):  # endswith takes a tuple: any of them
                continue
            # as_posix() writes the path with "/" so the test ID looks the same on every OS.
            shown = raw_path.relative_to(SAMPLES).as_posix()
            found.append(pytest.param(log_type, raw_path, id=shown))
    return found


def _stem(raw_path: Path) -> str:
    """The name without `.gz` and the extension: `mixed_file.json.gz` -> `mixed_file`."""
    return raw_path.name.removesuffix(".gz").rsplit(".", 1)[0]


def _expected_path(raw_path: Path) -> Path:
    return raw_path.with_name(f"{_stem(raw_path)}.udm.json")


def _expected_errors(raw_path: Path) -> list[list[Any]]:
    path = raw_path.with_name(f"{_stem(raw_path)}.errors.json")
    if not path.exists():
        return []  # no errors file: no errors expected
    errors: list[list[Any]] = json.loads(path.read_text(encoding="utf-8"))
    return errors


def _is_digest(log_type: LogType, raw_path: Path) -> bool:
    # The check looks at the path below the log-type folder, as the runner will see it in the inbox.
    below = raw_path.relative_to(SAMPLES / log_type.value)
    return log_type is LogType.AWS_CLOUDTRAIL and is_cloudtrail_digest(below)


def test_there_are_samples() -> None:
    assert len(_samples()) >= 2


def test_every_expected_file_has_a_raw_sample() -> None:
    # A typo in a name would leave an expected file that nothing reads, and its sample would
    # then be checked against "no errors" or crash; this finds the orphan first.
    stems = {(p.parent, _stem(p)) for _, p in (param.values for param in _samples())}
    for path in sorted(SAMPLES.rglob("*")):
        for suffix in EXPECTED_SUFFIXES:
            if path.name.endswith(suffix):
                stem = path.name.removesuffix(suffix)
                assert (path.parent, stem) in stems, f"{path} has no raw sample next to it"


def test_digest_samples_exist() -> None:
    # Without this, deleting the digest sample would quietly stop testing the digest skip.
    assert any(_is_digest(*param.values) for param in _samples())


@pytest.mark.parametrize(("log_type", "raw_path"), _samples())
def test_sample_matches_expected_udm(log_type: LogType, raw_path: Path) -> None:
    expected = json.loads(_expected_path(raw_path).read_text(encoding="utf-8"))
    file_data = read_file(raw_path, MAX_FILE_BYTES)
    # A ".gz" name must really be a gzip, and a gzip must have the ".gz" name.
    assert file_data.gzipped == raw_path.name.endswith(".gz")

    actual: list[dict[str, Any]] = []
    errors: list[list[Any]] = []
    if not _is_digest(log_type, raw_path):  # a digest is skipped, never split or parsed
        split = _split(log_type, file_data.data, raw_path.name)
        # Splitter errors first: they say which records never reached the parser.
        errors.extend([error.record_index, error.reason] for error in split.errors)
        for raw in split.records:
            try:
                events = PARSERS[log_type](raw)
            except ParseError as error:
                # Collect the error and go on with the next record, as the runner will.
                errors.append([raw.record_index, error.reason])
                continue
            for event in events:
                # Rebuild the ID here, from the recipe, instead of trusting the parser.
                assert event.metadata.id == make_event_id(log_type, raw.text, raw.occurrence)
                dumped = event.model_dump(mode="json", exclude_none=True, exclude_defaults=True)
                del dumped["metadata"]["id"]
                del dumped["metadata"]["ingested_timestamp"]
                actual.append(dumped)
    assert actual == expected
    # sorted(): the order of errors from two places (splitter, parser) is not part of the rule.
    assert sorted(errors) == sorted(_expected_errors(raw_path))
