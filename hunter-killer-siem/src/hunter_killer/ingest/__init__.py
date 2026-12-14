"""ingest: collect raw logs and hand them to parsers.

Contract: each collector (inbox file reader; syslog listener in Phase 7) yields RawLog
objects (raw text, log_type label, file, record index, occurrence, received time).
A CloudTrail file is split into one RawLog per record. Collectors never parse.
RawLog lives in ingest/raw.py; its received time is one time per file (the run's start).
Files are read as UTF-8 with invalid bytes replaced; gzip is spotted by its first two bytes,
and the file size cap is checked after unzipping. ingest never imports from parsers.

read_file (ingest/files.py) returns a file's bytes and whether it was a gzip; an oversize file
or broken gzip raises FileRejected, and any other OSError is passed through to the caller.

split_lines (ingest/lines.py) turns a line file's bytes into RawLogs, plus a RecordError for each
line over the record cap and a count of skipped blank lines (empty, or only spaces and tabs).

split_cloudtrail (ingest/cloudtrail.py) turns a CloudTrail file's bytes into one RawLog per entry
of `Records` (text = canonical_json(entry)); strict JSON; an unreadable file or wrong outer shape
is one RecordError at index 0, and a bad entry is a RecordError at its own index.
is_cloudtrail_digest spots digest files by `CloudTrail-Digest` in the path below the inbox folder.

Spool (ingest/spool.py, Phase 7) writes syslog messages from the listener as lines of a hidden
inbox file (`.spool-...`), escaping control bytes as `#ooo`, and renames it in as
`listener-<minute>Z-<n>.log` when its minute ends; recover_spools releases files left by a crash.
Listener (ingest/listener.py, Phase 7) receives syslog over UDP (a datagram is a message) and TCP
(RFC 6587, framed by Framer, at most one record kept per connection), caps the rate with a
TokenBucket, writes each message to a Spool and logs its counts once a minute.

split_vpc_flow (ingest/vpcflow.py, Phase 7) turns a VPC Flow Logs text file into one RawLog per
flow row (text = canonical_json({header name: value})); a first line that is not a header, or a
Parquet file, is one RecordError at index 0; NODATA and SKIPDATA rows are skipped and counted.

split_json_lines (ingest/jsonlines.py, Phase 7) turns a JSON-lines file (WINEVTLOG, NXLog) into one
RawLog per line (text = canonical_json(object)); strict JSON from ingest/strict_json.py, the reader
CloudTrail also uses; a bad line is a RecordError at its own index.
split_event_xml (ingest/eventxml.py, Phase 7) turns Windows event XML (one event per line, or a
whole document) into one RawLog per event, flattened to the JSON-lines field names (text =
canonical_json); defusedxml with DTDs forbidden. split_winevtlog picks XML (`<` first) or JSON
lines per WINEVTLOG file.

archive_file (ingest/archive.py) gzips a read file's unzipped content again (timestamp 0) into
archive/<LOG_TYPE>/<16 hex of its SHA-256>_<base name>.gz, then deletes the inbox file;
reject_file moves an unreadable file unchanged to rejected/<LOG_TYPE>/<16 hex of its bytes>_<name>.
Both write a temporary file, rename it into place with os.replace, and only then delete.

Status: Phase 3 built (RawLog, read_file, split_lines, split_cloudtrail, archive_file,
reject_file). Phase 7 adds the syslog listener (spool.py, listener.py) and split_vpc_flow; see
docs/current-focus.md.
This docstring is the module contract: change docs/architecture.md first, then here.
"""

from hunter_killer.ingest.archive import (
    HASH_HEX,
    archive_file,
    archive_name,
    readable_name,
    reject_file,
)
from hunter_killer.ingest.cloudtrail import is_cloudtrail_digest, split_cloudtrail
from hunter_killer.ingest.eventxml import is_event_xml, split_event_xml, split_winevtlog
from hunter_killer.ingest.files import FileData, FileRejected, NotRegularFile, read_file
from hunter_killer.ingest.jsonlines import split_json_lines
from hunter_killer.ingest.lines import SplitResult, split_lines
from hunter_killer.ingest.listener import Framer, Listener, TokenBucket
from hunter_killer.ingest.raw import RawLog, RecordError
from hunter_killer.ingest.spool import Spool, escape, recover_spools
from hunter_killer.ingest.vpcflow import split_vpc_flow
from hunter_killer.ingest.w3c import split_w3c

# __all__ lists what `from hunter_killer.ingest import ...` offers to other modules.
__all__ = [
    "HASH_HEX",
    "FileData",
    "FileRejected",
    "Framer",
    "Listener",
    "NotRegularFile",
    "RawLog",
    "RecordError",
    "SplitResult",
    "Spool",
    "TokenBucket",
    "archive_file",
    "archive_name",
    "escape",
    "is_cloudtrail_digest",
    "is_event_xml",
    "read_file",
    "readable_name",
    "recover_spools",
    "reject_file",
    "split_cloudtrail",
    "split_event_xml",
    "split_json_lines",
    "split_w3c",
    "split_lines",
    "split_vpc_flow",
    "split_winevtlog",
]
