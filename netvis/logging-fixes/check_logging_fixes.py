"""Run the new Windows events and the new auditd lines through Cylon's own parsers.

Run on CYLON01 with Cylon's venv:
    /opt/cylon/venv/bin/python check_logging_fixes.py SINCE OUTDIR
SINCE is an archive stamp such as 20261213T2318. It reads the archived files from that minute on,
exactly as Cylon received them:
  WINEVTLOG  (win-<stamp>-<ip>.xml.gz): Security 4625, 4720-4767 and 5140/5145, and Sysmon event 10
  NIX_SYSTEM (listener-<stamp>-1.log.gz): auditd lines (program audispd/audisp-syslog) from
             SIEM01 (ip-10-0-2-50) and CYLON01 (ip-10-0-2-60)
It parses each with parse_winevtlog or parse_nix_system and writes:
  OUTDIR/summary.json    per kind: parsed, error, generic, and the event types
  OUTDIR/samples.jsonl   2 raw lines of each kind that parsed to a real event type
  OUTDIR/failures.jsonl  every line that failed or went GENERIC_EVENT, with the reason
  OUTDIR/audit_rate.json auditd records per minute per host
It reads only; it writes nothing to Cylon.
"""

import collections
import gzip
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

from hunter_killer.ingest.raw import RawLog
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.nix_system import parse_nix_system, read_header
from hunter_killer.ingest.eventxml import split_winevtlog
from hunter_killer.parsers.winevtlog import parse_winevtlog

ARCHIVE = Path("/var/lib/cylon/archive")
SEC_IDS = {4625, 5140, 5145} | set(range(4720, 4768))
NEW_AUDIT_HOSTS = {"ip-10-0-2-50": "SIEM01", "ip-10-0-2-60": "CYLON01"}
STAMP = re.compile(r"(?:win|listener)-(\d{8}T\d{4})")


def files(sub: str, since: str) -> list[Path]:
    out = []
    for p in (ARCHIVE / sub).iterdir():
        m = STAMP.search(p.name)
        if m and m.group(1) >= since:
            out.append(p)
    return sorted(out, key=lambda p: STAMP.search(p.name).group(1))


def lines(p: Path):
    op = gzip.open if p.name.endswith(".gz") else open
    with op(p, "rt", encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            if line:
                yield n, line


def main() -> None:
    since, outdir = sys.argv[1], Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    counts: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    samples: dict[str, list] = collections.defaultdict(list)
    failures = []
    rate: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)

    def check(kind, line, p, n, log_type, parse):
        if log_type == "WINEVTLOG":
            # As the pipeline does: the XML line goes through the WINEVTLOG splitter first, which
            # turns the event XML into the JSON record the parser reads.
            split = split_winevtlog(line.encode(), source_file=p.name, received_at=now, max_record_bytes=1_000_000)
            if split.errors or len(split.records) != 1:
                counts[kind]["error"] += 1
                failures.append({"kind": kind, "file": p.name, "line_no": n, "outcome": "split error",
                                 "reason": repr(split.errors)[:500], "line": line})
                return
            raw = split.records[0]
        else:
            raw = RawLog(text=line, log_type=log_type, source_file=p.name, record_index=n, occurrence=1, received_at=now)
        try:
            evs = parse(raw, tz=UTC)
        except ParseError as e:
            counts[kind]["error"] += 1
            failures.append({"kind": kind, "file": p.name, "line_no": n, "outcome": "error", "reason": str(e), "line": line})
            return
        except Exception as e:  # a crash is worse than a ParseError: report it as such
            counts[kind]["crash"] += 1
            failures.append({"kind": kind, "file": p.name, "line_no": n, "outcome": "crash", "reason": repr(e), "line": line})
            return
        for ev in evs:
            d = json.loads(ev.model_dump_json())
            md = d["metadata"]
            et = md["event_type"]
            counts[kind]["parsed"] += 1
            counts[kind]["event_type " + et] += 1
            if et == "GENERIC_EVENT":
                counts[kind]["generic"] += 1
                failures.append({"kind": kind, "file": p.name, "line_no": n, "outcome": "GENERIC_EVENT",
                                 "reason": f"product_event_type={md.get('product_event_type')!r}", "line": line})
            elif len(samples[kind]) < 2:
                samples[kind].append({"kind": kind, "event_type": et, "line": line, "udm": d})

    for p in files("WINEVTLOG", since):
        for n, line in lines(p):
            if not line.startswith("<Event"):
                continue
            m_id = re.search(r"<EventID[^>]*>(\d+)</EventID>", line)
            m_ch = re.search(r"<Channel>([^<]+)</Channel>", line)
            if not m_id or not m_ch:
                continue
            eid, ch = int(m_id.group(1)), m_ch.group(1)
            if ch == "Security" and eid in SEC_IDS:
                kind = f"Security {eid}"
            elif ch == "Microsoft-Windows-Sysmon/Operational" and eid == 10:
                kind = "Sysmon 10"
            else:
                continue
            check(kind, line, p, n, "WINEVTLOG", parse_winevtlog)

    for p in files("NIX_SYSTEM", since):
        for n, line in lines(p):
            try:
                h = read_header(line, received_at=now, tz=UTC)
            except Exception:
                continue
            host = NEW_AUDIT_HOSTS.get(h.host or "")
            prog = h.program or ""
            if not host or not (prog.startswith("audisp") or prog.startswith("audit")):
                continue
            stamp = STAMP.search(p.name).group(1)
            rate[host][stamp] += 1
            check(f"auditd {host}", line, p, n, "NIX_SYSTEM", parse_nix_system)

    summary = {k: dict(v) for k, v in sorted(counts.items())}
    (outdir / "summary.json").write_text(json.dumps(summary, indent=1))
    with open(outdir / "samples.jsonl", "w") as fh:
        for v in samples.values():
            for s in v:
                fh.write(json.dumps(s) + "\n")
    with open(outdir / "failures.jsonl", "w") as fh:
        for s in failures:
            fh.write(json.dumps(s) + "\n")
    (outdir / "audit_rate.json").write_text(json.dumps({h: dict(sorted(c.items())) for h, c in rate.items()}, indent=1))
    print(json.dumps(summary, indent=0))
    print("audit per minute:", json.dumps({h: dict(sorted(c.items())) for h, c in rate.items()}))
    print("failures", len(failures))


if __name__ == "__main__":
    main()
