"""Phase 13.3: run every Windows event DC01 and WS01 sent since the GPO run through Cylon's own parser.

Run on CYLON01 with Cylon's venv:
    /opt/cylon/venv/bin/python check_gpo_events.py SINCE OUTDIR
SINCE is an archive stamp such as 20261214T0022. Reads /var/lib/cylon/archive/WINEVTLOG/*win-<stamp>-<ip>.xml.gz
for 10.0.2.10 (DC01) and 10.0.2.20 (WS01), splits and parses each event exactly as the pipeline does, and writes:
  OUTDIR/summary.json   per host and per "<channel short> <event id>": parsed, error, generic, event types
  OUTDIR/failures.jsonl at most 2 raw lines per (channel, id) that failed or went GENERIC_EVENT, with the reason
It reads only; it writes nothing to Cylon.
"""
import collections, gzip, json, re, sys
from datetime import UTC, datetime
from pathlib import Path

from hunter_killer.ingest.eventxml import split_winevtlog
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.winevtlog import parse_winevtlog

ARCHIVE = Path("/var/lib/cylon/archive/WINEVTLOG")
HOSTS = {"10.0.2.10": "DC01", "10.0.2.20": "WS01"}
NAME = re.compile(r"win-(\d{8}T\d{4})-([\d.]+)\.xml")
SHORT = {"Security": "Security", "Microsoft-Windows-Sysmon/Operational": "Sysmon",
         "Microsoft-Windows-PowerShell/Operational": "PowerShell", "Windows PowerShell": "WinPowerShell"}


def main() -> None:
    since, outdir = sys.argv[1], Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    counts = collections.defaultdict(collections.Counter)
    bad = collections.defaultdict(list)
    nfiles = 0
    for p in sorted(ARCHIVE.iterdir()):
        m = NAME.search(p.name)
        if not m or m.group(1) < since or m.group(2) not in HOSTS:
            continue
        nfiles += 1
        host = HOSTS[m.group(2)]
        with (gzip.open if p.name.endswith(".gz") else open)(p, "rt", encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                line = line.rstrip("\n")
                if not line.startswith("<Event"):
                    continue
                m_id = re.search(r"<EventID[^>]*>(\d+)</EventID>", line)
                m_ch = re.search(r"<Channel>([^<]+)</Channel>", line)
                if not m_id or not m_ch:
                    continue
                kind = f"{SHORT.get(m_ch.group(1), m_ch.group(1))} {m_id.group(1)}"
                c = counts[f"{host} | {kind}"]
                c["total"] += 1
                split = split_winevtlog(line.encode(), source_file=p.name, received_at=now, max_record_bytes=1_000_000)
                if split.errors or len(split.records) != 1:
                    c["error"] += 1
                    if len(bad[kind]) < 2:
                        bad[kind].append({"kind": kind, "host": host, "file": p.name, "line_no": n, "outcome": "split error", "reason": repr(split.errors)[:400], "line": line})
                    continue
                try:
                    evs = parse_winevtlog(split.records[0], tz=UTC)
                except ParseError as e:
                    c["error"] += 1
                    if len(bad[kind]) < 2:
                        bad[kind].append({"kind": kind, "host": host, "file": p.name, "line_no": n, "outcome": "error", "reason": str(e)[:400], "line": line})
                    continue
                except Exception as e:
                    c["crash"] += 1
                    if len(bad[kind]) < 2:
                        bad[kind].append({"kind": kind, "host": host, "file": p.name, "line_no": n, "outcome": "crash", "reason": repr(e)[:400], "line": line})
                    continue
                for ev in evs:
                    md = json.loads(ev.model_dump_json())["metadata"]
                    et = md["event_type"]
                    c["type " + et] += 1
                    if et == "GENERIC_EVENT" and len(bad[kind]) < 2:
                        bad[kind].append({"kind": kind, "host": host, "file": p.name, "line_no": n, "outcome": "GENERIC_EVENT", "reason": f"product_event_type={md.get('product_event_type')!r}", "line": line})
    summary = {"files": nfiles, "since": since, "counts": {k: dict(v) for k, v in sorted(counts.items())}}
    (outdir / "summary.json").write_text(json.dumps(summary, indent=1))
    with open(outdir / "failures.jsonl", "w") as fh:
        for v in bad.values():
            for s in v:
                fh.write(json.dumps(s) + "\n")
    print(json.dumps(summary))
    print("failure kinds:", sorted(bad))


if __name__ == "__main__":
    main()
