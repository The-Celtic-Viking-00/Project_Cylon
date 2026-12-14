"""Run the real Zeek and Velociraptor syslog lines through Cylon's own NIX_SYSTEM parser.

Run on CYLON01 with Cylon's venv: /opt/cylon/venv/bin/python check_real_lines.py SINCE OUTDIR
SINCE is a listener archive stamp such as 20261213T2216. It reads the archived listener files
from that minute on (the raw lines exactly as Cylon received them), keeps the lines whose
program is zeek-<log> or velociraptor-rows, parses each with parse_nix_system, and writes:
  OUTDIR/summary.json      counts per Zeek log and per Velociraptor artifact: parsed, error, generic
  OUTDIR/samples.jsonl     up to 5 raw lines of each kind that parsed
  OUTDIR/failures.jsonl    every line that failed or went GENERIC_EVENT, with the error
  OUTDIR/community.json    a Zeek conn line and the Suricata record with the same community_id
It reads only; it writes nothing to Cylon.
"""

import collections
import gzip
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

from hunter_killer.ingest.raw import RawLog
from hunter_killer.parsers.errors import ParseError
from hunter_killer.parsers.nix_system import parse_nix_system, read_header

ARCHIVE = Path("/var/lib/cylon/archive/NIX_SYSTEM")
GOOD_ARTIFACTS = {
    "Windows.System.Pslist",
    "Windows.Network.NetstatEnriched",
    "Linux.Sys.Pslist",
    "Linux.Network.Netstat",
}


def files_since(stamp: str) -> list[Path]:
    out = []
    for p in ARCHIVE.glob("*listener-*.log.gz"):
        s = p.name.split("listener-", 1)[1][:13]  # 20261213T2216
        if s >= stamp:
            out.append(p)
    return sorted(out, key=lambda p: p.name.split("listener-", 1)[1])


def main() -> None:
    since, outdir = sys.argv[1], Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    counts: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    samples: dict[str, list] = collections.defaultdict(list)
    failures = []
    zeek_cids: dict[str, str] = {}
    suri_cids: dict[str, str] = {}
    for f in files_since(since):
        with gzip.open(f, "rt", encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                line = line.rstrip("\n")
                if not line:
                    continue
                try:
                    h = read_header(line, received_at=now, tz=UTC)
                except Exception:
                    continue
                prog = h.program or ""
                msg = h.message.lstrip(" ")
                if prog.startswith("suricata") and '"community_id"' in msg:
                    try:
                        cid = json.loads(msg).get("community_id")
                        if cid and cid not in suri_cids:
                            suri_cids[cid] = line
                    except Exception:
                        pass
                    continue
                if prog.startswith("zeek"):
                    kind = prog
                elif prog == "velociraptor-rows":
                    try:
                        art = str(json.loads(msg).get("Artifact"))
                    except Exception:
                        art = "(not JSON)"
                    base = art.split("/")[0]
                    kind = "velociraptor-rows " + (art if base in GOOD_ARTIFACTS else "(first run, Artifact = a column value)")
                else:
                    continue
                raw = RawLog(
                    text=line, log_type="NIX_SYSTEM", source_file=f.name, record_index=n,
                    occurrence=1, received_at=now,
                )
                try:
                    ev = parse_nix_system(raw, tz=UTC)[0]
                except ParseError as e:
                    counts[kind]["error"] += 1
                    failures.append({"kind": kind, "file": f.name, "line_no": n, "outcome": "error", "error": str(e), "line": line})
                    continue
                except Exception as e:  # a crash is worse than a ParseError: report it as such
                    counts[kind]["crash"] += 1
                    failures.append({"kind": kind, "file": f.name, "line_no": n, "outcome": "crash", "error": repr(e), "line": line})
                    continue
                d = json.loads(ev.model_dump_json()) if hasattr(ev, "model_dump_json") else ev
                md = d["metadata"]
                et = md["event_type"]
                counts[kind]["parsed"] += 1
                counts[kind]["event_type " + et] += 1
                if et == "GENERIC_EVENT":
                    counts[kind]["generic"] += 1
                    if "first run" not in kind:
                        failures.append({"kind": kind, "file": f.name, "line_no": n, "outcome": "GENERIC_EVENT", "error": None, "product_event_type": md.get("product_event_type"), "line": line})
                elif len(samples[kind]) < 5:
                    samples[kind].append({"kind": kind, "event_type": et, "line": line, "udm": d})
                if prog == "zeek-conn":
                    cid = (d.get("network") or {}).get("community_id")
                    if cid and cid not in zeek_cids:
                        zeek_cids[cid] = line
    shared = [c for c in zeek_cids if c in suri_cids]
    comm = {"zeek_conn_with_cid": len(zeek_cids), "suricata_with_cid": len(suri_cids), "shared": len(shared)}
    if shared:
        comm["example"] = {"community_id": shared[0], "zeek": zeek_cids[shared[0]], "suricata": suri_cids[shared[0]]}
    (outdir / "summary.json").write_text(json.dumps({k: dict(v) for k, v in sorted(counts.items())}, indent=1))
    with open(outdir / "samples.jsonl", "w") as fh:
        for v in samples.values():
            for s in v:
                fh.write(json.dumps(s) + "\n")
    with open(outdir / "failures.jsonl", "w") as fh:
        for s in failures:
            fh.write(json.dumps(s) + "\n")
    (outdir / "community.json").write_text(json.dumps(comm, indent=1))
    print(json.dumps({k: dict(v) for k, v in sorted(counts.items())}, indent=0))
    print(json.dumps({k: v for k, v in comm.items() if k != "example"}), "failures", len(failures))


if __name__ == "__main__":
    main()
