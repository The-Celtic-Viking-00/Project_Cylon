# Hunter-Killer SIEM

A lightweight, fully working SIEM for an AWS home lab, modeled on Google Security Operations:
logs are normalized into **UDM**, hunted with **UDM Search** and watched by **YARA-L 2.0** rules (a subset) that
raise alerts. No SOAR: it is for learning pentesting, blue team work, detection writing and threat hunting.

## Start a Claude Code session

Open this folder in VS Code, start Claude Code in the terminal, and run:

```
/cylon-start
```

This loads `memory.md` and briefs the three expert agents (`python-architect`, `secops-engineer`, `udm-yaral-expert`).

## Set up Python (first time)

```bash
python3 -m venv .venv            # make an isolated Python environment for this project
source .venv/bin/activate        # switch this terminal to use it
pip install -e ".[dev]"          # install the project plus test tools
pytest                           # run the tests
```

## Run it

```bash
hunter-killer serve              # watch data/inbox, serve the pages at http://127.0.0.1:8000/,
                                 # and receive syslog on 127.0.0.1:5514 (UDP and TCP)
hunter-killer listen             # or: only receive syslog (run `hunter-killer watch` beside it)
hunter-killer ingest             # or: read the inbox once
hunter-killer search 'principal.ip = "203.0.113.5"' --start 2026-12-10T00:00:00Z --end 2026-12-11T00:00:00Z
hunter-killer prune              # delete events older than HK_RETENTION_DAYS (serve does this daily)
hunter-killer backup             # write data/backups/hk-<time> (serve does this daily, after prune)
hunter-killer rules              # list the rules in rules/ (or a file's error, with line and column)
hunter-killer detect             # run every rule once over what is new (serve does this every minute)
hunter-killer detect --rule ssh_bruteforce_then_success --start 2026-12-09T00:00:00Z --end 2026-12-10T00:00:00Z
                                 # a retrohunt: one rule over a past range
hunter-killer alerts             # list alerts; `alerts close 3` closes alert 3
```

### GeoIP (optional, once a month)

The SIEM can add the country, city and network owner of public IP addresses from two free DB-IP Lite files. The
SIEM itself never goes online, so a separate script fetches them:

```bash
python scripts/get_geoip.py      # saves data/geoip/dbip-city-lite.mmdb and dbip-asn-lite.mmdb
```

It prints two lines (`HK_GEOIP_DB=...` and `HK_ASN_DB=...`): put them in `.env`. Run it again each month; it
replaces last month's files and `serve` reads the new ones by itself. The data is CC BY 4.0 (credit: "IP
Geolocation by DB-IP"), which the search page shows.

Drop log files into `data/inbox/<LOG_TYPE>/` (for example `data/inbox/NIX_SYSTEM/auth.log`). To send syslog, point a local rsyslog at the listener, for example
`*.* @@127.0.0.1:5514` (`@@` is TCP, `@` is UDP; TCP loses nothing in a burst).

## Where things are

- `memory.md`: the index of what to read (start here)
- `docs/`: architecture, roadmap, current focus, UDM subset, log sources
- `src/hunter_killer/`: the code, one folder per module
- `scripts/get_geoip.py`: downloads the GeoIP files (not part of the SIEM; the SIEM never goes online)
- `tests/`: tests and sample logs
