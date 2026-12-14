"""api: the web side of the SIEM. Phase 6.

Contract (docs/architecture.md, "API"; docs/build-plan.md, Phase 6): one `serve` process owns the
database; the JSON API and the pages only read (the inbox watcher is the one writer); listens on a
loopback address only, with Host, Origin, size and Content-Security-Policy guards on every request.
HTMX is served from `static/`, a local copy, never a CDN.

Status: built so far: 6.0 (settings, libraries, HTMX file), 6.1 `db.py` (`Database`: the one owner
of the connection; reads on their own cursor in a thread, 2 at once, a time limit; one writer),
6.2 `health.py` (`ingestion_health`: one row per log type, last 20 runs, no alerts),
6.3 `app.py` (`create_app`: the JSON API and the request guards),
6.4 `pages.py` + `templates/` (search, event and health pages; HTMX from `static/`),
6.5 `serve.py` (`serve`: the watcher and uvicorn in one program; `hunter-killer serve`).
6.6 closing check (`tests/test_phase6_closing.py`). Phase 6 built; reviewed, with Block P6-fix
(the pages' `reprocess` hint is shell-quoted).
This docstring is the module contract: change docs/architecture.md first, then here.
"""
