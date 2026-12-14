"""search: UDM Search text to safe, parameterized SQL.

Contract: search(con, query: str, start, end) -> SearchResult(events, capped, unreadable), with
events as `UdmEvent`s, newest first, `start <= event_timestamp < end`, at most HK_MAX_SEARCH_RESULTS
of them; `unreadable` lists matching stored rows this version can't read (P4-fix).
Grammar is defined in the "UDM Search grammar" section of docs/udm-subset.md.

Status: Phase 4 in progress. Built: `fields.py` (4.1, the field map), `grammar.lark` + `parse.py`
(4.2, the grammar), `check.py` + `errors.py` (4.3, the checked query),
`sql.py` (4.4 to 4.7, the SQL),
`run.py` (4.8, `search()`; `read_time` and `SearchResult.document()` shared with the API, 6.3).
This docstring is the module contract: change docs/architecture.md first, then here.
"""

from hunter_killer.search.errors import SearchError
from hunter_killer.search.run import (
    SearchResult,
    TimeRangeError,
    UnreadableRow,
    read_time,
    search,
)

__all__ = [
    "SearchError",
    "SearchResult",
    "TimeRangeError",
    "UnreadableRow",
    "read_time",
    "search",
]
