"""The one error family of the search module (Phase 4, Block 4.3).

Every way a query can be wrong (bad shape, unknown field, a value that doesn't fit) raises a
`SearchError`, so the command line (4.9) and the API (Phase 6) catch one type and print its message.
"""


class SearchError(ValueError):
    """A query that can't be run. `line` and `column` say where (0 when the place is unknown)."""

    def __init__(self, message: str, line: int = 0, column: int = 0) -> None:
        super().__init__(message)
        self.line = line
        self.column = column
