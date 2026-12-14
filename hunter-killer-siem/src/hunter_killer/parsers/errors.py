"""`ParseError`: what a parser raises when one record can't be read.

The runner (Block 9) catches it and stores a `parse_errors` row; the rest of the file goes on.

- It is a plain `Exception`, **not** a `ValueError`. A parser bug that raises `ValueError` (or
  anything else) must never be mistaken for "this record is unreadable": a bug should be seen.
- The reason must be text with something in it: `parse_errors.reason` is a required column, so an
  empty reason would fail later, at the save, instead of here where the mistake is.
- The reason is cut to its first 1,024 characters (Don, 2026-12-08). A parser may quote the bad
  value, and hostile input can be megabytes long.
"""

REASON_CHARS = 1024  # the same limit as a parse error's raw_excerpt


class ParseError(Exception):
    """This record can't be parsed. `reason` says why, in plain words."""

    def __init__(self, reason: str) -> None:
        # `isinstance(x, str)` asks "is x text?". Checked first: .strip() below needs text.
        if not isinstance(reason, str):
            raise TypeError(f"reason must be text, got {type(reason).__name__}")
        if not reason.strip():
            raise ValueError("a ParseError needs a reason")
        self.reason = reason[:REASON_CHARS]
        # Exception's own __init__ sets the message, so str(error) gives the reason.
        super().__init__(self.reason)
