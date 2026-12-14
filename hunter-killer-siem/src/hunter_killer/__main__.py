"""`python -m hunter_killer` runs the command line.

Python runs this file when a package is started with -m. SystemExit hands main()'s number back to
the shell as the exit code.
"""

from hunter_killer.cli import main

raise SystemExit(main())
