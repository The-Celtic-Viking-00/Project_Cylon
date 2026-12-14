"""Download this month's free DB-IP Lite GeoIP databases for the SIEM. Phase 8, Block 8.6.

Run it on the lab machine, from the project folder, about once a month:

    python scripts/get_geoip.py                    # into data/geoip/
    python scripts/get_geoip.py --dest /srv/geoip  # somewhere else
    python scripts/get_geoip.py --month 2026-11    # one month only, no fallback

What it does
------------
1. Downloads two files from DB-IP (https://db-ip.com/db/lite.php), free and with no account:
   `dbip-city-lite-YYYY-MM.mmdb.gz` (country, state, city) and `dbip-asn-lite-YYYY-MM.mmdb.gz`
   (the network that holds each address). If this month's file is not out yet (the server answers
   404, "not found"), it tries the month before.
2. Unzips each one and opens it with the SIEM's own reader (`open_database`), so a file that this
   script keeps is one the SIEM can read. It must also say it is DB-IP's city or ASN database.
3. Saves them as `dbip-city-lite.mmdb` and `dbip-asn-lite.mmdb`. The names never change, so the
   two settings never change: `serve` notices the new file by itself and reads it.
4. Prints the two lines to put in `.env`.

Why a separate script
---------------------
The SIEM itself never talks to the internet (build plan, Phase 8). Keeping the download here means
the program that reads hostile logs has no network code to abuse. Nothing in `src/hunter_killer`
imports this file.

Hardening, and what each step protects against
-----------------------------------------------
- HTTPS only, the certificate checked (Python's default), redirects only to HTTPS: nobody on the
  network can swap the file.
- A 60-second timeout per read: a stalled server can't hang the script forever.
- At most 256 MB downloaded and 512 MB unzipped, counted while reading: a huge file or a "zip bomb"
  (a tiny file that unzips to gigabytes) stops at the cap instead of filling the disk.
- Written to a temporary file in the same folder, checked, then renamed over the old file
  (`os.replace`, one step on the same disk): the SIEM sees the old file or the new one, never half
  of one. A file that fails leaves the old copy as it was.
- The server's own error text is never printed, only the HTTP status number: that text is not ours
  and could hold terminal control codes.

Licence: DB-IP Lite is CC BY 4.0. The search page shows the credit line "IP Geolocation by DB-IP"
by itself when a DB-IP database is open. Replacing last month's file also follows the licence's
rule to delete old copies.

Exit codes: 0 both files saved, 1 a file failed (its old copy kept), 2 bad usage.
"""

from __future__ import annotations

import argparse
import gzip
import os
import re
import sys
import tempfile
import urllib.error
import urllib.request
import zlib
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from http.client import HTTPMessage
from pathlib import Path
from typing import IO, Protocol, cast

from hunter_killer.enrich.geoip import MAX_DB_BYTES, GeoIpError, open_database

BASE_URL = "https://download.db-ip.com/free"
TIMEOUT = 60.0  # seconds a single read may wait
MAX_DOWNLOAD = 256 * 1024 * 1024  # the zipped file (DB-IP City Lite is about 60 MB zipped, 2026)
MAX_UNZIPPED = MAX_DB_BYTES  # the largest file the SIEM will read (512 MB)
CHUNK = 1024 * 1024  # read and write 1 MB at a time, so memory stays small
CREDIT = "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"

# YYYY-MM with a real month: 2026-01 to 2026-12.
_MONTH = re.compile(r"\A\d{4}-(0[1-9]|1[0-2])\Z")


@dataclass(frozen=True, slots=True)
class Kind:
    """One of the two databases: its saved name, the type it must say it is, its setting."""

    file: str
    type_prefix: str
    setting: str


KINDS: dict[str, Kind] = {
    "city": Kind("dbip-city-lite.mmdb", "DBIP-City", "HK_GEOIP_DB"),
    "asn": Kind("dbip-asn-lite.mmdb", "DBIP-ASN", "HK_ASN_DB"),
}


class DownloadError(Exception):
    """One file could not be downloaded or checked. The message says why."""


class Response(Protocol):
    """What an opener returns: bytes to read, and the address they finally came from."""

    def read(self, size: int = -1, /) -> bytes: ...

    def geturl(self) -> str: ...


# An opener takes an address and a timeout and returns an open response (a `with` block closes
# it). The real one is `default_opener()`; the tests pass a fake, so they never touch the network.
Opener = Callable[[str, float], AbstractContextManager[Response]]


class HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only when it goes to another HTTPS address."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError(f"redirected to an address that is not HTTPS ({code})")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_opener() -> Opener:
    """The real opener: urllib with HTTPS-only redirects and a plain User-Agent."""
    # build_opener puts our redirect handler in place of the standard one. Certificates are checked
    # by default (Python's default SSL context); nothing here turns that off.
    opener = urllib.request.build_opener(HttpsOnlyRedirect())
    opener.addheaders = [("User-Agent", "hunter-killer-geoip/1")]

    def open_url(url: str, timeout: float) -> AbstractContextManager[Response]:
        if not url.lower().startswith("https://"):
            raise urllib.error.URLError("the address is not HTTPS")
        # S310 warns about urlopen with file:// and other schemes: the line above allows HTTPS only.
        response = opener.open(url, timeout=timeout)  # noqa: S310
        return cast(AbstractContextManager[Response], response)

    return open_url


def url_for(kind: str, month: str) -> str:
    """The DB-IP address of one month's file, such as .../dbip-city-lite-2026-12.mmdb.gz."""
    return f"{BASE_URL}/dbip-{kind}-lite-{month}.mmdb.gz"


def months_to_try(month: str | None, now: datetime) -> list[str]:
    """The asked month alone, or this UTC month and then the one before it."""
    if month is not None:
        return [month]
    now = now.astimezone(UTC)
    before = (now.year, now.month - 1) if now.month > 1 else (now.year - 1, 12)
    return [f"{now.year:04d}-{now.month:02d}", f"{before[0]:04d}-{before[1]:02d}"]


def fetch(kind: str, url: str, dest: Path, opener: Opener) -> tuple[Path, str, str]:
    """Download `url`, unzip, check and save it as `kind`'s file in `dest`.

    Returns (saved path, the month in the address, the file's database_type). Raises
    `DownloadError` (or `urllib.error.HTTPError`, so the caller can see a 404) and leaves no
    temporary file and the old copy untouched.
    """
    if not url.lower().startswith("https://"):
        raise DownloadError(f"{url} is not HTTPS")
    spec = KINDS[kind]
    final = dest / spec.file
    zipped = _temp(dest, ".gz")
    unzipped = _temp(dest, ".mmdb")
    try:
        _download(url, zipped, opener)
        _unzip(zipped, unzipped)
        database_type = _check(unzipped, spec)
        os.chmod(unzipped, 0o644)  # public data: readable like the SIEM's other files
        os.replace(unzipped, final)  # one step: the old file or the new one, never half
    finally:
        for leftover in (zipped, unzipped):
            leftover.unlink(missing_ok=True)
    month = url.rsplit("-lite-", 1)[-1].removesuffix(".mmdb.gz")
    return final, month, database_type


def _temp(dest: Path, suffix: str) -> Path:
    # mkstemp makes a new file only this user can read, with a name nobody can guess.
    handle, name = tempfile.mkstemp(prefix=".tmp-geoip-", suffix=suffix, dir=dest)
    os.close(handle)
    return Path(name)


def _download(url: str, path: Path, opener: Opener) -> None:
    try:
        with opener(url, TIMEOUT) as response, path.open("wb") as out:
            final_url = response.geturl()
            if not final_url.lower().startswith("https://"):
                raise DownloadError(f"{url} was answered from an address that is not HTTPS")
            total = 0
            while chunk := response.read(CHUNK):
                total += len(chunk)
                if total > MAX_DOWNLOAD:
                    raise DownloadError(f"{url} is larger than {MAX_DOWNLOAD:,} bytes")
                out.write(chunk)
    except urllib.error.HTTPError:
        raise  # main() looks at the status number (404 means "try last month")
    except urllib.error.URLError as exc:
        raise DownloadError(f"can't download {url}: {_problem(exc.reason)}") from None
    except OSError as exc:  # timeouts, resets and other connection problems
        raise DownloadError(f"can't download {url}: {_problem(exc)}") from None


def _problem(reason: object) -> str:
    """What went wrong, for the error line: the error's kind and its words, made safe to print.

    The words can come from a proxy or the network ("Tunnel connection failed: 403 Forbidden"), so
    they are cleaned like any outside text.
    """
    if isinstance(reason, str):
        return _safe(reason)
    words = _safe(str(reason))
    return f"{type(reason).__name__}: {words}" if words else type(reason).__name__


def _unzip(zipped: Path, unzipped: Path) -> None:
    total = 0
    try:
        with gzip.open(zipped, "rb") as source, unzipped.open("wb") as out:
            # read() with a size never unzips more than that many bytes at once, so a zip bomb
            # is caught after at most one chunk past the cap.
            while chunk := source.read(CHUNK):
                total += len(chunk)
                if total > MAX_UNZIPPED:
                    raise DownloadError(f"the unzipped file is larger than {MAX_UNZIPPED:,} bytes")
                out.write(chunk)
    except (gzip.BadGzipFile, EOFError, zlib.error):
        raise DownloadError("the download is not a whole gzip file") from None
    if total == 0:
        raise DownloadError("the download is not a whole gzip file (it unzips to nothing)")


def _check(path: Path, spec: Kind) -> str:
    try:
        reader = open_database(path, MAX_UNZIPPED)
    except GeoIpError:
        raise DownloadError("the unzipped file is not a valid .mmdb database") from None
    try:
        database_type = reader.metadata().database_type
    finally:
        reader.close()
    if not isinstance(database_type, str) or not database_type.startswith(spec.type_prefix):
        shown = database_type if isinstance(database_type, str) else type(database_type).__name__
        raise DownloadError(
            f"its database_type is {_safe(shown)!r}, not DB-IP's ({spec.type_prefix}...)"
        )
    return database_type


def _safe(text: str) -> str:
    """Text from a downloaded file, cut short, with only plain printable characters kept."""
    return "".join(c if c.isprintable() and c.isascii() else "?" for c in text[:80])


def get_one(kind: str, months: list[str], dest: Path, opener: Opener) -> tuple[Path, str, str]:
    """Try each month in turn. Only "not found" (404) moves on to the next month."""
    for index, month in enumerate(months):
        url = url_for(kind, month)
        try:
            return fetch(kind, url, dest, opener)
        except urllib.error.HTTPError as exc:
            if exc.code == 404 and index + 1 < len(months):
                continue
            # Only the number: the server's own words are not ours to print.
            raise DownloadError(f"can't download {url}: HTTP {exc.code}") from None
    raise DownloadError("no month to try")  # pragma: no cover - months is never empty


def _month(text: str) -> str:
    if not _MONTH.match(text):
        raise argparse.ArgumentTypeError(f"{text!r} is not a month like 2026-12")
    return text


def parser() -> argparse.ArgumentParser:
    """The command line: --dest and --month."""
    found = argparse.ArgumentParser(
        prog="get_geoip.py",
        description="Download this month's free DB-IP Lite GeoIP databases (city and ASN).",
    )
    found.add_argument(
        "--dest",
        type=Path,
        default=Path("data/geoip"),
        help="folder to save them in (default: data/geoip)",
    )
    found.add_argument(
        "--month",
        type=_month,
        default=None,
        help="one month only, like 2026-11 (default: this month, else last month)",
    )
    return found


def main(
    argv: Sequence[str] | None = None,
    *,
    opener: Opener | None = None,
    now: datetime | None = None,
    out: IO[str] | None = None,
    err: IO[str] | None = None,
) -> int:
    """Download both files and print the settings. Returns the exit code (0, 1 or 2)."""
    out = out or sys.stdout
    err = err or sys.stderr
    args = parser().parse_args(argv)  # bad usage: argparse prints it and exits with code 2
    dest: Path = args.dest
    try:
        dest.mkdir(parents=True, exist_ok=True)
    except (FileExistsError, NotADirectoryError):
        print(f"error: {dest} is not a folder", file=err)
        return 2
    except OSError as exc:
        print(f"error: can't make {dest}: {exc.strerror or type(exc).__name__}", file=err)
        return 2
    opener = opener or default_opener()
    months = months_to_try(args.month, now or datetime.now(UTC))
    failed = False
    for kind, spec in KINDS.items():
        try:
            path, month, database_type = get_one(kind, months, dest, opener)
        except DownloadError as exc:
            failed = True
            kept = " (old copy kept)" if (dest / spec.file).exists() else ""
            print(f"error: {kind}: {exc}{kept}", file=err)
            continue
        print(f"{kind}: saved {path} ({month}, {database_type})", file=out)
    settings = [
        f"{spec.setting}={(dest / spec.file).resolve()}"
        for spec in KINDS.values()
        if (dest / spec.file).is_file()
    ]
    if settings:
        print("\nPut these lines in your .env file (or set them in the environment):", file=out)
        for line in settings:
            print(line, file=out)
        print(f"\nCredit, shown on the search page by itself: {CREDIT}", file=out)
        print("Run this again each month for fresh data; it replaces last month's files.", file=out)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
