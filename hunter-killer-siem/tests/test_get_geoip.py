"""Tests for `scripts/get_geoip.py`, the DB-IP Lite download helper (Block 8.6).

The script is not part of the `hunter_killer` package, so it is loaded from its path. The network is
never used: every test hands `main` a fake `opener` that answers from a dictionary, and the
databases it "downloads" are the hand-written test files from `geoip_test_db.py`.
"""

from __future__ import annotations

import gzip
import importlib.util
import io
import os
import stat
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime
from email.message import Message
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from geoip_test_db import write_asn, write_city

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "get_geoip.py"
BASE = "https://download.db-ip.com/free"
NOW = datetime(2026, 12, 12, 13, 0, tzinfo=UTC)


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("get_geoip", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # A dataclass looks its module up in sys.modules while it is built, so register it first.
    sys.modules["get_geoip"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def gg() -> ModuleType:
    return _load()


class FakeResponse(io.BytesIO):
    """What the opener returns: readable bytes plus the address they finally came from."""

    def __init__(self, data: bytes, url: str) -> None:
        super().__init__(data)
        self._url = url
        self.sizes: list[int] = []  # how much each read() asked for

    def read(self, size: int | None = -1, /) -> bytes:
        self.sizes.append(-1 if size is None else size)
        return super().read(size)

    def geturl(self) -> str:
        return self._url


def _http_error(url: str, code: int, reason: str = "Not Found") -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, code, reason, Message(), None)


class FakeNet:
    """An opener that answers from `answers`: bytes, an HTTP code, an exception, or a response."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.calls: list[tuple[str, float]] = []

    def __call__(self, url: str, timeout: float) -> FakeResponse:
        self.calls.append((url, timeout))
        answer = self.answers.get(url, 404)
        if isinstance(answer, int):
            raise _http_error(url, answer)
        if isinstance(answer, BaseException):
            raise answer
        if isinstance(answer, FakeResponse):
            return answer
        return FakeResponse(answer, url)

    @property
    def urls(self) -> list[str]:
        return [url for url, _ in self.calls]


def _url(kind: str, month: str) -> str:
    return f"{BASE}/dbip-{kind}-lite-{month}.mmdb.gz"


@pytest.fixture
def city_raw(tmp_path: Path) -> bytes:
    return write_city(tmp_path / "src-city.mmdb").read_bytes()


@pytest.fixture
def asn_raw(tmp_path: Path) -> bytes:
    return write_asn(tmp_path / "src-asn.mmdb").read_bytes()


def _run(
    gg: ModuleType, net: FakeNet, argv: list[str], now: datetime = NOW
) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = gg.main(argv, opener=net, now=now, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def _leftovers(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir() if p.name.startswith(".tmp"))


# ---- addresses and months ----


def test_url_for_names_the_db_ip_lite_file(gg: ModuleType) -> None:
    assert gg.url_for("city", "2026-12") == _url("city", "2026-12")
    assert gg.url_for("asn", "2026-01") == _url("asn", "2026-01")


@pytest.mark.parametrize(
    ("now", "expected"),
    [
        (datetime(2026, 12, 12, tzinfo=UTC), ["2026-12", "2026-11"]),
        (datetime(2027, 1, 1, tzinfo=UTC), ["2027-01", "2026-12"]),
        (datetime(2026, 10, 31, 23, 59, tzinfo=UTC), ["2026-10", "2026-09"]),
    ],
)
def test_months_to_try_this_month_then_the_one_before(
    gg: ModuleType, now: datetime, expected: list[str]
) -> None:
    assert gg.months_to_try(None, now) == expected


def test_months_to_try_an_asked_month_only(gg: ModuleType) -> None:
    assert gg.months_to_try("2026-05", NOW) == ["2026-05"]


def test_months_use_utc_not_the_clock_offset(gg: ModuleType) -> None:
    # 2027-01-01 00:30 at UTC+05:00 is still 2026-12-31 in UTC.
    from datetime import timedelta, timezone

    local = datetime(2027, 1, 1, 0, 30, tzinfo=timezone(timedelta(hours=5)))
    assert gg.months_to_try(None, local) == ["2026-12", "2026-11"]


@pytest.mark.parametrize(
    "month", ["2026-13", "2026-00", "2026-1", "26-01", "2026/01", "x", "", "2026-123", "2026-12\n"]
)
def test_a_bad_month_is_a_usage_error(gg: ModuleType, month: str, tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as stop:
        _run(gg, FakeNet({}), ["--dest", str(tmp_path), "--month", month])
    assert stop.value.code == 2


# ---- the good path ----


def test_both_files_downloaded_checked_and_named(
    gg: ModuleType, tmp_path: Path, city_raw: bytes, asn_raw: bytes
) -> None:
    dest = tmp_path / "geoip"
    net = FakeNet(
        {
            _url("city", "2026-12"): gzip.compress(city_raw),
            _url("asn", "2026-12"): gzip.compress(asn_raw),
        }
    )
    code, out, err = _run(gg, net, ["--dest", str(dest)])
    assert (code, err) == (0, "")
    assert net.urls == [_url("city", "2026-12"), _url("asn", "2026-12")]
    assert all(timeout == gg.TIMEOUT for _, timeout in net.calls)
    city, asn = dest / "dbip-city-lite.mmdb", dest / "dbip-asn-lite.mmdb"
    assert city.read_bytes() == city_raw
    assert asn.read_bytes() == asn_raw
    assert f"HK_GEOIP_DB={city.resolve()}\n" in out
    assert f"HK_ASN_DB={asn.resolve()}\n" in out
    assert "IP Geolocation by DB-IP" in out
    assert "2026-12" in out and "DBIP-City-Lite" in out
    assert _leftovers(dest) == []
    # Public data, readable like any other file the SIEM reads.
    assert stat.S_IMODE(city.stat().st_mode) == 0o644


def test_the_settings_the_script_prints_work_in_the_siem(
    gg: ModuleType, tmp_path: Path, city_raw: bytes, asn_raw: bytes
) -> None:
    from ipaddress import ip_address

    from hunter_killer.enrich.context import DBIP, credits_for
    from hunter_killer.enrich.geoip import GeoIp, open_database

    net = FakeNet(
        {
            _url("city", "2026-12"): gzip.compress(city_raw),
            _url("asn", "2026-12"): gzip.compress(asn_raw),
        }
    )
    _, out, _ = _run(gg, net, ["--dest", str(tmp_path)])
    lines = dict(line.split("=", 1) for line in out.splitlines() if line.startswith("HK_"))
    geo = GeoIp(open_database(Path(lines["HK_GEOIP_DB"])), open_database(Path(lines["HK_ASN_DB"])))
    found = geo.lookup(ip_address("203.0.113.7"))
    assert found is not None and found.location is not None and found.network is not None
    assert found.location.city == "Brisbane"
    assert found.network.asn == "64500"
    assert credits_for(geo.database_types) == (DBIP,)


def test_a_new_month_replaces_last_months_file(
    gg: ModuleType, tmp_path: Path, city_raw: bytes, asn_raw: bytes
) -> None:
    (tmp_path / "dbip-city-lite.mmdb").write_bytes(b"last month")
    (tmp_path / "dbip-asn-lite.mmdb").write_bytes(b"last month")
    net = FakeNet(
        {
            _url("city", "2026-12"): gzip.compress(city_raw),
            _url("asn", "2026-12"): gzip.compress(asn_raw),
        }
    )
    code, _, _ = _run(gg, net, ["--dest", str(tmp_path)])
    assert code == 0
    assert (tmp_path / "dbip-city-lite.mmdb").read_bytes() == city_raw
    assert (tmp_path / "dbip-asn-lite.mmdb").read_bytes() == asn_raw
    assert _leftovers(tmp_path) == []


def test_the_old_file_is_replaced_not_written_over(
    gg: ModuleType, tmp_path: Path, city_raw: bytes, asn_raw: bytes
) -> None:
    # A rename puts a new file in place; writing into the old one would change it under a
    # reader that has it open. A second name (hard link) for the old file shows which happened.
    old = tmp_path / "dbip-city-lite.mmdb"
    old.write_bytes(b"last month")
    os.link(old, tmp_path / "still-last-month")
    net = FakeNet(
        {
            _url("city", "2026-12"): gzip.compress(city_raw),
            _url("asn", "2026-12"): gzip.compress(asn_raw),
        }
    )
    assert _run(gg, net, ["--dest", str(tmp_path)])[0] == 0
    assert (tmp_path / "still-last-month").read_bytes() == b"last month"
    assert old.read_bytes() == city_raw


def test_the_download_is_read_a_chunk_at_a_time(
    gg: ModuleType, tmp_path: Path, city_raw: bytes
) -> None:
    url = _url("city", "2026-12")
    response = FakeResponse(gzip.compress(city_raw), url)
    gg.fetch("city", url, tmp_path, FakeNet({url: response}))
    assert response.sizes and all(size == gg.CHUNK for size in response.sizes)


def test_the_folder_is_made_when_missing(
    gg: ModuleType, tmp_path: Path, city_raw: bytes, asn_raw: bytes
) -> None:
    dest = tmp_path / "a" / "b"
    net = FakeNet(
        {
            _url("city", "2026-12"): gzip.compress(city_raw),
            _url("asn", "2026-12"): gzip.compress(asn_raw),
        }
    )
    assert _run(gg, net, ["--dest", str(dest)])[0] == 0
    assert (dest / "dbip-city-lite.mmdb").is_file()


def test_this_month_not_out_yet_uses_last_month(
    gg: ModuleType, tmp_path: Path, city_raw: bytes, asn_raw: bytes
) -> None:
    net = FakeNet(
        {
            _url("city", "2026-11"): gzip.compress(city_raw),
            _url("asn", "2026-11"): gzip.compress(asn_raw),
        }
    )
    code, out, err = _run(gg, net, ["--dest", str(tmp_path)])
    assert (code, err) == (0, "")
    assert net.urls == [
        _url("city", "2026-12"),
        _url("city", "2026-11"),
        _url("asn", "2026-12"),
        _url("asn", "2026-11"),
    ]
    assert "2026-11" in out


def test_an_asked_month_is_the_only_one_tried(
    gg: ModuleType, tmp_path: Path, city_raw: bytes, asn_raw: bytes
) -> None:
    net = FakeNet(
        {
            _url("city", "2026-05"): gzip.compress(city_raw),
            _url("asn", "2026-05"): gzip.compress(asn_raw),
        }
    )
    assert _run(gg, net, ["--dest", str(tmp_path), "--month", "2026-05"])[0] == 0
    assert net.urls == [_url("city", "2026-05"), _url("asn", "2026-05")]


# ---- failures: exit 1, the old file kept, the other file still fetched ----


def test_an_asked_month_that_is_missing_does_not_fall_back(gg: ModuleType, tmp_path: Path) -> None:
    net = FakeNet({})
    code, out, err = _run(gg, net, ["--dest", str(tmp_path), "--month", "2026-05"])
    assert code == 1
    assert net.urls == [_url("city", "2026-05"), _url("asn", "2026-05")]
    assert "HTTP 404" in err and _url("city", "2026-05") in err
    assert "HK_" not in out


def test_both_months_missing_fails(gg: ModuleType, tmp_path: Path, asn_raw: bytes) -> None:
    net = FakeNet({_url("asn", "2026-12"): gzip.compress(asn_raw)})
    code, out, err = _run(gg, net, ["--dest", str(tmp_path)])
    assert code == 1
    assert _url("city", "2026-11") in err
    # The ASN file still came down, and its setting is printed; the city one is not.
    assert "HK_ASN_DB=" in out and "HK_GEOIP_DB=" not in out


def test_a_server_error_does_not_fall_back(gg: ModuleType, tmp_path: Path) -> None:
    net = FakeNet({_url("city", "2026-12"): 500, _url("asn", "2026-12"): 503})
    code, _, err = _run(gg, net, ["--dest", str(tmp_path)])
    assert code == 1
    assert net.urls == [_url("city", "2026-12"), _url("asn", "2026-12")]
    assert "HTTP 500" in err and "HTTP 503" in err


def test_the_servers_words_are_not_printed(gg: ModuleType, tmp_path: Path) -> None:
    url = _url("city", "2026-12")
    net = FakeNet({url: _http_error(url, 500, "\x1b[31mred")})
    _, _, err = _run(gg, net, ["--dest", str(tmp_path)])
    assert "\x1b" not in err and "red" not in err


@pytest.mark.parametrize(
    "problem",
    [
        urllib.error.URLError("no route"),
        TimeoutError("timed out"),
        ConnectionResetError("reset"),
    ],
)
def test_a_network_failure_is_a_message_not_a_traceback(
    gg: ModuleType, tmp_path: Path, problem: Exception
) -> None:
    net = FakeNet({_url("city", "2026-12"): problem, _url("asn", "2026-12"): problem})
    code, _, err = _run(gg, net, ["--dest", str(tmp_path)])
    assert code == 1
    assert "Traceback" not in err
    assert err.count("can't download") == 2


def test_a_network_failure_says_what_happened_safely(gg: ModuleType, tmp_path: Path) -> None:
    proxy = urllib.error.URLError(OSError("Tunnel connection failed: 403 \x1b[31mForbidden"))
    net = FakeNet({_url("city", "2026-12"): proxy, _url("asn", "2026-12"): TimeoutError()})
    _, _, err = _run(gg, net, ["--dest", str(tmp_path)])
    assert "OSError: Tunnel connection failed: 403 ?[31mForbidden" in err
    assert "\x1b" not in err
    assert "TimeoutError\n" in err


def test_a_redirect_to_plain_http_is_refused(
    gg: ModuleType, tmp_path: Path, city_raw: bytes
) -> None:
    url = _url("city", "2026-12")
    moved = FakeResponse(gzip.compress(city_raw), "http://download.db-ip.com/free/x.mmdb.gz")
    code, _, err = _run(gg, FakeNet({url: moved}), ["--dest", str(tmp_path)])
    assert code == 1
    assert "not HTTPS" in err
    assert not (tmp_path / "dbip-city-lite.mmdb").exists()


def test_fetch_refuses_a_plain_http_address(gg: ModuleType, tmp_path: Path) -> None:
    net = FakeNet({})
    with pytest.raises(gg.DownloadError, match="not HTTPS"):
        gg.fetch("city", "http://download.db-ip.com/free/x.mmdb.gz", tmp_path, net)
    assert net.calls == []


def test_the_real_opener_refuses_a_redirect_to_plain_http(gg: ModuleType) -> None:
    handler = gg.HttpsOnlyRedirect()
    request = urllib.request.Request(_url("city", "2026-12"))  # noqa: S310 - never opened
    with pytest.raises(urllib.error.URLError, match="not HTTPS"):
        handler.redirect_request(request, None, 302, "Found", Message(), "http://example.com/x")
    # An HTTPS redirect goes on as usual.
    moved = handler.redirect_request(
        request, None, 302, "Found", Message(), "https://example.com/x"
    )
    assert moved is not None and moved.full_url == "https://example.com/x"


def test_the_real_opener_refuses_plain_http_before_connecting(gg: ModuleType) -> None:
    with pytest.raises(urllib.error.URLError, match="not HTTPS"):
        gg.default_opener()("http://127.0.0.1:9/x", 1.0)


def test_a_download_over_the_cap_is_refused(
    gg: ModuleType, tmp_path: Path, city_raw: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = gzip.compress(city_raw)
    monkeypatch.setattr(gg, "MAX_DOWNLOAD", len(data) - 1)
    (tmp_path / "dbip-city-lite.mmdb").write_bytes(b"old")
    code, _, err = _run(gg, FakeNet({_url("city", "2026-12"): data}), ["--dest", str(tmp_path)])
    assert code == 1
    assert "larger than" in err
    assert (tmp_path / "dbip-city-lite.mmdb").read_bytes() == b"old"
    assert _leftovers(tmp_path) == []


def test_a_download_exactly_at_the_cap_is_kept(
    gg: ModuleType, tmp_path: Path, city_raw: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = gzip.compress(city_raw)
    monkeypatch.setattr(gg, "MAX_DOWNLOAD", len(data))
    path, month, kind = gg.fetch(
        "city", _url("city", "2026-12"), tmp_path, FakeNet({_url("city", "2026-12"): data})
    )
    assert (path.read_bytes(), kind) == (city_raw, "DBIP-City-Lite")


def test_an_unzipped_file_over_the_cap_is_refused(
    gg: ModuleType, tmp_path: Path, city_raw: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(gg, "MAX_UNZIPPED", len(city_raw) - 1)
    net = FakeNet({_url("city", "2026-12"): gzip.compress(city_raw)})
    code, _, err = _run(gg, net, ["--dest", str(tmp_path)])
    assert code == 1
    assert "unzipped" in err and "larger than" in err
    assert _leftovers(tmp_path) == []


def test_an_unzipped_file_exactly_at_the_cap_is_kept(
    gg: ModuleType, tmp_path: Path, city_raw: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(gg, "MAX_UNZIPPED", len(city_raw))
    url = _url("city", "2026-12")
    path, _, _ = gg.fetch("city", url, tmp_path, FakeNet({url: gzip.compress(city_raw)}))
    assert path.read_bytes() == city_raw


def test_a_zip_bomb_stops_at_the_cap(
    gg: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1 GB of zeros zips to about 1 MB; the unzip must stop at the cap, not fill the disk.
    monkeypatch.setattr(gg, "MAX_UNZIPPED", 4 * 1024 * 1024)
    bomb = io.BytesIO()
    with gzip.GzipFile(fileobj=bomb, mode="wb") as writer:
        chunk = bytes(1024 * 1024)
        for _ in range(64):
            writer.write(chunk)
    url = _url("city", "2026-12")
    with pytest.raises(gg.DownloadError, match="larger than"):
        gg.fetch("city", url, tmp_path, FakeNet({url: bomb.getvalue()}))
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "data",
    [b"", b"not gzip at all", gzip.compress(b"x" * 100)[:-10], b"\x1f\x8b\x08\x00broken"],
)
def test_a_file_that_is_not_gzip_is_refused(gg: ModuleType, tmp_path: Path, data: bytes) -> None:
    url = _url("city", "2026-12")
    with pytest.raises(gg.DownloadError, match="not a whole gzip file"):
        gg.fetch("city", url, tmp_path, FakeNet({url: data}))
    assert list(tmp_path.iterdir()) == []


def test_a_gzip_that_is_not_an_mmdb_is_refused(gg: ModuleType, tmp_path: Path) -> None:
    url = _url("city", "2026-12")
    with pytest.raises(gg.DownloadError, match="not a valid .mmdb"):
        gg.fetch("city", url, tmp_path, FakeNet({url: gzip.compress(b"<html>busy</html>")}))
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("kind", "database_type"),
    [
        ("city", "DBIP-ASN-Lite (compat=GeoLite2-ASN)"),  # the ASN file in the city slot
        ("city", "GeoLite2-City"),  # MaxMind's, not DB-IP's
        ("city", "dbip-city-lite"),  # wrong letter case
        ("asn", "DBIP-City-Lite"),
        ("asn", "Hunter-Killer"),
    ],
)
def test_the_wrong_kind_of_database_is_refused(
    gg: ModuleType, tmp_path: Path, kind: str, database_type: str
) -> None:
    raw = write_city(tmp_path / "other.mmdb", database_type).read_bytes()
    dest = tmp_path / "dest"
    dest.mkdir()
    url = _url(kind, "2026-12")
    with pytest.raises(gg.DownloadError, match="database_type"):
        gg.fetch(kind, url, dest, FakeNet({url: gzip.compress(raw)}))
    assert list(dest.iterdir()) == []


def test_a_failed_file_keeps_its_old_copy_and_the_other_goes_on(
    gg: ModuleType, tmp_path: Path, asn_raw: bytes
) -> None:
    (tmp_path / "dbip-city-lite.mmdb").write_bytes(b"old city")
    net = FakeNet(
        {
            _url("city", "2026-12"): gzip.compress(b"not a database"),
            _url("asn", "2026-12"): gzip.compress(asn_raw),
        }
    )
    code, out, err = _run(gg, net, ["--dest", str(tmp_path)])
    assert code == 1
    assert (tmp_path / "dbip-city-lite.mmdb").read_bytes() == b"old city"
    assert (tmp_path / "dbip-asn-lite.mmdb").read_bytes() == asn_raw
    assert "city" in err and "old copy kept" in err
    # The old city copy is still there, so its setting is still printed.
    assert "HK_GEOIP_DB=" in out and "HK_ASN_DB=" in out
    assert _leftovers(tmp_path) == []


def test_a_month_with_a_bad_file_does_not_fall_back(
    gg: ModuleType, tmp_path: Path, city_raw: bytes
) -> None:
    # Only "not out yet" (404) tries last month; a damaged file is an error to look at.
    net = FakeNet(
        {
            _url("city", "2026-12"): b"damaged",
            _url("city", "2026-11"): gzip.compress(city_raw),
        }
    )
    code, _, _ = _run(gg, net, ["--dest", str(tmp_path)])
    assert code == 1
    assert _url("city", "2026-11") not in net.urls


# ---- usage ----


def test_a_dest_that_is_a_file_is_a_usage_error(gg: ModuleType, tmp_path: Path) -> None:
    target = tmp_path / "file"
    target.write_text("x")
    net = FakeNet({})
    code, _, err = _run(gg, net, ["--dest", str(target)])
    assert code == 2
    assert "not a folder" in err
    assert net.calls == []


def test_the_default_folder_is_data_geoip(gg: ModuleType) -> None:
    assert gg.parser().parse_args([]).dest == Path("data/geoip")


def test_the_script_never_runs_inside_the_siem() -> None:
    # The SIEM makes no network calls (build plan, Phase 8): nothing in the package imports it.
    source = Path(__file__).resolve().parent.parent / "src" / "hunter_killer"
    for path in source.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "get_geoip" not in text, path
        assert "urllib.request" not in text, path


def test_run_as_a_program_shows_help() -> None:
    import subprocess

    done = subprocess.run(  # noqa: S603 - our own script, fixed arguments
        [sys.executable, str(SCRIPT), "--help"], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0
    assert "--month" in done.stdout and "--dest" in done.stdout
