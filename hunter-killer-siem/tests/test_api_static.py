"""Tests for the vendored HTMX file (Phase 6, Block 6.0).

Rules: docs/build-plan.md, Phase 6, Block 6.0: HTMX 2.0.11 is served from a local file, never a
CDN. Its SHA-256 is written here by hand, so a changed or swapped file fails this test.
"""

import hashlib
from pathlib import Path

import hunter_killer.api

STATIC = Path(hunter_killer.api.__file__).with_name("static")
HTMX_SHA256 = "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717"  # htmx.org 2.0.11
# Phase 9, Block 9.0: Roboto Flex (npm @fontsource-variable/roboto-flex 5.3.2, latin, wdth)
# cut down with fontTools to the five letters C Y L O N, keeping the weight and width axes.
CYLON_FONT_SHA256 = "4ec9d0c9528a8932562a59270d9617711eb6bd744e5afb7021537c847f0ec1ab"
# Block 9.7: Don's Centurion photo, background removed, 210 x 248 px RGBA (shown 124 px tall).
CENTURION_SHA256 = "6250651edb4960e60a721d6fd3bc953516ef40a493fa1bacb69a1b08bf77fe78"


def test_htmx_is_the_checked_release() -> None:
    data = (STATIC / "htmx.min.js").read_bytes()
    assert hashlib.sha256(data).hexdigest() == HTMX_SHA256


def test_htmx_license_travels_with_it() -> None:
    text = (STATIC / "htmx.LICENSE.txt").read_text(encoding="utf-8")
    assert text.startswith("Zero-Clause BSD")


def test_cylon_font_is_the_checked_subset() -> None:
    data = (STATIC / "cylon.woff2").read_bytes()
    assert hashlib.sha256(data).hexdigest() == CYLON_FONT_SHA256
    assert len(data) < 8 * 1024  # five letters, not the whole font


def test_cylon_font_license_travels_with_it() -> None:
    text = (STATIC / "cylon.OFL.txt").read_text(encoding="utf-8")
    assert text.startswith("Copyright 2017 The Roboto Flex Project Authors")
    assert "SIL Open Font License, Version 1.1" in text


def test_centurion_is_the_checked_picture() -> None:
    data = (STATIC / "centurion.png").read_bytes()
    assert hashlib.sha256(data).hexdigest() == CENTURION_SHA256
    assert data.startswith(b"\x89PNG\r\n\x1a\n")  # a real PNG, so image/png is the truth
    assert len(data) < 128 * 1024


def test_nothing_else_is_in_the_static_folder() -> None:
    # Every file here is served to the browser, so the list is checked by hand.
    names = sorted(p.name for p in STATIC.iterdir())
    assert names == [
        "blank.html",  # Block 9.3: empty; the event panel's Close button asks for it
        "centurion.png",  # the banner heads (background removed); the right one is mirrored in CSS
        "cylon.OFL.txt",
        "cylon.woff2",
        "htmx.LICENSE.txt",
        "htmx.min.js",
        "style.css",
    ]


def test_blank_is_empty() -> None:
    # The Close button swaps this file into the panel, so anything in it would show there.
    assert (STATIC / "blank.html").read_bytes() == b""
