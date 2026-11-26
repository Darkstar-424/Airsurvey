"""The parser must never raise on malformed input."""

from __future__ import annotations

import random

from fixtures import ALL, WPA2_PSK

from airsurvey.builder import build_record
from airsurvey.ies import parse_ies
from airsurvey.models import RawBss
from airsurvey.oui import default_database


def test_truncated_element_is_reported() -> None:
    blob = bytes([48, 20]) + b"\x01\x00\x00\x0f"
    els = parse_ies(blob)
    assert len(els) == 1 and els[0].error and "truncated" in els[0].error


def test_short_rsn_body_is_error_not_exception() -> None:
    els = parse_ies(bytes([48, 3, 1, 0, 0]))
    assert els[0].error is not None and els[0].body is None


def test_every_truncation_of_every_fixture() -> None:
    for blob, _, _ in ALL.values():
        for cut in range(len(blob)):
            parse_ies(blob[:cut])


def test_random_fuzz_through_builder() -> None:
    rng = random.Random(1234)
    db = default_database()
    for _ in range(400):
        blob = bytearray(WPA2_PSK)
        for _ in range(rng.randint(1, 12)):
            blob[rng.randrange(len(blob))] = rng.randrange(256)
        raw = RawBss("00:11:22:33:44:55", b"x", -50, 90, rng.choice([2412000, 5180000, 6135000, None]),
                     capability=rng.randrange(65536), ies=bytes(blob))
        build_record(raw, db)
    for _ in range(200):
        blob = bytes(rng.randrange(256) for _ in range(rng.randint(0, 300)))
        build_record(RawBss("02:00:00:00:00:01", b"", -80, 40, 5500000, ies=blob), db)


def test_unknown_vendor_and_extension_are_named() -> None:
    blob = bytes([221, 5, 0xAA, 0xBB, 0xCC, 1, 2]) + bytes([255, 3, 200, 0, 0]) + bytes([250, 0])
    els = parse_ies(blob)
    assert els[0].oui == "AA:BB:CC" and "Vendor Specific" in els[0].name
    assert els[1].ext_id == 200 and els[1].name == "Extension 200"
    assert els[2].name == "Element 250"
