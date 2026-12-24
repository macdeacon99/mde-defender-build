"""Tests for profile assembly, the wdav/.ext split, and emit strategies."""

import json
import plistlib
import uuid

from mdebuilder.profile import (
    build_wdav_payload,
    emit,
    set_nested,
    split_settings,
    stable_uuid,
)
from mdebuilder.supporting import build_supporting, list_supporting, load_supporting_payloads


def test_set_nested_creates_path():
    root: dict = {}
    set_nested(root, ["antivirusEngine", "enableRealTimeProtection"], True)
    assert root == {"antivirusEngine": {"enableRealTimeProtection": True}}


def test_build_payload_respects_payload_type():
    p = build_wdav_payload(
        {"x": 1}, "Org", "com.test.wdav.ext", payload_type="com.microsoft.wdav.ext"
    )
    assert p["PayloadType"] == "com.microsoft.wdav.ext"
    assert p["x"] == 1


def test_split_moves_device_control_and_dlp_to_ext():
    settings = {
        "antivirusEngine": {"enableRealTimeProtection": True},
        "deviceControl": {"policy": {"settings": {}}},
        "dlp": {"features": [{"name": "DC_in_dlp", "state": "enabled"}]},
    }
    main, ext = split_settings(settings)
    assert "antivirusEngine" in main
    assert "deviceControl" not in main and "dlp" not in main
    assert set(ext) == {"deviceControl", "dlp"}


def test_emit_concern_produces_main_and_ext(tmp_path):
    settings = {
        "antivirusEngine": {"enableRealTimeProtection": True},
        "deviceControl": {"policy": {"settings": {}, "groups": [], "rules": []}},
        "dlp": {"features": [{"name": "DC_in_dlp", "state": "enabled"}]},
    }
    written = emit(
        settings,
        tmp_path,
        organisation="Org",
        identifier_prefix="com.test.mde",
        strategy="concern",
        device_control_policy=settings["deviceControl"]["policy"],
    )
    names = {p.name for p in written}
    assert "MDE-01-defender-settings.mobileconfig" in names
    assert "MDE-02-device-control.mobileconfig" in names
    assert "device_control_policy.json" in names

    main = plistlib.load((tmp_path / "MDE-01-defender-settings.mobileconfig").open("rb"))
    main_payload = main["PayloadContent"][0]
    assert main_payload["PayloadType"] == "com.microsoft.wdav"
    assert "deviceControl" not in main_payload  # isolated in .ext

    ext = plistlib.load((tmp_path / "MDE-02-device-control.mobileconfig").open("rb"))
    ext_payload = ext["PayloadContent"][0]
    assert ext_payload["PayloadType"] == "com.microsoft.wdav.ext"
    assert "deviceControl" in ext_payload


def test_emit_concern_without_device_control_has_no_ext(tmp_path):
    settings = {"antivirusEngine": {"enableRealTimeProtection": True}}
    written = emit(
        settings, tmp_path, organisation="Org", identifier_prefix="com.test.mde", strategy="concern"
    )
    names = {p.name for p in written}
    assert "MDE-01-defender-settings.mobileconfig" in names
    assert "MDE-02-device-control.mobileconfig" not in names


def test_emit_single_is_one_profile_with_all_payloads(tmp_path):
    settings = {"antivirusEngine": {"enableRealTimeProtection": True}}
    supporting = [{"PayloadType": "com.apple.system-extension-policy"}]
    written = emit(
        settings,
        tmp_path,
        organisation="Org",
        identifier_prefix="com.test.mde",
        strategy="single",
        supporting_payloads=supporting,
    )
    assert len(written) == 1
    prof = plistlib.load(written[0].open("rb"))
    types = [p["PayloadType"] for p in prof["PayloadContent"]]
    assert "com.microsoft.wdav" in types
    assert "com.apple.system-extension-policy" in types


def test_emit_single_writes_device_control_json(tmp_path):
    policy = {"settings": {}, "groups": [], "rules": []}
    settings = {
        "antivirusEngine": {"enableRealTimeProtection": True},
        "deviceControl": {"policy": policy},
    }
    written = emit(
        settings,
        tmp_path,
        organisation="Org",
        identifier_prefix="com.test.mde",
        strategy="single",
        device_control_policy=policy,
    )
    dc_path = tmp_path / "device_control_policy.json"
    assert dc_path.exists()
    assert dc_path in written
    assert json.loads(dc_path.read_text(encoding="utf-8")) == policy


def test_generated_profiles_are_valid_plists(tmp_path):
    settings = {"cloudService": {"enabled": True}}
    written = emit(
        settings, tmp_path, organisation="Org", identifier_prefix="com.test.mde", strategy="concern"
    )
    for p in written:
        if p.suffix in (".mobileconfig", ".plist"):
            with p.open("rb") as fh:
                plistlib.load(fh)  # raises on malformed


# --- deterministic PayloadUUIDs ------------------------------------------------

DETERMINISM_SETTINGS = {
    "antivirusEngine": {"enableRealTimeProtection": True},
    "cloudService": {"enabled": True},
    "deviceControl": {"policy": {"settings": {}, "groups": [], "rules": []}},
    "dlp": {"features": [{"name": "DC_in_dlp", "state": "enabled"}]},
}


def _build_all(out_dir, strategy):
    """Build the wdav profiles plus every supporting profile into out_dir."""
    keys = [item["key"] for item in list_supporting()]
    if strategy == "single":
        supporting = []
        for key in keys:
            supporting.extend(
                load_supporting_payloads(key, organisation="Org", identifier_prefix="com.test.mde")
            )
        return emit(
            DETERMINISM_SETTINGS,
            out_dir,
            organisation="Org",
            identifier_prefix="com.test.mde",
            strategy="single",
            supporting_payloads=supporting,
        )
    written = emit(
        DETERMINISM_SETTINGS,
        out_dir,
        organisation="Org",
        identifier_prefix="com.test.mde",
        strategy="concern",
    )
    for key in keys:
        written.append(
            build_supporting(key, out_dir, organisation="Org", identifier_prefix="com.test.mde")
        )
    return written


def _all_payload_uuids(path):
    with path.open("rb") as fh:
        prof = plistlib.load(fh)
    return [prof["PayloadUUID"]] + [p["PayloadUUID"] for p in prof["PayloadContent"]]


def _assert_uuid_shape(value):
    assert value == value.upper()
    assert str(uuid.UUID(value)).upper() == value


def test_stable_uuid_is_deterministic_uppercase_and_distinct():
    a = stable_uuid("com.test.mde.wdav")
    assert a == stable_uuid("com.test.mde.wdav")
    _assert_uuid_shape(a)
    assert stable_uuid("com.test.mde.wdav") != stable_uuid("com.test.mde.wdav.ext")
    assert stable_uuid("com.test.mde.wdav") != stable_uuid("com.test.mde.wdav.profile")


def test_build_payload_uuid_derives_from_identifier():
    p1 = build_wdav_payload({"x": 1}, "Org", "com.test.a")
    p2 = build_wdav_payload({"x": 2}, "Org", "com.test.a")
    p3 = build_wdav_payload({"x": 1}, "Org", "com.test.b")
    assert p1["PayloadUUID"] == p2["PayloadUUID"] == stable_uuid("com.test.a")
    assert p1["PayloadUUID"] != p3["PayloadUUID"]


def test_rebuild_is_byte_identical_concern(tmp_path):
    first = _build_all(tmp_path / "a", "concern")
    second = _build_all(tmp_path / "b", "concern")
    assert [p.name for p in first] == [p.name for p in second]
    mobileconfigs = [p for p in first if p.suffix == ".mobileconfig"]
    assert len(mobileconfigs) >= 3  # wdav, wdav.ext and at least one supporting profile
    for p in first:
        assert p.read_bytes() == (tmp_path / "b" / p.name).read_bytes(), p.name


def test_rebuild_is_byte_identical_single(tmp_path):
    first = _build_all(tmp_path / "a", "single")
    second = _build_all(tmp_path / "b", "single")
    assert len(first) == len(second) == 1
    assert first[0].read_bytes() == second[0].read_bytes()


def test_uuids_are_valid_and_unique_within_a_build(tmp_path):
    for strategy in ("concern", "single"):
        written = _build_all(tmp_path / strategy, strategy)
        uuids = []
        for p in written:
            if p.suffix == ".mobileconfig":
                uuids.extend(_all_payload_uuids(p))
        assert uuids
        for value in uuids:
            _assert_uuid_shape(value)
        assert len(uuids) == len(set(uuids)), strategy


def test_different_prefix_gives_different_uuids(tmp_path):
    settings = {"antivirusEngine": {"enableRealTimeProtection": True}}
    a = emit(settings, tmp_path / "a", organisation="Org", identifier_prefix="com.one.mde")
    b = emit(settings, tmp_path / "b", organisation="Org", identifier_prefix="com.two.mde")
    a_profile = next(p for p in a if p.suffix == ".mobileconfig")
    b_profile = next(p for p in b if p.suffix == ".mobileconfig")
    assert set(_all_payload_uuids(a_profile)).isdisjoint(_all_payload_uuids(b_profile))
