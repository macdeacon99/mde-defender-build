"""End-to-end CLI tests driving main() with non-interactive arguments."""

from pathlib import Path

import pytest

from mdebuilder import prompts
from mdebuilder.cli import collect_array_setting, main
from mdebuilder.schema import ArraySetting

EXAMPLE_DC = Path("examples/baselines/example_devicecontrol.yaml")
EXAMPLE_BASIC = Path("examples/baselines/example_recommended.yaml")


def test_list_runs(capsys):
    assert main(["--list"]) == 0
    out = capsys.readouterr().out
    assert "antivirusEngine" in out
    assert "Supporting profiles:" in out


def test_build_from_basic_baseline_concern(tmp_path):
    rc = main(["--from-baseline", str(EXAMPLE_BASIC), "--out", str(tmp_path)])
    assert rc == 0
    assert (tmp_path / "MDE-01-defender-settings.mobileconfig").exists()
    assert (tmp_path / "com.microsoft.wdav.plist").exists()
    # no device control in the basic baseline
    assert not (tmp_path / "MDE-02-device-control.mobileconfig").exists()


@pytest.mark.skipif(not EXAMPLE_DC.exists(), reason="device control example missing")
def test_build_from_devicecontrol_baseline(tmp_path):
    rc = main(["--from-baseline", str(EXAMPLE_DC), "--out", str(tmp_path)])
    assert rc == 0
    assert (tmp_path / "MDE-02-device-control.mobileconfig").exists()
    assert (tmp_path / "device_control_policy.json").exists()


def test_build_single_strategy_override(tmp_path):
    rc = main(["--from-baseline", str(EXAMPLE_BASIC), "--out", str(tmp_path), "--split", "single"])
    assert rc == 0
    assert (tmp_path / "MDE-combined.mobileconfig").exists()


def test_validate_after_build(tmp_path, capsys):
    main(["--from-baseline", str(EXAMPLE_BASIC), "--out", str(tmp_path)])
    rc = main(["--validate", "--out", str(tmp_path)])
    assert rc == 0
    assert "OK" in capsys.readouterr().out


def _array_setting(model, section: str, dotted: str) -> ArraySetting:
    return next(s for s in model.settings_for(section) if s.dotted == dotted)


def test_collect_exclusion_excluded_path_is_typed(model, monkeypatch):
    setting = _array_setting(model, "antivirusEngine", "antivirusEngine.exclusions")
    adds = iter([True, False])
    texts: list = []

    def fake_confirm(message, default=False):
        if "Add an entry" in message:
            return next(adds)
        return default  # accept the schema default for isDirectory

    def fake_select(message, choices, default=None):
        return next(c for c in choices if c.startswith("excludedPath"))

    def fake_text(message, default=""):
        texts.append(message)
        return "/opt/app" if "path" in message else default

    monkeypatch.setattr(prompts, "confirm", fake_confirm)
    monkeypatch.setattr(prompts, "select", fake_select)
    monkeypatch.setattr(prompts, "text", fake_text)

    entries = collect_array_setting(setting)

    assert entries == [{"$type": "excludedPath", "isDirectory": True, "path": "/opt/app"}]
    assert entries[0]["isDirectory"] is True
    assert not any("extension" in t or ".name" in t for t in texts)


def test_collect_string_array_unchanged(model, monkeypatch):
    setting = next(
        s
        for sec in model.sections
        for s in model.settings_for(sec)
        if isinstance(s, ArraySetting) and s.item_kind == "string"
    )
    adds = iter([True, False])
    monkeypatch.setattr(prompts, "confirm", lambda message, default=False: next(adds))
    monkeypatch.setattr(prompts, "text", lambda message, default="": "value-1")

    assert collect_array_setting(setting) == ["value-1"]
