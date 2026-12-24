"""End-to-end CLI tests driving main() with non-interactive arguments."""

from pathlib import Path

import pytest

from mdebuilder import prompts
from mdebuilder.cli import collect_array_setting, interactive_build, main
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


PRESET_EXCLUSIONS = [
    {"$type": "excludedPath", "path": "/opt/app", "isDirectory": True},
    {"$type": "excludedFileExtension", "extension": "log"},
]


def _script_prompts(monkeypatch, keep: bool, sections=("antivirusEngine",)):
    """Answer every prompt non-interactively: only 'Keep the N existing...' is answered
    with ``keep``; every other confirm is "No" and text/select take their defaults."""
    asked = []

    def confirm(message, default=False):
        asked.append(message)
        return keep if "Keep the" in message else False

    def checkbox(message, choices, preselected=None):
        if message.startswith("Which Defender setting sections"):
            return [c for c in choices if c.split()[0] in sections]
        return list(preselected or [])

    monkeypatch.setattr(prompts, "confirm", confirm)
    monkeypatch.setattr(prompts, "checkbox", checkbox)
    monkeypatch.setattr(prompts, "select", lambda message, choices, default=None: choices[0])
    monkeypatch.setattr(prompts, "text", lambda message, default="": default)
    return asked


def test_interactive_build_keeps_preset_exclusions(model, monkeypatch, capsys):
    asked = _script_prompts(monkeypatch, keep=True)
    preset = {
        "wdav_settings": {
            "antivirusEngine.enableRealTimeProtection": True,
            "antivirusEngine.exclusions": PRESET_EXCLUSIONS,
        }
    }
    flat, *_ = interactive_build(model, preset)
    assert flat["antivirusEngine.exclusions"] == PRESET_EXCLUSIONS
    assert "    Keep the 2 existing entries?" in asked
    out = capsys.readouterr().out
    assert "path=/opt/app" in out
    assert "extension=log" in out


def test_interactive_build_drops_preset_exclusions_when_declined(model, monkeypatch):
    _script_prompts(monkeypatch, keep=False)
    preset = {"wdav_settings": {"antivirusEngine.exclusions": PRESET_EXCLUSIONS}}
    flat, *_ = interactive_build(model, preset)
    assert "antivirusEngine.exclusions" not in flat


def test_collect_array_setting_keeps_existing_then_adds(monkeypatch):
    setting = ArraySetting(path=["edr", "tags"], title="Tags", description="", item_kind="string")
    answers = iter([True, True, False])  # keep existing, add one, stop
    monkeypatch.setattr(prompts, "confirm", lambda message, default=False: next(answers))
    monkeypatch.setattr(prompts, "text", lambda message, default="": "new-tag")
    assert collect_array_setting(setting, existing=["a", "b"]) == ["a", "b", "new-tag"]


def test_collect_array_setting_without_existing_is_unchanged(monkeypatch):
    setting = ArraySetting(path=["edr", "tags"], title="Tags", description="", item_kind="string")
    asked = []

    def confirm(message, default=False):
        asked.append((message, default))
        return False

    monkeypatch.setattr(prompts, "confirm", confirm)
    assert collect_array_setting(setting) == []
    assert asked == [("    Add an entry to 'Tags'?", False)]
