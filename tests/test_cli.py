"""End-to-end CLI tests driving main() with non-interactive arguments."""

from pathlib import Path

import pytest
import yaml

from mdebuilder import prompts
from mdebuilder.cli import collect_array_setting, generate, interactive_build, main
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


def test_rebuild_removes_stale_artefacts(tmp_path):
    out = tmp_path / "build"
    doc = yaml.safe_load(EXAMPLE_BASIC.read_text(encoding="utf-8"))
    supporting = doc["supporting_profiles"]
    assert len(supporting) >= 2
    stale = out / f"MDE-{len(supporting) + 2:02d}-{supporting[-1]}.mobileconfig"

    full = tmp_path / "full.yaml"
    full.write_text(yaml.safe_dump(doc), encoding="utf-8")
    assert main(["--from-baseline", str(full), "--out", str(out)]) == 0
    assert stale.exists()

    (out / "notes.txt").write_text("keep me", encoding="utf-8")
    (out / "last_build.yaml").write_text("metadata: {}\n", encoding="utf-8")

    doc["supporting_profiles"] = supporting[:-1]
    fewer = tmp_path / "fewer.yaml"
    fewer.write_text(yaml.safe_dump(doc), encoding="utf-8")
    assert main(["--from-baseline", str(fewer), "--out", str(out)]) == 0

    assert not stale.exists()
    assert (out / f"MDE-{len(supporting) + 1:02d}-{supporting[-2]}.mobileconfig").exists()
    assert (out / "notes.txt").read_text(encoding="utf-8") == "keep me"
    assert (out / "last_build.yaml").exists()


def test_validate_after_build(tmp_path, capsys):
    main(["--from-baseline", str(EXAMPLE_BASIC), "--out", str(tmp_path)])
    rc = main(["--validate", "--out", str(tmp_path)])
    assert rc == 0
    assert "OK" in capsys.readouterr().out


def test_generate_twice_overwrites_numbered_supporting(tmp_path, monkeypatch):
    # Simulate Windows: Path.rename refuses to overwrite an existing target.
    real_rename = Path.rename

    def windows_rename(self, target):
        if Path(target).exists():
            raise FileExistsError(f"[WinError 183] {target}")
        return real_rename(self, target)

    monkeypatch.setattr(Path, "rename", windows_rename)

    supporting = ["full_disk_access", "notifications"]
    meta = {"organisation": "Example Org", "identifier_prefix": "com.example.mde"}
    for _ in range(2):
        generate({}, supporting, meta, tmp_path, strategy="concern")

    for i, key in enumerate(supporting, start=3):
        assert (tmp_path / f"MDE-{i:02d}-{key}.mobileconfig").exists()
        assert not (tmp_path / f"{key}.mobileconfig").exists()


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
