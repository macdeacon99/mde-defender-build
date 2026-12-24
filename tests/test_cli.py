"""End-to-end CLI tests driving main() with non-interactive arguments."""

from pathlib import Path

import pytest
import yaml

from mdebuilder.cli import generate, main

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
