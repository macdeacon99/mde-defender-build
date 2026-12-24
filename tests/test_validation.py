"""Tests for validating baselines against the bundled Defender schema."""

from pathlib import Path

import pytest

from mdebuilder.baselines import load_baseline, save_baseline
from mdebuilder.cli import main
from mdebuilder.validation import validate_baseline

EXAMPLES = sorted(Path("examples/baselines").glob("*.yaml"))
EXAMPLE_BASIC = Path("examples/baselines/example_recommended.yaml")


def _errors(model, flat):
    return validate_baseline({"wdav_settings": flat}, model)


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.name)
def test_example_baselines_validate_cleanly(model, path):
    assert validate_baseline(load_baseline(path), model) == []


def test_examples_present():
    assert EXAMPLES, "no example baselines found"


def test_empty_and_missing_wdav_settings_are_valid(model):
    assert validate_baseline({}, model) == []
    assert validate_baseline({"wdav_settings": {}}, model) == []


def test_non_mapping_document_and_settings(model):
    assert validate_baseline(["nope"], model)
    assert validate_baseline({"wdav_settings": ["a", "b"]}, model)


def test_typo_key_reports_suggestion(model):
    errs = _errors(model, {"antivirusEngine.enableRealTimeProtecton": True})
    assert len(errs) == 1
    assert "unknown setting" in errs[0]
    assert "antivirusEngine.enableRealTimeProtection" in errs[0]


def test_unknown_section_reported(model):
    errs = _errors(model, {"notASection.whatever": True})
    assert len(errs) == 1 and "unknown setting" in errs[0]


def test_intermediate_object_path_is_not_a_setting(model):
    errs = _errors(model, {"scheduledScan.dailyConfiguration": {"timeOfDay": 2}})
    assert len(errs) == 1 and "unknown setting" in errs[0]


def test_boolean_given_string(model):
    errs = _errors(model, {"antivirusEngine.enableRealTimeProtection": "true"})
    assert len(errs) == 1
    assert "expected boolean" in errs[0]


def test_string_enum_given_boolean_hints_at_yaml_quoting(model):
    # e.g. an unquoted `off` in YAML becomes False
    errs = _errors(model, {"features.behaviorMonitoring": False})
    assert len(errs) == 1
    assert "expected string" in errs[0]
    assert "quote" in errs[0]


def test_bad_enum_value(model):
    errs = _errors(model, {"antivirusEngine.enforcementLevel": "realtime"})
    assert len(errs) == 1
    assert "'realtime' is not one of" in errs[0]
    assert "'real_time'" in errs[0]


def test_number_rejects_bool_and_string_accepts_int_and_float(model):
    assert _errors(model, {"cloudService.definitionUpdateDue": True})
    assert _errors(model, {"cloudService.definitionUpdateDue": "7"})
    assert _errors(model, {"cloudService.definitionUpdateDue": 7}) == []
    assert _errors(model, {"cloudService.definitionUpdateDue": 7.5}) == []


def test_nested_object_setting_path(model):
    assert _errors(model, {"scheduledScan.weeklyConfiguration.scanType": "quick"}) == []
    assert _errors(model, {"scheduledScan.weeklyConfiguration.scanType": "deep"})


def test_array_must_be_list(model):
    errs = _errors(model, {"antivirusEngine.allowedThreats": "EICAR-Test-File"})
    assert len(errs) == 1 and "expected a list" in errs[0]


def test_string_array_items(model):
    assert _errors(model, {"antivirusEngine.allowedThreats": ["EICAR-Test-File"]}) == []
    errs = _errors(model, {"antivirusEngine.allowedThreats": ["ok", 3]})
    assert len(errs) == 1 and "[1]" in errs[0]


def test_object_array_valid_entries(model):
    flat = {
        "antivirusEngine.exclusions": [
            {"$type": "excludedPath", "path": "/opt/app", "isDirectory": True},
            {"$type": "excludedFileExtension", "extension": ".log"},
        ],
        "antivirusEngine.threatTypeSettings": [
            {"key": "potentially_unwanted_application", "value": "block"},
        ],
        "tamperProtection.exclusions": [
            {"path": "/usr/bin/tool", "teamId": "ABCDE12345", "args": ["--x"]},
        ],
    }
    assert _errors(model, flat) == []


def test_object_array_unknown_field_suggests(model):
    errs = _errors(
        model, {"antivirusEngine.exclusions": [{"$type": "excludedPath", "pth": "/opt"}]}
    )
    assert len(errs) == 1
    assert "unknown field 'pth'" in errs[0]
    assert "'path'" in errs[0]


def test_object_array_field_types_and_enums(model):
    flat = {
        "antivirusEngine.exclusions": [
            {"$type": "excludedFolder", "path": "/opt", "isDirectory": "yes"},
        ],
        "antivirusEngine.threatTypeSettings": [{"key": "archive_bomb", "value": False}],
        "tamperProtection.exclusions": [{"path": "/bin/x", "args": "--x"}],
    }
    errs = _errors(model, flat)
    joined = "\n".join(errs)
    assert len(errs) == 4, joined
    assert "excludedFolder" in joined
    assert "isDirectory: expected boolean" in joined
    assert "value: expected string" in joined
    assert "args: expected array" in joined


def test_object_array_item_must_be_mapping(model):
    errs = _errors(model, {"edr.tags": ["GROUP=finance"]})
    assert len(errs) == 1 and "expected a mapping" in errs[0]


def test_device_control_not_allowed_in_wdav_settings(model):
    errs = _errors(model, {"deviceControl.policy": "{}"})
    assert len(errs) == 1 and "device_control" in errs[0]


def test_device_control_top_level_key_not_validated(model):
    doc = {"wdav_settings": {}, "device_control": {"anything": ["goes", "here"]}}
    assert validate_baseline(doc, model) == []


def test_multiple_errors_are_all_reported(model):
    flat = {
        "antivirusEngine.scanArchive": True,
        "cloudService.enabled": "yes",
        "tamperProtection.enforcementLevel": "enforce",
    }
    assert len(_errors(model, flat)) == 3


# --- CLI wiring -------------------------------------------------------------


def _bad_baseline(tmp_path):
    path = tmp_path / "bad.yaml"
    save_baseline(
        path,
        meta={"name": "Bad", "organisation": "Org", "identifier_prefix": "com.test.mde"},
        wdav={"antivirusEngine.enableRealTimeProtecton": True},
        supporting=[],
    )
    return path


def test_check_baseline_ok(capsys):
    assert main(["--check-baseline", str(EXAMPLE_BASIC)]) == 0
    assert "is valid" in capsys.readouterr().out


def test_check_baseline_fails_on_typo(tmp_path, capsys):
    assert main(["--check-baseline", str(_bad_baseline(tmp_path))]) == 1
    err = capsys.readouterr().err
    assert "enableRealTimeProtecton" in err
    assert "did you mean" in err


def test_check_baseline_missing_file(tmp_path, capsys):
    assert main(["--check-baseline", str(tmp_path / "nope.yaml")]) == 1
    assert "Could not load baseline" in capsys.readouterr().err


def test_from_baseline_refuses_invalid(tmp_path, capsys):
    out = tmp_path / "build"
    rc = main(["--from-baseline", str(_bad_baseline(tmp_path)), "--out", str(out)])
    assert rc == 1
    assert "failed schema validation" in capsys.readouterr().err
    assert not out.exists() or not list(out.glob("*.mobileconfig"))


def test_from_baseline_no_validate_bypasses_with_warning(tmp_path, capsys):
    out = tmp_path / "build"
    rc = main(
        ["--from-baseline", str(_bad_baseline(tmp_path)), "--out", str(out), "--no-validate"]
    )
    assert rc == 0
    assert "WARNING" in capsys.readouterr().err
    assert (out / "MDE-01-defender-settings.mobileconfig").exists()
