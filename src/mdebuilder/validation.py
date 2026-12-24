"""
Validate a baseline's ``wdav_settings`` against Microsoft's Defender schema.

Defender silently ignores keys it does not recognise and values of the wrong
type, so a typo in a baseline produces a profile that *looks* fine but does not
enforce anything. ``validate_baseline`` catches that before profiles are built.

Only ``wdav_settings`` is checked here. Device Control lives under the separate
top-level ``device_control`` key and is wired in by
:func:`mdebuilder.devicecontrol.wire_into_settings`.
"""

from __future__ import annotations

import difflib
from typing import Any

from .schema import ArraySetting, SchemaModel, Setting, node_kind

# Sections that must not be set through wdav_settings (they have their own flow).
_RESERVED_SECTIONS = {"deviceControl": "use the top-level 'device_control' key instead"}

_YAML_BOOL_HINT = " (YAML reads unquoted yes/no/on/off as booleans; quote the value)"


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    return type(value).__name__


def _check_scalar(kind: str, value: Any, enum: list | None) -> str | None:
    """Return an error fragment if ``value`` does not fit ``kind``/``enum``, else None."""
    is_bool = isinstance(value, bool)
    if kind == "boolean":
        ok = is_bool
    elif kind == "integer":
        ok = isinstance(value, int) and not is_bool
    elif kind == "number":
        ok = isinstance(value, (int, float)) and not is_bool
    elif kind == "string":
        ok = isinstance(value, str)
    elif kind == "array":
        ok = isinstance(value, list)
    else:
        ok = True  # unknown schema kind: nothing we can safely assert
    if not ok:
        msg = f"expected {kind}, got {_type_name(value)} {value!r}"
        if is_bool and kind == "string":
            msg += _YAML_BOOL_HINT
        return msg
    if enum is not None and value not in enum:
        allowed = ", ".join(repr(e) for e in enum)
        return f"{value!r} is not one of: {allowed}"
    return None


def _suggest(name: str, candidates: list[str]) -> str:
    match = difflib.get_close_matches(name, candidates, n=1, cutoff=0.6)
    return f" (did you mean '{match[0]}'?)" if match else ""


def _check_array(setting: ArraySetting, value: Any, where: str) -> list[str]:
    if not isinstance(value, list):
        return [f"{where}: expected a list, got {_type_name(value)} {value!r}"]
    errors: list[str] = []
    fields = setting.item_properties
    for i, item in enumerate(value):
        loc = f"{where}[{i}]"
        if setting.item_kind == "string":
            if not isinstance(item, str):
                msg = f"{loc}: expected string, got {_type_name(item)} {item!r}"
                if isinstance(item, bool):
                    msg += _YAML_BOOL_HINT
                errors.append(msg)
            continue
        if not isinstance(item, dict):
            errors.append(f"{loc}: expected a mapping, got {_type_name(item)} {item!r}")
            continue
        for fname, fval in item.items():
            spec = fields.get(fname)
            if spec is None:
                errors.append(
                    f"{loc}: unknown field '{fname}'{_suggest(str(fname), list(fields))}"
                )
                continue
            problem = _check_scalar(node_kind(spec), fval, spec.get("enum"))
            if problem:
                errors.append(f"{loc}.{fname}: {problem}")
    return errors


def known_settings(model: SchemaModel) -> dict[str, Setting | ArraySetting]:
    """Every configurable dotted path in the schema, mapped to its setting."""
    out: dict[str, Setting | ArraySetting] = {}
    for section in model.sections:
        for s in model.settings_for(section):
            out[s.dotted] = s
    return out


def validate_baseline(doc: Any, model: SchemaModel) -> list[str]:
    """
    Check a loaded baseline document's ``wdav_settings`` against the schema.

    Returns a list of human-readable error strings; an empty list means valid.
    """
    if not isinstance(doc, dict):
        return [f"baseline must be a mapping at the top level, got {_type_name(doc)}"]
    flat = doc.get("wdav_settings")
    if flat is None:
        return []
    if not isinstance(flat, dict):
        return [f"wdav_settings must be a mapping, got {_type_name(flat)}"]

    known = known_settings(model)
    candidates = [k for k in known if k.split(".", 1)[0] not in _RESERVED_SECTIONS]
    errors: list[str] = []
    for key, value in flat.items():
        if not isinstance(key, str):
            errors.append(f"wdav_settings: key {key!r} must be a dotted string path")
            continue
        section = key.split(".", 1)[0]
        if section in _RESERVED_SECTIONS:
            errors.append(f"{key}: not allowed in wdav_settings; {_RESERVED_SECTIONS[section]}")
            continue
        setting = known.get(key)
        if setting is None:
            errors.append(f"{key}: unknown setting{_suggest(key, candidates)}")
        elif isinstance(setting, ArraySetting):
            errors.extend(_check_array(setting, value, key))
        else:
            problem = _check_scalar(setting.kind, value, setting.enum)
            if problem:
                errors.append(f"{key}: {problem}")
    return errors
