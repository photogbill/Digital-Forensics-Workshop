# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""shared_prefs and Android settings XML — plain or ABX — as typed rows.

Two shapes, both decoded here:

* **SharedPreferences** (`shared_prefs/*.xml`): `<map>` of `<string name>`,
  `<int name value>`, `<long>`, `<float>`, `<boolean>`, `<set name>` of
  `<string>`s. Every app's prefs become searchable key/value rows.
* **Settings** (`settings_global/secure/system.xml`, Android 8+): `<settings
  version>` of `<setting id name value package defaultValue …>`.

`read_prefs(data)` returns (rows, form) where each row is
{"key", "type", "value"}; form is "abx" or "xml".
"""

from __future__ import annotations

from .abx import parse_xml

PREF_TYPES = ("string", "int", "long", "float", "boolean", "set", "null")


def read_prefs(data: bytes) -> tuple[list, str]:
    root, form = parse_xml(data)
    rows = []
    if root.tag == "settings":
        for el in root.iter("setting"):
            rows.append({"key": el.get("name", ""), "type": "setting",
                         "value": el.get("value"),
                         "package": el.get("package", ""),
                         "default": el.get("defaultValue")})
        return rows, form
    for el in root:
        name = el.get("name", "")
        if el.tag == "string":
            val = el.text if el.text is not None else el.get("value", "")
        elif el.tag == "set":
            val = [c.text or "" for c in el]
        elif el.tag == "null":
            val = None
        else:
            val = el.get("value")
        rows.append({"key": name, "type": el.tag, "value": val})
    return rows, form


def as_dict(rows: list) -> dict:
    return {r["key"]: r["value"] for r in rows}
