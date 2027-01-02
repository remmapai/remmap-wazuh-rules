#!/usr/bin/env python3
"""Validate RemMap Wazuh rules, decoders, and MISP Galaxy 2.0 packs."""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
DECODERS_DIR = ROOT / "decoders"
MISP_DIR = ROOT / "misp"

OPTIMIZATION_RULE_IDS = {100745, 100842, 100843, 100844, 100845, 100846, 100847, 100848, 100849, 100850, 100851}
MITRE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
UUID_V4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

# Parent / informational rules may omit MITRE. Detection rules must carry at least one ID.
PARENT_RULE_IDS = {
    100757,
    100820,
    100700,
    100710,
    100500,
    100600,
    100620,
    100624,
    100630,
    100640,
    100645,
    100660,
    100661,
    100662,
    100680,
}


def parse_fragment(path: Path) -> ET.Element:
    """Parse a Wazuh XML file that may contain comments and multiple top-level elements."""
    text = path.read_text(encoding="utf-8")
    return ET.fromstring(f"<wazuh_fragment>{text}</wazuh_fragment>")


def validate_rules() -> dict[int, dict]:
    errors: list[str] = []
    seen_ids: dict[int, dict] = {}

    rule_files = sorted(RULES_DIR.glob("*.xml"))
    if not rule_files:
        raise SystemExit("ERROR: No rule XML files found in rules/")

    for path in rule_files:
        try:
            fragment = parse_fragment(path)
        except ET.ParseError as exc:
            errors.append(f"{path.name}: XML parse error: {exc}")
            continue

        groups = [el for el in fragment if el.tag == "group"]
        if not groups:
            errors.append(f"{path.name}: expected at least one <group name='...'>")
        for root in groups:
            if not root.attrib.get("name"):
                errors.append(f"{path.name}: <group> missing name attribute")

            for rule_el in root.findall("rule"):
                raw_id = rule_el.attrib.get("id", "")
                raw_level = rule_el.attrib.get("level", "")

                if not raw_id.isdigit():
                    errors.append(f"{path.name}: non-integer rule id {raw_id!r}")
                    continue
                rule_id = int(raw_id)

                if not (100000 <= rule_id <= 120000):
                    errors.append(
                        f"{path.name}: rule {rule_id} outside Wazuh custom range 100000-120000"
                    )
                if rule_id in seen_ids:
                    errors.append(f"{path.name}: duplicate rule id {rule_id}")

                if not raw_level.isdigit() or not (0 <= int(raw_level) <= 15):
                    errors.append(
                        f"{path.name}: rule {rule_id} has invalid level {raw_level!r} (expected 0-15)"
                    )

                desc = rule_el.find("description")
                if desc is None or not (desc.text and desc.text.strip()):
                    errors.append(f"{path.name}: rule {rule_id} missing <description>")

                regexes = []
                for rx in rule_el.findall("regex"):
                    pattern = rx.text or ""
                    try:
                        compiled = re.compile(pattern)
                        regexes.append(
                            {
                                "pattern": compiled,
                                "negate": rx.attrib.get("negate", "no") == "yes",
                            }
                        )
                    except re.error as exc:
                        errors.append(f"{path.name}: rule {rule_id} invalid regex: {exc}")

                fields = []
                for fld in rule_el.findall("field"):
                    pattern = fld.text or ""
                    try:
                        fields.append(
                            {
                                "name": fld.attrib.get("name", ""),
                                "pattern": re.compile(pattern),
                                "negate": fld.attrib.get("negate", "no") == "yes",
                            }
                        )
                    except re.error as exc:
                        errors.append(f"{path.name}: rule {rule_id} invalid field regex: {exc}")

                mitre_ids = []
                mitre_el = rule_el.find("mitre")
                if mitre_el is not None:
                    for mid in mitre_el.findall("id"):
                        val = (mid.text or "").strip()
                        if not MITRE_RE.match(val):
                            errors.append(
                                f"{path.name}: rule {rule_id} invalid MITRE ATT&CK ID {val!r}"
                            )
                        mitre_ids.append(val)

                if rule_id not in PARENT_RULE_IDS and rule_id not in OPTIMIZATION_RULE_IDS and not mitre_ids:
                    errors.append(f"{path.name}: detection rule {rule_id} missing MITRE ATT&CK id")

                parents: list[int] = []
                for sid_el in rule_el.findall("if_sid"):
                    for part in (sid_el.text or "").split(","):
                        part = part.strip()
                        if part.isdigit():
                            parents.append(int(part))

                seen_ids[rule_id] = {
                    "file": path.name,
                    "level": int(raw_level) if raw_level.isdigit() else -1,
                    "description": desc.text.strip() if desc is not None and desc.text else "",
                    "regexes": regexes,
                    "fields": fields,
                    "mitre": mitre_ids,
                    "parents": parents,
                    "decoded_as": (rule_el.findtext("decoded_as") or "").strip(),
                }

    for rule_id, meta in seen_ids.items():
        for parent in meta["parents"]:
            # 1002 is the built-in syslog bad-word rule. Notices whose names
            # contain "unauthorized" are classified there before custom parents.
            if parent not in seen_ids and parent != 1002:
                errors.append(f"rule {rule_id} references missing parent if_sid {parent}")

    if errors:
        raise SystemExit("Rule validation failed:\n" + "\n".join(errors))
    return seen_ids


def validate_decoders() -> list[str]:
    errors: list[str] = []
    decoder_names: list[str] = []

    decoder_files = sorted(DECODERS_DIR.glob("*.xml"))
    if not decoder_files:
        raise SystemExit("ERROR: No decoder XML files found in decoders/")

    for path in decoder_files:
        try:
            fragment = parse_fragment(path)
        except ET.ParseError as exc:
            errors.append(f"{path.name}: XML parse error: {exc}")
            continue

        decoders = [el for el in fragment if el.tag == "decoder"]
        if not decoders:
            errors.append(f"{path.name}: root element must be <decoder name='...'>")
            continue

        for root in decoders:
            name = root.attrib.get("name", "")
            if not name:
                errors.append(f"{path.name}: decoder missing name attribute")
                continue
            if name in decoder_names:
                errors.append(f"{path.name}: duplicate decoder name {name}")
            decoder_names.append(name)
            for rx in list(root.findall("regex")) + list(root.findall("prematch")):
                try:
                    re.compile(rx.text or "")
                except re.error as exc:
                    errors.append(f"{path.name}: invalid decoder regex: {exc}")

    if errors:
        raise SystemExit("Decoder validation failed:\n" + "\n".join(errors))
    return decoder_names


def validate_misp(rule_ids: set[int]) -> tuple[dict, dict]:
    errors: list[str] = []
    galaxy_path = MISP_DIR / "remmap-ai-security-galaxy.json"
    cluster_path = MISP_DIR / "remmap-ai-security-cluster.json"

    galaxy = json.loads(galaxy_path.read_text(encoding="utf-8"))
    cluster = json.loads(cluster_path.read_text(encoding="utf-8"))

    for key in ("description", "icon", "name", "namespace", "type", "uuid", "version"):
        if key not in galaxy:
            errors.append(f"Galaxy missing required key: {key}")

    for key in ("authors", "category", "description", "name", "source", "type", "uuid", "values", "version"):
        if key not in cluster:
            errors.append(f"Cluster missing required key: {key}")

    if galaxy.get("type") != cluster.get("type"):
        errors.append("Galaxy and Cluster 'type' fields do not match")

    seen_uuids: set[str] = set()
    for label, uid in [("galaxy", galaxy.get("uuid", "")), ("cluster", cluster.get("uuid", ""))]:
        if not UUID_V4_RE.match(uid):
            errors.append(f"{label} has invalid UUIDv4: {uid!r}")
        if uid in seen_uuids:
            errors.append(f"Duplicate UUID: {uid}")
        seen_uuids.add(uid)

    seen_values: set[str] = set()
    for idx, entry in enumerate(cluster.get("values", [])):
        uid = entry.get("uuid", "")
        if not UUID_V4_RE.match(uid):
            errors.append(f"cluster.values[{idx}] invalid UUIDv4: {uid!r}")
        if uid in seen_uuids:
            errors.append(f"Duplicate UUID in cluster.values[{idx}]: {uid}")
        seen_uuids.add(uid)

        value = entry.get("value", "")
        if value in seen_values:
            errors.append(f"cluster.values[{idx}] duplicate value {value!r}")
        seen_values.add(value)

        if not entry.get("value") or not entry.get("description"):
            errors.append(f"cluster.values[{idx}] missing value or description")

        meta = entry.get("meta", {})
        for mid in meta.get("mitre_attack", []):
            if not MITRE_RE.match(mid):
                errors.append(f"cluster.values[{idx}] invalid MITRE ID: {mid!r}")
        for rid in meta.get("remmap_rule_ids", []):
            if int(rid) not in rule_ids:
                errors.append(f"cluster.values[{idx}] references unknown rule ID: {rid}")

    if errors:
        raise SystemExit("MISP validation failed:\n" + "\n".join(errors))
    return galaxy, cluster


def main() -> int:
    rules = validate_rules()
    decoders = validate_decoders()
    _, cluster = validate_misp(set(rules.keys()))
    print(
        f"OK: {len(rules)} Wazuh rules, {len(decoders)} decoders, "
        f"and {len(cluster['values'])} MISP cluster entries validated cleanly."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
