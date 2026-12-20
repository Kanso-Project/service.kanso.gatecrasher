# -*- coding: utf-8 -*-
"""Manifest, settings schema, localization, thin-entrypoint, and packaging integrity tests."""
from __future__ import annotations

import os
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestAddonIntegrity(unittest.TestCase):
    def test_addon_xml_v2_standards_and_extension_order(self):
        root = ET.parse(REPO_ROOT / "addon.xml").getroot()
        self.assertEqual(root.attrib.get("id"), "service.kanso.gatecrasher")
        self.assertEqual(root.attrib.get("name"), "Kanso Gatecrasher Service")
        self.assertEqual(root.attrib.get("version"), "2.1.4")
        self.assertEqual(root.attrib.get("provider-name"), "Kanso Project")

        requires = [imp.attrib.get("addon") for imp in root.findall("./requires/import")]
        self.assertEqual(requires, ["xbmc.python"])
        self.assertNotIn("plugin.video.kanso", requires)

        ext_points = [ext.attrib.get("point") for ext in root.findall("./extension")]
        self.assertEqual(
            ext_points[:3],
            ["xbmc.service", "xbmc.python.script", "xbmc.python.module"],
        )
        self.assertTrue((REPO_ROOT / "icon.png").is_file())

    def test_thin_kodi_entrypoints(self):
        for fname in ("service.py", "default.py"):
            lines = (REPO_ROOT / fname).read_text(encoding="utf-8").splitlines()
            self.assertLessEqual(len(lines), 15, f"{fname} should be <= 15 lines for kodi-addon-checker")

    def test_settings_xml_v1_schema_and_strings_po_parity(self):
        settings_root = ET.parse(REPO_ROOT / "resources" / "settings.xml").getroot()
        self.assertEqual(settings_root.attrib.get("version"), "1")

        autostart = settings_root.find(".//setting[@id='autostart']")
        self.assertIsNotNone(autostart)
        self.assertEqual(autostart.findtext("default"), "true")

        bind_host = settings_root.find(".//setting[@id='bind_host']")
        self.assertIsNotNone(bind_host)
        self.assertEqual(bind_host.findtext("default"), "127.0.0.1")

        lan_pin = settings_root.find(".//setting[@id='lan_pin']")
        self.assertIsNotNone(lan_pin)
        self.assertEqual(lan_pin.findtext("./control/hidden"), "true")

        enable_http2 = settings_root.find(".//setting[@id='enable_http2']")
        self.assertIsNotNone(enable_http2)
        self.assertEqual(enable_http2.findtext("default"), "true")

        doh_url = settings_root.find(".//setting[@id='doh_url']")
        self.assertIsNotNone(doh_url)

        po_text = (REPO_ROOT / "resources" / "language" / "resource.language.en_gb" / "strings.po").read_text(encoding="utf-8")
        po_ids = {int(m) for m in re.findall(r'msgctxt\s+"#(\d+)"', po_text)}
        self.assertTrue(all(30000 <= sid <= 30999 for sid in po_ids))

        for elem in settings_root.iter():
            for attr in ("label", "help"):
                val = elem.attrib.get(attr, "")
                if val.isdigit():
                    self.assertIn(int(val), po_ids, f"Missing PO string #{val}")
            if elem.tag == "heading" and (elem.text or "").strip().isdigit():
                self.assertIn(int(elem.text.strip()), po_ids)

    def test_zero_native_binaries_and_news_dividers(self):
        for root_dir, _, files in os.walk(REPO_ROOT):
            if ".git" in root_dir:
                continue
            for fname in files:
                self.assertFalse(
                    fname.endswith((".so", ".pyd", ".dll")),
                    f"Unexpected native binary shipped in pure-Python add-on: {fname}",
                )

        news_text = (REPO_ROOT / "news.txt").read_text(encoding="utf-8")
        for line in news_text.splitlines():
            s = line.strip()
            if s and set(s) <= {"=", "-"}:
                self.assertLessEqual(len(s), 32, f"news.txt divider exceeds 32 chars: {s!r}")

    def test_changelog_top_version_matches_addon_xml(self):
        cl_first = (REPO_ROOT / "changelog.txt").read_text(encoding="utf-8").splitlines()[0]
        self.assertIn("2.1.4", cl_first)
