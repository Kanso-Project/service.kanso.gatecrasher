"""Manifest and module integrity tests for service.kanso.gatecrasher."""
import os
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


class TestAddonIntegrity(unittest.TestCase):
    def test_addon_xml_matches_kodi_standards(self):
        root = ET.parse(os.path.join(REPO_ROOT, 'addon.xml')).getroot()
        self.assertEqual(root.attrib.get('id'), 'service.kanso.gatecrasher')
        self.assertEqual(root.attrib.get('version'), '1.0.0')
        self.assertEqual(root.attrib.get('provider-name'), 'Kanso Project')
        self.assertIsNotNone(root.find("./extension[@point='xbmc.service']"))
        self.assertTrue(os.path.isfile(os.path.join(REPO_ROOT, 'icon.png')))
