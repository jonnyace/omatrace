import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class PluginContractTests(unittest.TestCase):
    def test_manifest_declares_installable_bar_widget(self):
        manifest = json.loads((ROOT / "manifest.json").read_text())

        self.assertEqual(1, manifest["schemaVersion"])
        self.assertEqual("jonnyace.omatrace", manifest["id"])
        self.assertEqual(["bar-widget"], manifest["kinds"])
        self.assertEqual("BarWidget.qml", manifest["entryPoints"]["barWidget"])
        self.assertFalse(manifest["barWidget"]["allowMultiple"])
        self.assertTrue((ROOT / manifest["entryPoints"]["barWidget"]).is_file())

    def test_qml_uses_one_shell_and_direct_argv_execution(self):
        bar = (ROOT / "BarWidget.qml").read_text()
        panel = (ROOT / "Panel.qml").read_text()

        self.assertIn('moduleName: "jonnyace.omatrace"', bar)
        self.assertIn('moduleName: "jonnyace.omatrace"', panel)
        self.assertIn("Process {", panel)
        self.assertIn('["python3", root.helperPath', panel)
        self.assertNotIn("bash", panel)
        self.assertNotIn("quickshell -p", bar + panel)


if __name__ == "__main__":
    unittest.main()
