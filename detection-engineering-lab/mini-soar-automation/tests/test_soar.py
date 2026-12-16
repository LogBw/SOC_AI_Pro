import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import mini_soar_runner as soar


class TestMiniSoar(unittest.TestCase):
    def test_extract_iocs_filters_private_ips(self):
        payload = json.loads((ROOT / "samples" / "siem_alert_payload.json").read_text(encoding="utf-8"))
        iocs = soar.extract_iocs(payload)
        self.assertIn("198.51.100.77", iocs["ips"])
        self.assertNotIn("10.0.20.30", iocs["ips"])
        self.assertIn("evil-c2-stage.xyz", iocs["domains"])
        self.assertEqual(len(iocs["hashes"]), 1)

    def test_malicious_alert_triggers_telegram_notification(self):
        payload = json.loads((ROOT / "samples" / "siem_alert_payload.json").read_text(encoding="utf-8"))
        res = soar.process_siem_alert(payload, threshold=50, mock=True)
        self.assertTrue(res["notified"])
        self.assertEqual(res["risk_score"], 100)
        self.assertIn("CRITICAL", res["verdict"])
        self.assertTrue(res["telegram_result"]["delivered"])

    def test_benign_alert_stays_below_threshold(self):
        payload = json.loads((ROOT / "samples" / "benign_alert_payload.json").read_text(encoding="utf-8"))
        res = soar.process_siem_alert(payload, threshold=50, mock=True)
        self.assertFalse(res["notified"])
        self.assertEqual(res["risk_score"], 0)
        self.assertIn("LOW", res["verdict"])

    def test_n8n_workflow_json_is_valid(self):
        wf = json.loads((ROOT / "workflows" / "siem_ioc_enrichment_telegram.json").read_text(encoding="utf-8"))
        self.assertIn("nodes", wf)
        self.assertIn("connections", wf)
        self.assertGreaterEqual(len(wf["nodes"]), 7)


if __name__ == "__main__":
    unittest.main()
