import sys
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
sys.path.insert(0, str(SRC_DIR))

import mp_readonly as mp
import soar_readonly as soar
import trace_incident as ti


class TestReadOnlyGuards(unittest.TestCase):
    def test_mp_blocks_write_endpoints(self):
        client = object.__new__(mp.MaxPatrolReadOnly)
        client.host = "https://siem.example.local"
        with self.assertRaises(mp.ReadOnlyViolation):
            client._request("PUT", "/api/v2/incidents/00000000-0000-0000-0000-000000000001")
        with self.assertRaises(mp.ReadOnlyViolation):
            client._request("DELETE", "/api/v2/incidents/")
        with self.assertRaises(mp.ReadOnlyViolation):
            client._request("POST", "/api/incidents/00000000-0000-0000-0000-000000000001/close")

    def test_soar_rejects_forbidden_methods_and_traversal(self):
        client = object.__new__(soar.SoarReadOnly)
        client.base = "https://soar.example.local"
        client.auth_header = "Authorization"
        client.auth_value = "Bearer dummy"
        client.ops = {
            "bad_delete": {"method": "DELETE", "path": "/api/cases/{case_id}"},
        }
        with self.assertRaises(soar.ReadOnlyViolation):
            client._validate_config()

        client.ops = {
            "get_case": {"method": "GET", "path": "/api/cases/{case_id}", "query": []},
        }
        client._validate_config()
        with self.assertRaises(soar.ReadOnlyViolation):
            client.call("get_case", case_id="../../admin")
        with self.assertRaises(soar.ReadOnlyViolation):
            client.call("close_case", case_id="123")


class TestBehaviorAndFalsePositives(unittest.TestCase):
    def test_log_clear_does_not_flag_append(self):
        log_rule = next(p for t, _, _, _, _, p in ti.BEHAVIOR_RULES if "Xóa log" in t)
        self.assertIsNone(log_rule.search("npm run poll >> /var/log/app-poll.log 2>&1"))
        self.assertIsNotNone(log_rule.search(": > /var/log/auth.log"))
        self.assertIsNotNone(log_rule.search('echo "" > /var/log/syslog'))
        self.assertIsNotNone(log_rule.search("cat /dev/null > /var/log/secure"))
        self.assertIsNotNone(log_rule.search("rm -rf /var/log/audit"))
        self.assertIsNotNone(log_rule.search("truncate -s 0 /var/log/messages"))

    def test_privesc_ignores_root_as_root(self):
        priv_rule = next(p for t, _, _, _, _, p in ti.BEHAVIOR_RULES if "Leo thang" in t)
        self.assertIsNone(priv_rule.search('The user root as root started the process "/bin/sh"'))
        self.assertIsNotNone(priv_rule.search('The user ops_admin as root started "/usr/sbin/telnet"'))
        self.assertIsNotNone(priv_rule.search("sudo -i"))

    def test_data_masker_preserves_json_keys(self):
        masker = ti.DataMasker({"hosts": ["app-web-01"], "users": ["id", "ops_admin"], "ips": ["10.0.20.15"]})
        raw = '{"incident_id": "123", "user": "id", "host": "app-web-01", "ip": "10.0.20.15"}'
        masked = masker.mask(raw)
        self.assertIn('"incident_id"', masked)
        self.assertIn('"USER_1"', masked)
        self.assertIn('"HOST_1"', masked)
        self.assertIn('"IP_1"', masked)
        self.assertEqual(masker.unmask(masked), raw)


class TestMockScenarios(unittest.TestCase):
    def test_linux_jump_host_mock_not_lateral_movement(self):
        key, inc, raw, trace = ti._mock_data("linux")
        ctx = ti.extract_context(inc, raw)
        ev = ti.evaluate_incident(key, inc, raw, ctx, trace, enable_vt=False)
        self.assertEqual(ev["other_hosts"], [], "Jump host must not be flagged as lateral movement")
        self.assertTrue(any(ja["real_user"] == "alice.nguyen" for ja in ev["jump_attributions"]))

    def test_nemesiis_mock_exploited_critical(self):
        key, inc, raw, trace = ti._mock_data("nemesiis")
        ctx = ti.extract_context(inc, raw)
        ev = ti.evaluate_incident(key, inc, raw, ctx, trace, enable_vt=False)
        self.assertEqual(ev["impact"], "CRITICAL")
        self.assertEqual(ev["risk_score"], 100)
        self.assertTrue(ev["web_analysis"]["nemesiis_detected"])
        self.assertEqual(ev["web_analysis"]["outcome_status"], "NEMESIIS_EXPLOITED")

    def test_nemesiis_http_500_without_shell_is_still_critical(self):
        inc = {"key": "INC-500", "name": "IIS_Web_Alert", "severity": "High", "status": "New", "detected": "2026-12-16T10:00:00Z"}
        ctx = {"hosts": ["web-iis-01"], "ips": ["10.0.20.30"], "users": [], "groups": ["DMZ"], "event_ts": 1797415200}
        trace = {
            "incident_correlation[by_uuid]": {
                "count": 1,
                "events": [{
                    "time": "2026-12-16T10:00:00Z",
                    "event_src.host": "web-iis-01",
                    "src.ip": "198.51.100.77",
                    "datafield15": "GET",
                    "datafield17": "500",
                    "object.path": "/(X(A))/.../Windows/WinSxS/default.aspx",
                    "object.query": "x=%E2%80%A8#if",
                }],
            }
        }
        ev = ti.evaluate_incident("INC-500", inc, [], ctx, trace, enable_vt=False)
        self.assertEqual(ev["impact"], "CRITICAL")
        self.assertEqual(ev["risk_score"], 85)
        self.assertEqual(ev["web_analysis"]["outcome_status"], "NEMESIIS_SUSPECTED_RCE")

    def test_falco_container_escape_mock(self):
        key, inc, raw, trace = ti._mock_data("falco")
        ctx = ti.extract_context(inc, raw)
        ev = ti.evaluate_incident(key, inc, raw, ctx, trace, enable_vt=False)
        self.assertEqual(ev["impact"], "CRITICAL")
        self.assertGreaterEqual(ev["risk_score"], 80)


if __name__ == "__main__":
    unittest.main()
