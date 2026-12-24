"""Synthetic events. No commands in these strings are executed."""


def scenario(key):
    now = "2026-01-01T12:00:00Z"
    incident = dict(key=key, severity="High", detected=now)
    if key == "INC-2":
        incident["name"] = "DEMO_Authentication_Burst"
        base = {"event_src.host": "lab-win", "subject.account.name": "demo",
                "src.ip": "192.0.2.14", "action": "login"}
        failures = [dict(base, time=f"2026-01-01T11:59:{s}Z", status="failure")
                    for s in (30, 40, 50)]
        success = dict(base, time=now, status="success",
                       **{"subject.account.session_id": "14"})
        return incident, failures, failures + [success]
    if key == "INC-3":
        incident["name"] = "DEMO_Web_Scan"
        event = {"time": now, "event_src.host": "lab-fw", "src.ip": "192.0.2.42",
                 "dst.ip": "198.51.100.20", "dst.port": 443, "action": "detect",
                 "status": "success", "datafield3": "reset-server"}
        return incident, [event], [event]
    incident["name"] = "DEMO_Reverse_Shell_Checking"
    event = {"time": now, "event_src.host": "lab-host",
             "subject.account.name": "unknown(10001)", "object.process.id": 420,
             "object.process.parent.id": 410,
             "object.process.cmdline": """python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8081/healthz', timeout=2)" """}
    return incident, [event], []
