"""Deterministic offline replay of synthetic events through the actual investigator."""
from time import perf_counter
from operator_trace import who
from trace_fast import Investigator


class Fixture:
    def __init__(self, login):
        self.login = login
        self.calls = 0

    def search_events_window(self, query, start, end, limit):
        self.calls += 1
        if 'action = "login"' in query and "recv_ipv4 in" not in query:
            return [self.login]
        return []


def evaluate():
    base = {"event_src.host": "lab-ws", "subject.account.name": "demo",
            "subject.account.session_id": "27", "status": "success", "recv_ipv4": "10.0.0.9"}
    anchor = dict(base, action="create", time="2026-01-02T08:00:00Z",
                  **{"object.name": "report.xlsx:Zone.Identifier",
                     "object.fullpath": "C:/Downloads/report.xlsx:Zone.Identifier"})
    login = dict(base, action="login", time="2026-01-02T07:00:00Z", msgid=4624,
                 logon_type=10, **{"src.ip": "10.0.0.1"})
    variants = {"exact": {}, "different_session": {"subject.account.session_id": "28"},
                "different_user": {"subject.account.name": "other"},
                "different_host": {"event_src.host": "other"},
                "failed": {"msgid": 4625, "status": "failure"},
                "future": {"time": "2026-01-02T08:01:00Z"}}
    results = {}
    for name, changes in variants.items():
        start = perf_counter()
        client = Fixture({**login, **changes})
        inv = Investigator(client, "INC-1", lambda _: None)
        inv.state["mock"] = True
        inv.run(dict(name="UC_ADS_File", detected=anchor["time"], key="INC-1", severity="Medium"), [anchor.copy()])
        s = inv.state
        answer = who(s)
        row = s["anchors"][0]
        exact = name == "exact"
        scores = {
            "fields": all(row.get(k)==v for k,v in dict(host="lab-ws",session="27",user="demo",action="create").items()),
            "session": bool(s["links"][0]["session_candidates"]) == exact,
            "attribution": ("10.0.0.1 → demo@lab-ws" in answer) == exact and "Người thao tác chưa xác minh" in answer,
            "verdict": s["review"]["verdict"] == "CẦN XÁC MINH" and not s["review"]["eligible_for_auto_close"],
            "evidence": any(f.get("file")=="report.xlsx" and not f.get("sha256") for f in s["files"])
                        and "hash tệp" in s["review"]["gaps"],
            "time": row.get("time")=="2026-01-02T08:00:00Z",
        }
        ms = round((perf_counter()-start)*1000, 3)
        results[name] = dict(scores, ms=ms, queries=client.calls, model_tokens=0)
    return {"accuracy": {key: sum(r[key] for r in results.values())/len(results) for key in scores},
            "cases": results}
