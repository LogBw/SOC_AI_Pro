"""Local evidence summaries. Never pass memory into trace or decision."""
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from runtime_paths import backend_dir

from investigation import platform
from trace_fast import FIELDS
from decision_engine import present

ROOT = Path(__file__).resolve().parent / "knowledge"
DB = ROOT / "cases-v1.sqlite3"
COMMANDS = {"learn", "feedback", "similar", "knowledge", "gaps", "evaluate"}
TOPICS = {"linux", "windows", "authentication", "network", "file", "unknown"}
USAGE = "knowledge [INC hoặc từ khóa] | gaps [INC] | similar [INC] | feedback TP/FP/BP [INC] | learn chủ_đề [INC] | evaluate"


def terms(state):
    words = {str(state.get("category", "")).lower()}
    for row in state.get("anchors", []):
        os_name = platform(row).lower()
        if os_name != "unknown":
            words.add(os_name)
        words.update(k for k in FIELDS if present(row.get(k)))
        for key in ("os", "product", "vendor", "subsys", "provider", "action", "msgid", "process"):
            words.update(re.findall(r"\w+", str(row.get(key, "")).lower()))
    return words


def handbook(root=ROOT, library=backend_dir() / "knowledge"):
    """One reviewed topic per file. Rebuild the small index on each lookup."""
    for folder in dict.fromkeys((root, library)):
        for path in sorted((folder / "handbook").glob("*.md")):
            try:
                header, body = path.read_text(encoding="utf8").split("\n\n", 1)
                source, chapter, page, tags = header.splitlines()
                if not re.fullmatch(r"[\w .-]+\.pdf", source, re.I) or not (folder/source).is_file():
                    continue
                if not chapter.strip() or not re.fullmatch("[1-9][0-9]{0,5}", page) or not body.strip():
                    continue
                yield set(tags.lower().split()), f"{body.strip()}\nNguồn: {source}, chương {chapter}, trang {page}."
            except (OSError, ValueError):
                continue


def handbook_status():
    count = sum(1 for _ in handbook())
    return f"Handbook: {count} mục có nguồn." if count else "Handbook chưa có chỉ mục hợp lệ."


def search(words):
    hits = []
    for tags, doc in handbook():
        score = len(words & tags)
        if score:
            hits.append((score, doc))
    for topic in sorted(TOPICS):
        path = ROOT / (topic + ".md")
        if not path.is_file():
            continue
        doc = path.read_text(encoding="utf8")
        title, tags, body = doc.split("\n\n", 2)
        score = len(words.intersection(tags.split()))
        if score:
            hits.append((score, title+"\n"+body.strip()))
    if not hits:
        fallback = ROOT / "unknown.md"
        return "Không có tài liệu phù hợp. " + (fallback.read_text(encoding="utf8") if fallback.exists() else "")
    return "\n\n".join(doc for _, doc in sorted(hits, reverse=True))


def identifier(value):
    if (not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value)
            or re.search("cookie|password|secret|token|bearer|glpat-|api.key|authorization|^sk-", value, re.I)):
        raise ValueError("Chỉ dùng định danh ngắn, không nhập log hay thông tin xác thực.")
    return value


def summary(state):
    incident = state.get("incident", {})
    key = state.get("target", "")
    if not re.fullmatch(r"INC-[0-9]{1,16}", key) or incident.get("key") != key:
        raise ValueError("INC chưa khớp.")
    rows = state.get("anchors", [])
    if not rows or len({r.get("host") for r in rows}) != 1:
        raise ValueError("Cần bằng chứng của một host.")
    rule = identifier(incident.get("name"))
    host = identifier(rows[0].get("host")).lower()
    facts = set()
    for row in rows:
        facts.add("os=" + platform(row))
        for field in ("pid", "ppid", "user", "session", "src", "dst", "path", "sha256", "cmd", "auid"):
            if present(row.get(field)):
                facts.add("có_" + field)
        for name, allowed in (
            ("action", "login logout start stop execute open read write create delete connect access"),
            ("status", "success failure failed denied allowed"),
            ("msgid", "4624 4625 4688 1 3 11"),
        ):
            value = str(row.get(name, "")).lower()
            if value in allowed.split():
                facts.add(name + "=" + value)
    for link in state.get("links", []):
        if link.get("session_candidates"):
            facts.add("session_mơ_hồ" if link.get("ambiguous") else "ứng_viên_session")
    patterns = {identifier(m["pattern"]) for m in state.get("assessment", {}).get("matches", []) if m.get("pattern")}
    behavior = ",".join(sorted(patterns or {x for x in facts if x.startswith(("action=", "msgid="))}))
    if not behavior:
        raise ValueError("Thiếu hành vi xác định.")
    return key, rule, host, behavior, facts


SCHEMA = """CREATE TABLE cases(
tenant TEXT, environment TEXT, incident TEXT, rule TEXT, host TEXT, behavior TEXT,
kind TEXT, label TEXT, evidence TEXT, analyst TEXT, facts TEXT,
confirmed_at TEXT DEFAULT CURRENT_TIMESTAMP,
PRIMARY KEY(tenant,environment,incident,rule,host,behavior,kind))"""


def memory(state, scope, op, label="", ask=input, db=DB):
    if not all(scope) or len(scope) != 2:
        raise ValueError("Khởi động với --tenant ID --environment ID.")
    tenant, env = map(identifier, scope)
    key, rule, host, behavior, facts = summary(state)
    if state.get("mock") is not False:
        raise ValueError("Không dùng bộ nhớ thật với MOCK hoặc nguồn chưa rõ.")
    if op == "similar":
        if not db.is_file():
            return "Chưa có bộ nhớ."
        with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro", uri=True)) as conn:
            check_version(conn)
            rows = conn.execute("""SELECT incident,rule,host,kind,label,evidence,facts,confirmed_at
                FROM cases WHERE tenant=? AND environment=? AND incident<>? AND behavior=?
                ORDER BY (rule=?) DESC,(host=?) DESC,confirmed_at DESC LIMIT 5""",
                (tenant, env, key, behavior, rule, host)).fetchall()
        output = []
        for old, old_rule, old_host, kind, value, ref, encoded, date in rows:
            now = facts | {"rule="+rule, "host="+host}
            prior = set(json.loads(encoded)) | {"rule="+old_rule, "host="+old_host}
            def show(items):
                return ", ".join(sorted(items)) or "—"
            output.append(f"{old} {kind}={value} {ref} UTC {date}\n"
                          f"Giống: {behavior}, {show(now & prior)}\n"
                          f"Khác, chỉ thấy ở {key}: {show(now-prior)} | chỉ thấy ở {old}: {show(prior-now)}")
        return ("Chỉ tham khảo. So sánh dấu hiệu, không xác nhận cùng user, IP hay nội dung. Kiểm tra lại chứng cứ.\n"
                + "\n".join(output)) if output else "Không có case tương tự."
    if op not in ("feedback", "learn") or label not in ({"TP","FP","BP"} if op == "feedback" else TOPICS):
        raise ValueError(USAGE)
    if (state.get("stage") != "complete" or state.get("sample_limited") or state.get("unverified_uuid_rows")):
        raise ValueError("Trace chưa đủ để lưu.")
    if op == "learn":
        print((ROOT / (label+".md")).read_text(encoding="utf8"))
    analyst = identifier(ask("ID analyst: ").strip())
    ref = ask("Mã bằng chứng EV-123 hoặc T-123: ").strip()
    if not re.fullmatch(r"(EV|T|TICKET|CASE)-[0-9]{1,20}", ref):
        raise ValueError("Mã bằng chứng không hợp lệ.")
    if ask(f"{tenant}/{env} {key} {rule} {host} {behavior} {op}={label} {analyst} {ref}. Xác nhận cập nhật YES: ").strip() != "YES":
        return "Đã hủy."
    new = not db.exists()
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        if new and not conn.execute("SELECT 1 FROM sqlite_master").fetchone():
            conn.execute(SCHEMA)
            conn.execute("PRAGMA user_version=1")
        check_version(conn)
        conn.execute("""INSERT OR REPLACE INTO cases
            (tenant,environment,incident,rule,host,behavior,kind,label,evidence,analyst,facts)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (tenant, env, key, rule, host, behavior, op, label, ref, analyst, json.dumps(sorted(facts))))
    return "Đã lưu xác nhận cục bộ."


def check_version(conn):
    if conn.execute("PRAGMA user_version").fetchone()[0] != 1:
        raise ValueError("Sai phiên bản DB. Dừng ghi để kiểm tra và sao lưu.")


def command(line, cache, scope, parse, mock=False, ask=input, db=DB):
    op, *args = line.split()
    op = op.lower()
    if op == "evaluate":
        from learning_eval import evaluate
        return json.dumps(evaluate(), ensure_ascii=False)
    if op == "knowledge" and args and not re.fullmatch(r"(INC-?)?\d+", args[0], re.I):
        words = set(re.findall(r"\w+", " ".join(args).lower()))
        words.update(k for k, names in FIELDS.items() if set(names).intersection(args))
        return search(words)
    label = ""
    if op in ("feedback", "learn"):
        if not args:
            raise ValueError(USAGE)
        label = args.pop(0)
        label = label.upper() if op == "feedback" else label.lower()
    ids = parse(args[0]) if args else []
    if len(args)>1 or len(ids)>1:
        raise ValueError(USAGE)
    state = next((s for s in reversed(cache) if not ids or s.get("target")==ids[0]), None)
    if state is None:
        if op == "gaps" and not ids:
            return handbook_status()+" Chưa có INC."
        raise ValueError("Chưa có INC trong phiên. " + USAGE)
    if op == "knowledge":
        return search(terms(state))
    if op == "gaps":
        missing = state.get("review", {}).get("gaps", [])
        return handbook_status()+" Thiếu: " + (", ".join(missing) or "chưa ghi nhận") + "\n" + search(terms(state))
    if mock:
        raise ValueError("MOCK — không lưu nhãn hoặc đọc bộ nhớ thật.")
    try:
        return memory(state, scope, op, label, ask, db)
    except (sqlite3.Error, OSError, json.JSONDecodeError) as exc:
        raise ValueError("Lỗi bộ nhớ cục bộ: " + type(exc).__name__) from exc
