"""Offline prerequisite check. Does not import clients or read secrets."""
import ast
import sys
from pathlib import Path

def check(root):
    issues=[]
    for name in ("trace_incident.py","mp_readonly.py"):
        f=root/name
        if not f.is_file():
            issues.append("MISSING "+name)
            continue
        try:
            tree=ast.parse(f.read_bytes())
            found={node.name for node in ast.walk(tree) if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef))}
            if name=="trace_incident.py":
                for method in ("create_mp_client","search_events_window","find_incident_by_key"):
                    if method not in found: issues.append("CHECK "+name+" / "+method)
        except (OSError,SyntaxError,ValueError):
            issues.append("CHECK "+name)
    if not (root/".env").is_file():
        issues.append("CHECK .env or approved environment settings (values not read)")
    return issues

if __name__=="__main__":
    print("AI-SOC Pro 1.0 | Offline preflight | Python",sys.version.split()[0])
    from runtime_paths import backend_dir
    issues=check(backend_dir())
    if sys.version_info<(3,10): issues.append("Python 3.10+ required")
    for issue in issues: print(issue)
    print("Review prerequisites" if issues else "Files detected. Live access and authentication not tested.")
    sys.exit(2 if issues else 0)
