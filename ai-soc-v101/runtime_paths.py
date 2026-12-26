"""Side-by-side app directory. Reuse only the existing local SIEM connector."""
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent


def backend_dir():
    return HERE.parent/"ai-soc" if HERE.name=="ai-soc-v101" else HERE


def enable_backend():
    folder=backend_dir()
    for name in ("mp_readonly.py","trace_incident.py"):
        if not (folder/name).is_file():
            raise FileNotFoundError(name)
    if HERE!=folder:
        sys.path.insert(1,str(folder))
    return folder
