"""Short-input interface for Fast Trace. No shell evaluation or persistent cache."""
import argparse
import re
import sys
from collections import deque

from soc_console_tools import Stats, handle, explain, sample
from trace_fast import run_case, render, safe, vn

def parse(line):
    line = re.sub(r'^trace\s+', '', line.strip(), flags=re.I)
    parts = re.split(r'[\s,]+', line)
    keys = {}
    for part in parts:
        m = re.fullmatch(r'(?:INC-?)?([0-9]{1,16})', part, re.I)
        if not m:
            raise ValueError("Dùng INC-1 hoặc 1. Có thể nhập nhiều mã cách nhau bằng dấu cách.")
        keys["INC-"+m[1]] = None
    if len(keys)>200:
        raise ValueError("Tối đa 200 mã mỗi lượt.")
    return list(keys)

def compact(s):
    inc=s.get("incident",{})
    review=s.get("review",{})
    key=inc.get("key") or s.get("target","?")
    print(f"{key} | {inc.get('name','?')} | {inc.get('severity','?')} | {review.get('review_queue','?')} | {s.get('stage','?')} | {s.get('seconds','?')}s")
    anchors=s.get("anchors",[])
    # Show one actual event, never join fields taken from different rows.
    a=sample(s)
    if a:
        print("  "+vn(a.get("time") or inc.get("detected"))+" UTC+7 | "+" | ".join(f"{k}={a[k]}" for k in ("host","user","pid","ppid","src","dst","port","action","status","fw_action") if a.get(k)))
        for k in ("cmd","parent","query","object"):
            if a.get(k):
                value=safe(a[k])
                print(f"  {k}: "+value[:220]+("…" if len(value)>220 else ""))
    else:
        print("  Chưa lấy được log gốc chi tiết.")
    if a.get("cmd"): print("  "+explain(a))
    if s.get("stage")!="complete":
        for w in s.get("warnings",[])[-2:]: print("  "+safe(w))
        for q in s.get("queries",[]):
            if q.get("status")=="error": print("  Query lỗi:",q.get("name"),q.get("error"))
    for signal in review.get("signals",[])[:2]: print("  "+safe(signal))
    print("  CẦN XÁC MINH | "+review.get("next_step","Kiểm tra dữ liệu gốc."))

def execute(keys,cache,mock=False,timeout=60,runner=run_case,stats=None):
    failures=0
    complete=True
    for key in keys:
        state=runner(key,timeout,mock)
        complete=complete and state.get("stage")=="complete"
        cache.append(state)
        if stats is not None: stats.add(state)
        compact(state)
        if state.get("stage")=="blocked":
            print("Dừng lượt trace do quyền truy cập hoặc phiên xác thực.")
            return False
        failures=failures+1 if state.get("stage")!="complete" and not state.get("anchors") else 0
        if failures>=3:
            print("Dừng sau 3 case liên tiếp thiếu log và chưa hoàn tất.")
            return False
    return complete

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("ids",nargs="*")
    ap.add_argument("--mock",action="store_true",default=True,help="Offline mode (always enabled)")
    ap.add_argument("--timeout",type=float,default=60)
    args=ap.parse_args()
    if not 2<=args.timeout<=60: ap.error("timeout 2–60 giây")
    if hasattr(sys.stdout,"reconfigure"): sys.stdout.reconfigure(encoding="utf-8",errors="replace")
    cache=deque(maxlen=20)
    stats=Stats()
    if args.ids:
        try: keys=parse(" ".join(args.ids))
        except ValueError as e: ap.error(str(e))
        if args.mock: print("[MOCK] Dữ liệu giả lập")
        return 0 if execute(keys,cache,args.mock,args.timeout) and all(x["stage"]=="complete" for x in cache) else 2
    mode="MOCK - giả lập" if args.mock else "SIEM - chỉ đọc"
    print(f"AI-SOC Pro 0.6 | {mode} | nhập INC hoặc số | d | cmd | note | ticket | stats | help | q")
    while True:
        try:
            line=input("MOCK> " if args.mock else "INC> ").strip()
            if not line: continue
            if line.lower() in ("quit","exit","q"): break
            if line.lower()=="clear":
                cache.clear()
                print("Đã bỏ kết quả trong bộ nhớ phiên.")
                continue
            if line.lower()=="d" or line.lower().startswith("d "):
                key=parse(line[2:])[0] if len(line)>1 else None
                prev=next((x for x in reversed(cache) if key is None or x.get("target")==key),None)
                if prev: render(prev,True)
                else: print("Không có kết quả trong 20 lượt gần nhất.")
                continue
            answer=handle(line,cache,stats,parse,args.mock)
            if answer is not None:
                print(answer)
                continue
            execute(parse(line),cache,args.mock,args.timeout,stats=stats)
        except EOFError: break
        except KeyboardInterrupt: print("\nĐã hủy lượt hiện tại.")
        except ValueError as e: print(str(e))
        except OSError as e: print("Lỗi cục bộ",type(e).__name__)
    return 0

if __name__=="__main__": sys.exit(main())
