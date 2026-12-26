"""Short-input interface for Fast Trace. No shell evaluation or persistent cache."""
import argparse
import re
import sys
from collections import deque

from soc_console_tools import Stats, handle, explain, sample
from trace_fast import run_case, render, safe, vn

def parse(line):
    line = re.sub(r'^trace\s+', '', line.strip(), flags=re.I)
    interval=re.fullmatch(r"(?:INC-?)?([0-9]{1,16})\s*(?:->|→|đến|\.\.)\s*(?:INC-?)?([0-9]{1,16})",line,re.I)
    if interval:
        first,last=map(int,interval.groups())
        if not 0<=last-first<200:raise ValueError("Dải tăng dần tối đa 200 INC.")
        return ["INC-"+str(i) for i in range(first,last+1)]
    parts = re.split(r'[\s,]+', line)
    keys = {}
    for part in parts:
        m = re.fullmatch(r'(?:INC-?)?([0-9]{1,16})', part, re.I)
        if not m:
            raise ValueError("Dùng INC-154200 hoặc 154200. Có thể nhập nhiều mã cách nhau bằng dấu cách.")
        keys["INC-"+m[1]] = None
    if len(keys)>200:
        raise ValueError("Tối đa 200 mã mỗi lượt.")
    return list(keys)

from brief import brief as compact
from operator_trace import who

def execute(keys,cache,mock=False,timeout=60,runner=run_case,stats=None):
    failures=0
    complete=True
    from connection import batch
    for state in batch(keys,lambda k:runner(k,timeout,mock)):
        if state.get("stage")=="skipped":
            print(state["target"],"chưa chạy |",state["reason"])
            continue
        complete=complete and state.get("stage")=="complete"
        cache.append(state)
        if stats is not None: stats.add(state)
        compact(state)
        if state.get("stage")=="blocked":
            print("Dừng lượt trace do quyền truy cập hoặc phiên xác thực.")
            continue
        failures=failures+1 if state.get("stage")!="complete" and not state.get("anchors") else 0
        if failures>=3:
            print("Dừng sau 3 case liên tiếp thiếu log và chưa hoàn tất.")
            return False
    return complete

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("ids",nargs="*")
    ap.add_argument("--mock",action="store_true")
    ap.add_argument("--timeout",type=float,default=60)
    ap.add_argument("--tenant")
    ap.add_argument("--environment")
    args=ap.parse_args()
    from learning import command, COMMANDS
    scope=(args.tenant,args.environment)
    if not 2<=args.timeout<=60: ap.error("timeout 2–60 giây")
    if hasattr(sys.stdout,"reconfigure"): sys.stdout.reconfigure(encoding="utf-8",errors="replace")
    cache=deque(maxlen=20)
    stats=Stats()
    if args.ids and args.ids[0].lower() in COMMANDS:
        try:
            print(command(" ".join(args.ids),cache,scope,parse,args.mock))
        except ValueError as exc:
            ap.error(str(exc))
        return 0
    if args.ids:
        try: keys=parse(" ".join(args.ids))
        except ValueError as e: ap.error(str(e))
        if args.mock: print("[MOCK] Dữ liệu giả lập")
        return 0 if execute(keys,cache,args.mock,args.timeout) and all(x["stage"]=="complete" for x in cache) else 2
    mode="MOCK - giả lập" if args.mock else "SIEM - chỉ đọc"
    print(f"AI-SOC Pro 1.0.1 | {mode} | nhập INC hoặc số | timeline | history | d | fields | login | who [user] | raw | cmd | note | ticket | stats | knowledge | gaps | similar | learn | feedback | evaluate | help | q")
    while True:
        try:
            line=input("MOCK> " if args.mock else "INC> ").strip()
            if not line: continue
            if line.lower() in ("quit","exit","q"): break
            if line.lower()=="clear":
                cache.clear()
                print("Đã bỏ kết quả trong bộ nhớ phiên.")
                continue
            match=re.fullmatch(r"(?:who|ai (?:login vào|đăng nhập vào))(?:\s+(\S+))?\??",line.rstrip("?"),re.I)
            if match:
                print(who(cache[-1],match[1] or "") if cache else "Chưa có INC.")
                continue
            if line.lower().split()[0] in ("d","raw","login","chain","src","fields","timeline","history"):

                op,_,arg=line.partition(" ")
                key=parse(arg)[0] if arg else None
                prev=next((x for x in reversed(cache) if key is None or x.get("target")==key),None)
                if prev and op.lower() in ("timeline","history"):
                    from investigation import timeline,history
                    print((timeline if op.lower()=="timeline" else history)(prev))
                elif prev and op.lower()=="fields":
                    from adaptive import field_report
                    print(field_report(prev))
                elif prev and op.lower()=="login":
                    from login_evidence import login_lines
                    print("\n".join(login_lines(prev,limit=25)))
                elif prev and op.lower()=="chain":
                    from auto_trace import lines
                    print("\n".join(lines(prev)) or "Chưa có liên kết tiến trình.")
                elif prev and op.lower()=="src":
                    print("\n".join(prev.get("observations",[])) or who(prev))
                elif prev and op.lower()=="raw": render(prev,True)
                elif prev:
                    compact(prev)
                    from auto_trace import lines
                    for extra in lines(prev)[4:]: print(extra)
                    for extra in prev.get("observations",[])[3:]:print(extra)
                    print("Trace:",prev.get("stage"),"|",len(prev.get("queries",[])),"query | raw để xem log")
                    for q in prev.get("queries",[]):
                        print(" ",q["name"],q["status"],q.get("count"),q.get("error",""),q.get("http",""))
                else: print("Không có kết quả trong 20 lượt gần nhất.")
                continue
            if line.split()[0].lower() in ("tp","bp","fp"):
                line="feedback "+line
            if line.split()[0].lower() in COMMANDS:
                print(command(line,cache,scope,parse,args.mock))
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
