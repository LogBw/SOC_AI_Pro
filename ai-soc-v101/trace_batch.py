"""Sequential read-only trace queue. Explicit incident IDs, no automatic case edits."""
import argparse
import json
import re
import sys
import time
from collections import Counter
from pathlib import Path

from trace_fast import run_case

ID=re.compile(r"INC-[0-9]+",re.I)


def parse_ids(values):
    result=[]
    for token in values:
        key=token.strip().upper()
        if not key: continue
        if not ID.fullmatch(key): raise ValueError("Chỉ chấp nhận mã INC dạng INC-123456")
        if key not in result: result.append(key)
    if not result or len(result)>200: raise ValueError("Cần 1–200 incident khác nhau")
    return result


def batch(ids, timeout=60, mock=False, runner=run_case, emit=print, save=None):
    counts=Counter()
    total=time.monotonic()
    done=0
    empty_failures=0
    if mock: emit("[MOCK — dữ liệu giả lập, không phải SIEM]")
    for key in ids:
        state=runner(key, timeout, mock)
        inc=state.get("incident",{})
        review=state.get("review",{})
        q=review.get("review_queue","VERIFY_EVIDENCE")
        stage=state.get("stage","partial")
        counts[q]+=1
        done+=1
        if save:
            save(state)
        empty_failures=empty_failures+1 if stage!="complete" and not state.get("anchors") else 0
        emit(f"{key} | {inc.get('name','chưa xác minh')} | {inc.get('severity','chưa xác minh')} | {q} | {stage} | {state.get('seconds','?')}s | Q={len(state.get('queries',[]))} | AI=0")
        if state.get("triage"): emit(" → ".join(state["triage"]))
        if stage=="blocked":
            emit("Dừng hàng đợi: lỗi quyền/phiên xác thực hoặc read-only.")
            break
        if empty_failures>=3:
            emit("Dừng hàng đợi: 3 case liên tiếp không có log gốc và trace không hoàn tất.")
            break
    emit(f"Đã chạy {done}/{len(ids)} case | {time.monotonic()-total:.2f}s | "+", ".join(f"{k}: {v}" for k,v in counts.items()))
    return done,counts


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("incidents",nargs="*")
    ap.add_argument("--file",type=Path,help="File text chỉ chứa các mã INC cách nhau bởi dấu cách, dấu phẩy hoặc xuống dòng")
    ap.add_argument("--timeout",type=float,default=60)
    ap.add_argument("--mock",action="store_true")
    ap.add_argument("--out",type=Path,help="File JSONL cục bộ mới; chứa bằng chứng đã thu thập, không tự gửi ra ngoài")
    a=ap.parse_args()
    if not 2<=a.timeout<=60: ap.error("timeout phải từ 2 đến 60 giây")
    try:
        values=list(a.incidents)
        if a.file: values.extend(re.split(r"[\s,]+",a.file.read_text(encoding="utf-8-sig")))
        ids=parse_ids(values)
    except (ValueError,OSError) as e:
        ap.error(type(e).__name__+": kiểm tra danh sách INC")
    if hasattr(sys.stdout,"reconfigure"): sys.stdout.reconfigure(encoding="utf-8",errors="replace")
    try:
        if a.out:
            if a.out.suffix.lower()!=".jsonl": ap.error("--out cần đuôi .jsonl")
            with a.out.open("x",encoding="utf-8") as f:
                def save(s):
                    f.write(json.dumps(s,ensure_ascii=False)+"\n")
                    f.flush()
                done,counts=batch(ids,a.timeout,a.mock,save=save)
        else:
            done,counts=batch(ids,a.timeout,a.mock)
    except OSError:
        print("Không tạo được file kết quả mới, không ghi đè file hiện có.")
        return 2
    except KeyboardInterrupt:
        print("Đã dừng hàng đợi.")
        return 130
    return 2 if done<len(ids) or counts["BLOCKED"] else 0


if __name__=="__main__": sys.exit(main())
