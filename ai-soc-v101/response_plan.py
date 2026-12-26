"""Manual-only containment & incident response plan generator (never executes write actions)."""
from __future__ import annotations

import json
import os
from pathlib import Path
from runtime_paths import backend_dir

DEFAULT_SHARED_ACCOUNTS = {"root", "administrator", "svc_ops", "admin_ops", "system"}


def load_shared_accounts(root: Path | None = None) -> set[str]:
    accounts = set(DEFAULT_SHARED_ACCOUNTS)
    env_val = os.environ.get("SOC_SHARED_ACCOUNTS", "")
    accounts.update(x.strip().lower() for x in env_val.split(",") if x.strip())
    cfg = (root or backend_dir()) / "knowledge" / "shared_accounts.json"
    if cfg.is_file():
        try:
            data = json.loads(cfg.read_text(encoding="utf-8"))
            if isinstance(data, list):
                accounts.update(str(x).strip().lower() for x in data if x)
        except (OSError, json.JSONDecodeError, TypeError):
            pass
    return accounts


def _has_malicious_ti(ti_results: list[dict]) -> list[str]:
    bad: list[str] = []
    for entry in ti_results:
        for f in entry.get("findings", []):
            if f.get("verdict") in ("malicious", "suspicious"):
                bad.append(f"{entry['type']}:{entry['value']} ({f.get('source')}:{f.get('verdict')})")
    return bad


def build_response_plan(state: dict, forensics: dict | None = None,
                        ti_results: list[dict] | None = None,
                        cross_source: dict | None = None) -> dict:
    """Generate a human-gated, strictly non-executing response plan from collected evidence."""
    forensics = forensics or {}
    ti_results = ti_results or []
    cross_source = cross_source or {}

    inc = state.get("incident", {})
    sev = str(inc.get("severity", "")).lower()
    anchors = state.get("anchors", [])
    hosts = sorted({a["host"] for a in anchors if a.get("host")})
    users = sorted({a["user"] for a in anchors if a.get("user") and not str(a["user"]).lower().startswith("unknown(")})
    platforms = state.get("platforms", [])

    techs = forensics.get("mitre_techniques", [])
    high_techs = [t for t in techs if t.get("severity") in ("critical", "high")]
    bad_ti = _has_malicious_ti(ti_results)
    decoded = forensics.get("decoded_payloads", [])

    if any(t.get("severity") == "critical" for t in techs) or (sev in ("critical", "high") and (bad_ti or decoded)):
        urgency = "IMMEDIATE_REVIEW"
    elif high_techs or bad_ti or sev in ("high", "critical"):
        urgency = "PRIORITY_CONTAINMENT_CHECK"
    else:
        urgency = "INVESTIGATE_BEFORE_ACTION"

    actions: list[dict] = []

    if hosts and (high_techs or bad_ti or decoded):
        is_linux = "Linux" in platforms
        actions.append({
            "step": "host_isolation",
            "mode": "MANUAL_ONLY",
            "targets": hosts,
            "reason": "Phát hiện kỹ thuật rủi ro cao / payload giải mã hoặc IOC nghi vấn.",
            "suggested_commands": (
                ["# EDR Console: Isolate Host -> " + ", ".join(hosts),
                 "# Nếu cần cô lập khẩn cấp ở host Linux (giữ phiên quản trị nếu qua console): kiểm tra kết nối hiện tại bằng `ss -tunap` trước khi chặn."]
                if is_linux else
                ["# EDR Console: Isolate Host -> " + ", ".join(hosts),
                 "# Thu thập volatile state trước khi tắt/cô lập: `tasklist /v` & `netstat -ano`"]
            ),
            "rollback": "Gỡ cách ly trên EDR Console sau khi hoàn tất xác minh và xử lý.",
        })

    if users:
        shared_set = load_shared_accounts()
        shared = [u for u in users if u.lower() in shared_set]
        personal = [u for u in users if u.lower() not in shared_set]
        if shared:
            actions.append({
                "step": "identity_verification_before_lock",
                "mode": "MANUAL_ONLY",
                "targets": shared,
                "reason": "Tài khoản chung/đặc quyền: KHÔNG khóa hàng loạt trước khi định danh người thao tác thật.",
                "suggested_commands": [
                    "Đối chiếu Jump Host / PAM / VPN để xác định user cá nhân đăng nhập vào " + ", ".join(shared),
                    "Nếu xác nhận bị lạm dụng: thu hồi phiên SSH/RDP hiện hành và xoay mật khẩu/key trong PAM.",
                ],
                "rollback": "Cấp lại quyền phiên PAM sau khi đổi credential.",
            })
        if personal:
            actions.append({
                "step": "account_session_review",
                "mode": "MANUAL_ONLY",
                "targets": personal,
                "reason": "Rà soát phiên đăng nhập và thu hồi token nếu xác nhận bất thường.",
                "suggested_commands": [
                    f"Kiểm tra phiên đăng nhập gần nhất của {', '.join(personal)} và thu hồi session/token trên IAM/AD/VPN nếu trái phép.",
                ],
                "rollback": "Mở khóa tài khoản qua quy trình IAM sau khi xác minh với chủ tài khoản.",
            })

    if bad_ti:
        actions.append({
            "step": "ioc_blocking",
            "mode": "MANUAL_ONLY",
            "targets": bad_ti,
            "reason": "IOC công khai có cảnh báo TI (đã lọc bỏ IP nội bộ và whitelist).",
            "suggested_commands": [
                "Chặn egress IOC công khai trên Firewall/Proxy/DNS Sinkhole sau khi đối chiếu tác động dịch vụ.",
            ],
            "rollback": "Gỡ khỏi blocklist nếu phát hiện false positive.",
        })

    if not actions:
        actions.append({
            "step": "evidence_verification",
            "mode": "MANUAL_ONLY",
            "targets": hosts or [inc.get("key") or state.get("target", "?")],
            "reason": "Chưa đủ tín hiệu rủi ro cao để đề xuất cô lập; tiếp tục xác minh các trường thiếu.",
            "suggested_commands": [
                "Bổ sung các trường còn thiếu: " + (", ".join(state.get("outstanding", [])) or "đối chiếu chủ sở hữu tác vụ/nghiệp vụ"),
            ],
            "rollback": "Không áp dụng.",
        })

    return {
        "execution": "MANUAL_ONLY",
        "eligible_for_auto_close": False,
        "urgency": urgency,
        "signals_summary": {
            "mitre_count": len(techs),
            "decoded_payloads": len(decoded),
            "ti_hits": len(bad_ti),
            "cross_sources": list(cross_source.get("sources", {}).keys()),
        },
        "actions": actions,
    }
