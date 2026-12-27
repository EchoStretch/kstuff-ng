#!/usr/bin/env python3
"""Summarize and triage klog / kstuff_p3.log captures for kstuff-ng 14.xx.

Splits multi-boot appended logs into sessions, extracts firmware/build
metadata, tracks the alias-L2 FPKG install and rest-mode timelines, and flags
known issue signatures to speed up triage for maintainers and testers.

Usage:
    analyze_kstuff_log.py [--json] LOG_FILE [LOG_FILE...]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

_RE_LEADING_TS = re.compile(r"^\s*(\d+(?:\.\d+)?)\s+")
_RE_FWVER = re.compile(r"DIAG fwver=0x([0-9a-fA-F]+)")
_RE_RESIDENT_PROBE = re.compile(
    r"fpkg-resume:\s+resident probe enter fw=([0-9a-fA-F]+).*?resident probe return=0x([0-9a-fA-F]+)"
)
_RE_PROBE_FW = re.compile(r"fpkg-resume:\s+resident probe enter fw=([0-9a-fA-F]+)")
_RE_PROBE_RET = re.compile(r"fpkg-resume:\s+resident probe return=0x([0-9a-fA-F]+)")
_RE_P3_START = re.compile(
    r"DIAG P3 relay start \(deny=(\d+)\s+noxo=(\d+)\s+writer=(\d+)\s+klog=(\d+)\)"
)
_RE_P3_FSELF = re.compile(
    r"DIAG P3 fself hdr=(\d+)\s+auth=(\d+)\s+seg=(\d+)\s+blk=(\d+)\s+mblk=(\d+)\s+"
    r"tries=(\d+)\s+deny=(\d+)\s+native=(\d+)\s+alias=(\d+)\s+fin=(\d+)\s+live=(\d+)\s+"
    r"last_fail=0x([0-9a-fA-F]+)"
)
_RE_P3_XO_SUMMARY = re.compile(
    r"DIAG P3 xo eligible=(\d+)\s+listed=(\d+)\s+present=(\d+)"
)
_RE_P3_WATCH = re.compile(
    r"DIAG P3 watch stuck=(\d+).*?strands=(\d+)"
)
_RE_WORKER_RESULT = re.compile(
    r"worker nonce=([0-9a-fA-F]+)\s+marker=0x([0-9a-fA-F]+)\s+status=(\d+)\s+index=(\d+)"
)
_RE_GATE_RETRY = re.compile(r"gate race retry (\d+) readback:\s*(.+)$")
_RE_GATE_MISMATCH = re.compile(r"gate readback mismatch:\s*(.+)$")
_RE_INSTALL_MS = re.compile(r"DIAG INSTALL result=(-?\d+)\s+total_ms=(\d+)")
_RE_VERIFY_XO = re.compile(r"P3 verify xo id=(\d+)\s+n=(\d+)\s+v=0x([0-9a-fA-F]+)")
_RE_STORERIF_ERR = re.compile(r"sceRifManagerStoreRif\(\)\s+ret\s*=\s*(?:0x)?([0-9a-fA-F]+)")
_RE_ENTITLEMENT_ERR = re.compile(r"sceRifManagerEntitlementStat\(\)\s+ret\s*=\s*(?:0x)?([0-9a-fA-F]+)")
_RE_VERIFY_IMAGE_ERR = re.compile(r"verify_ppr_sblock_100\(\).*verify error=0x([0-9a-fA-F]+)")
_RE_NMOUNT_ERR = re.compile(r"nmount\(\) failed\.\s*(\S+)\s+0x([0-9a-fA-F]+)")
_RE_PLTAUTH_ERR = re.compile(r"pltAuthSmVeriR1C2GenR2\(\d+\)\s+retVal\s+(-?\d+)")
_RE_REGISTER_KEY_ERR = re.compile(r"registerMountKey\(\d+\)\s+ret\s+(-?\d+)")
_RE_CLEAR_KEY_ERR = re.compile(r"sceSblPfsClearKey\(\d+\)\s+ret\s+(-?\d+)")
_RE_SIGSEGV_FAULT = re.compile(r"#\s*fault address:\s*([0-9a-fA-F]+)")
_RE_SIGSEGV_RIP_OFF = re.compile(r"#\s*rip offset:\s*(.+)$")


@dataclass
class SessionReport:
    """Structured diagnostic summary for a single boot/payload session."""

    index: int
    line_count: int
    firmware: str | None = None
    resident_probe_return: str | None = None
    p3_config: dict[str, int] | None = None
    has_fastrace_diag: bool = False
    install_stages: list[str] = field(default_factory=list)
    install_succeeded: bool = False
    install_failed: bool = False
    install_total_ms: int | None = None
    gate_retries: int = 0
    gate_mismatch: str | None = None
    resume_events: list[str] = field(default_factory=list)
    p3_fself_last: dict[str, str | int] | None = None
    p3_xo_summary: dict[str, int] | None = None
    p3_verify_xo_unlisted: int = 0
    p3_verify_xo_values: list[str] = field(default_factory=list)
    p3_watch_stuck: int = 0
    p3_watch_strands: int = 0
    findings: list[dict[str, str]] = field(default_factory=list)
    last_lines: list[str] = field(default_factory=list)


def _add_finding(
    session: SessionReport, code: str, issue_hint: str, detail: str
) -> None:
    """Append a unique finding by code + detail to avoid log-spam duplicates."""
    for existing in session.findings:
        if existing["code"] == code and existing["detail"] == detail:
            return
    session.findings.append(
        {"code": code, "issue_hint": issue_hint, "detail": detail}
    )


def split_sessions(lines: list[str]) -> list[list[str]]:
    """Split an appended log into sessions on kstuff startup banners."""
    sessions: list[list[str]] = []
    current: list[str] = []
    for line in lines:
        if "args ok rwpair=" in line and current:
            sessions.append(current)
            current = [line]
        else:
            current.append(line)
    if current:
        sessions.append(current)
    return sessions


def _record_stage(stages: list[str], name: str) -> None:
    if not stages or stages[-1] != name:
        stages.append(name)


def _check_install_stall(
    session: SessionReport, last_stage: str | None, *, is_resume: bool
) -> None:
    if last_stage in ("race_writable", "race_rx", "gate_race_retry"):
        code = "resume_install_stalled_before_worker" if is_resume else "install_stalled_before_worker"
        hint = "Issues #1 / #32 (rest-mode resume)" if is_resume else "Issues #1 / #32"
        _add_finding(
            session,
            code,
            hint,
            f"Log ended during alias-L2 install at stage '{last_stage}' before invoke_worker",
        )
    elif last_stage == "invoke_worker":
        _add_finding(
            session,
            "install_stalled_in_worker",
            "Issue #6 (case A)",
            "Log ended after invoke_worker without worker status line",
        )


def analyze_session(index: int, lines: list[str]) -> SessionReport:
    """Extract milestones, counters, and issue signatures from one session."""
    report = SessionReport(index=index, line_count=len(lines))
    last_stage_before_end: str | None = None
    in_install_cycle = False
    cycle_is_resume = False
    saw_eicv = False
    saw_watchdog_underflow = False
    segv_fault: str | None = None
    segv_rip: str | None = None

    for raw in lines:
        line = raw.strip()
        if not line:
            continue

        if m := _RE_FWVER.search(line):
            report.firmware = m.group(1).lower()
        elif m := _RE_PROBE_FW.search(line):
            if not report.firmware:
                report.firmware = m.group(1).lower()

        if m := _RE_PROBE_RET.search(line):
            report.resident_probe_return = f"0x{m.group(1).lower()}"

        if m := _RE_P3_START.search(line):
            report.p3_config = {
                "deny": int(m.group(1)),
                "noxo": int(m.group(2)),
                "writer": int(m.group(3)),
                "klog": int(m.group(4)),
            }

        if "DIAG RACE " in line or "DIAG ALIASREAD " in line:
            report.has_fastrace_diag = True

        # Alias-L2 install timeline (can run at boot and again on resume)
        if "validation begin" in line:
            in_install_cycle = True
            cycle_is_resume = report.install_succeeded
            _record_stage(report.install_stages, "validation_begin")
            last_stage_before_end = "validation_begin"
        if "race writable test" in line:
            in_install_cycle = True
            _record_stage(report.install_stages, "race_writable")
            last_stage_before_end = "race_writable"
        if "writable alias verified" in line:
            _record_stage(report.install_stages, "race_rx")
            last_stage_before_end = "race_rx"
        if m := _RE_GATE_RETRY.search(line):
            report.gate_retries = max(report.gate_retries, int(m.group(1)))
            _record_stage(report.install_stages, "gate_race_retry")
            last_stage_before_end = "gate_race_retry"
        if m := _RE_GATE_MISMATCH.search(line):
            report.gate_mismatch = m.group(1)
            report.install_failed = True
            in_install_cycle = False
            _record_stage(report.install_stages, "gate_mismatch")
        if "invoke worker" in line:
            _record_stage(report.install_stages, "invoke_worker")
            last_stage_before_end = "invoke_worker"
        if m := _RE_WORKER_RESULT.search(line):
            _record_stage(report.install_stages, f"worker_status_{m.group(3)}")
            if m.group(3) != "0":
                report.install_failed = True
                in_install_cycle = False
        if "FPKG patch installed successfully" in line:
            report.install_succeeded = True
            in_install_cycle = False
            _record_stage(report.install_stages, "installed")
        if "FPKG patch installation failed" in line:
            report.install_failed = True
            in_install_cycle = False
            _record_stage(report.install_stages, "failed")
        if m := _RE_INSTALL_MS.search(line):
            report.install_total_ms = int(m.group(2))
            if int(m.group(1)) == 0:
                report.install_succeeded = True
                in_install_cycle = False

        # Rest-mode transitions
        if "fpkg-resume:" in line and not _RE_PROBE_FW.search(line) and "resident probe return=" not in line and "gate prepared;" not in line:
            if any(
                tok in line
                for tok in (
                    "security_flags",
                    "retained FPKG mounts",
                    "no retained FPKG mounts",
                    "request=0x",
                    "validation",
                    "app swap",
                    "reuse resident patch",
                )
            ):
                if len(report.resume_events) < 25:
                    report.resume_events.append(line)

        # P3 FSELF / XO stats
        if m := _RE_P3_FSELF.search(line):
            report.p3_fself_last = {
                "hdr": int(m.group(1)),
                "auth": int(m.group(2)),
                "seg": int(m.group(3)),
                "blk": int(m.group(4)),
                "mblk": int(m.group(5)),
                "tries": int(m.group(6)),
                "deny": int(m.group(7)),
                "native": int(m.group(8)),
                "alias": int(m.group(9)),
                "fin": int(m.group(10)),
                "live": int(m.group(11)),
                "last_fail": f"0x{m.group(12).lower()}",
            }
        if m := _RE_P3_XO_SUMMARY.search(line):
            report.p3_xo_summary = {
                "eligible": int(m.group(1)),
                "listed": int(m.group(2)),
                "present": int(m.group(3)),
            }
        if m := _RE_VERIFY_XO.search(line):
            n_val = int(m.group(2))
            v_hex = f"0x{m.group(3).lower()}"
            if v_hex not in report.p3_verify_xo_values:
                report.p3_verify_xo_values.append(v_hex)
            if n_val == 65535:
                report.p3_verify_xo_unlisted += 1
        if m := _RE_P3_WATCH.search(line):
            report.p3_watch_stuck = max(report.p3_watch_stuck, int(m.group(1)))
            report.p3_watch_strands = max(report.p3_watch_strands, int(m.group(2)))
            age_m = re.search(r"age_ms=(\d+)", line)
            if age_m and int(age_m.group(1)) >= 1_000_000_000:
                saw_watchdog_underflow = True

        # Known error signatures
        if m := _RE_STORERIF_ERR.search(line):
            _add_finding(
                report,
                "rif_store_failed",
                "Issues #16 / #19",
                f"sceRifManagerStoreRif() ret = 0x{m.group(1).lower()}",
            )
        if m := _RE_ENTITLEMENT_ERR.search(line):
            _add_finding(
                report,
                "entitlement_stat_failed",
                "Issues #16 / #19",
                f"sceRifManagerEntitlementStat() ret = 0x{m.group(1).lower()}",
            )
        if m := _RE_VERIFY_IMAGE_ERR.search(line):
            saw_eicv = True
            _add_finding(
                report,
                "pfs_verify_eicv",
                "Issue #5",
                f"verify_ppr_sblock_100 verify error=0x{m.group(1).lower()}",
            )
        if m := _RE_NMOUNT_ERR.search(line):
            if saw_eicv:
                _add_finding(
                    report,
                    "pfs_nmount_failed",
                    "Issue #5",
                    f"nmount failed on {m.group(1)} with 0x{m.group(2).lower()}",
                )
        if m := _RE_PLTAUTH_ERR.search(line):
            _add_finding(
                report,
                "pltauth_resume_error",
                "Issue #6",
                f"pltAuthSmVeriR1C2GenR2 retVal {m.group(1)}",
            )
        if m := _RE_REGISTER_KEY_ERR.search(line):
            _add_finding(
                report,
                "register_mount_key_failed",
                "Issue #11",
                f"registerMountKey ret {m.group(1)}",
            )
        if m := _RE_CLEAR_KEY_ERR.search(line):
            _add_finding(
                report,
                "clear_key_failed",
                "Issues #26 / #27 / upstream #105",
                f"sceSblPfsClearKey ret {m.group(1)}",
            )
        if m := _RE_SIGSEGV_FAULT.search(line):
            segv_fault = f"0x{m.group(1).lower()}"
        if m := _RE_SIGSEGV_RIP_OFF.search(line):
            segv_rip = m.group(1).strip()

    # Post-scan structural findings
    if segv_fault is not None:
        detail = f"SIGSEGV fault={segv_fault}" + (f" ({segv_rip})" if segv_rip else "")
        _add_finding(report, "user_sigsegv", "Issue #22 / crash triage", detail)

    if in_install_cycle:
        _check_install_stall(report, last_stage_before_end, is_resume=cycle_is_resume)

    if report.gate_mismatch:
        _add_finding(
            report,
            "gate_readback_mismatch",
            "Issue #1",
            f"GET_MMU gate readback mismatch: {report.gate_mismatch}",
        )

    if report.p3_verify_xo_unlisted > 0:
        _add_finding(
            report,
            "p3_xo_unlisted",
            "Issue #20",
            f"P3 verify xo logged n=65535 {report.p3_verify_xo_unlisted}x (word8 values: {', '.join(report.p3_verify_xo_values)})",
        )

    if saw_watchdog_underflow:
        _add_finding(
            report,
            "p3_watchdog_tsc_underflow",
            "Fixed in v0.1.5 / PR #21",
            f"age_ms >= 1e9 underflow detected (stuck={report.p3_watch_stuck}); build predates PR #21",
        )
    elif report.p3_watch_stuck > 0 or report.p3_watch_strands > 0:
        _add_finding(
            report,
            "p3_watchdog_triggered",
            "P3 lock contention / hang",
            f"stuck={report.p3_watch_stuck}, strands={report.p3_watch_strands}",
        )

    if report.p3_fself_last and report.p3_fself_last["last_fail"] != "0x0":
        _add_finding(
            report,
            "p3_nonzero_last_fail",
            "P3 FSELF failure",
            f"DIAG P3 fself last_fail={report.p3_fself_last['last_fail']}",
        )

    non_empty = [ln.strip() for ln in lines if ln.strip()]
    report.last_lines = non_empty[-3:]
    return report


def analyze_file(path: Path) -> list[SessionReport]:
    """Read a log file and return session reports."""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    sessions = split_sessions(lines)
    return [analyze_session(i + 1, sess) for i, sess in enumerate(sessions)]


def format_text(path: Path, sessions: list[SessionReport]) -> str:
    """Format session reports as human-readable text."""
    out: list[str] = [f"=== {path} ({len(sessions)} session(s)) ==="]
    for s in sessions:
        fw = s.firmware or "unknown"
        p3 = (
            f"deny={s.p3_config['deny']} noxo={s.p3_config['noxo']}"
            if s.p3_config
            else "none"
        )
        install_state = (
            "ok"
            if s.install_succeeded
            else ("failed" if s.install_failed else "incomplete/none")
        )
        if s.install_total_ms is not None:
            install_state += f" ({s.install_total_ms} ms)"
        out.append(
            f"Session {s.index}: lines={s.line_count} fw={fw} p3=({p3}) "
            f"fastrace={s.has_fastrace_diag} install={install_state}"
        )
        if s.install_stages:
            out.append(f"  install stages: {' -> '.join(s.install_stages)}")
        if s.p3_fself_last:
            f = s.p3_fself_last
            out.append(
                f"  fself: hdr={f['hdr']} auth={f['auth']} seg={f['seg']} "
                f"blk={f['blk']} mblk={f['mblk']} deny={f['deny']} "
                f"fin={f['fin']} live={f['live']} last_fail={f['last_fail']}"
            )
        if s.p3_xo_summary:
            x = s.p3_xo_summary
            out.append(
                f"  xo summary: eligible={x['eligible']} listed={x['listed']} present={x['present']}"
            )
        for finding in s.findings:
            out.append(
                f"  [!] {finding['code']} ({finding['issue_hint']}): {finding['detail']}"
            )
    return "\n".join(out)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Summarize and triage klog / kstuff_p3.log captures."
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    parser.add_argument("files", nargs="+", help="Log file(s) to inspect.")
    args = parser.parse_args(argv[1:])

    all_results: list[dict[str, object]] = []
    for file_arg in args.files:
        path = Path(file_arg)
        if not path.is_file():
            print(f"[-] File not found: {path}", file=sys.stderr)
            return 1
        sessions = analyze_file(path)
        if args.json:
            all_results.append(
                {"file": str(path), "sessions": [asdict(s) for s in sessions]}
            )
        else:
            print(format_text(path, sessions))
    if args.json:
        print(json.dumps(all_results, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
