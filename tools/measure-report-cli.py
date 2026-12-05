"""Measure one Windows WebAudit CLI run. Usage: python measure-report-cli.py EXE LOG NEW_DIR analysis|bundle"""
import csv
import ctypes
import hashlib
import json
import platform
import subprocess
import sys
import time
from pathlib import Path
from ctypes import wintypes


class ProcessMemory(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
        (name, ctypes.c_size_t) for name in (
            "peak_working_set", "working_set", "peak_paged_pool", "paged_pool",
            "peak_nonpaged_pool", "nonpaged_pool", "pagefile", "peak_pagefile",
        )
    ]


def measure(exe, source, dest, mode):
    dest.mkdir(parents=True, exist_ok=False)
    report = dest / "report"
    args = [exe, source]
    if mode == "bundle":
        args += ["--report-dir", report]
    marks = {}
    peak_spool = 0
    stages = ["suspicious-requests.csv", "related-requests.csv", "detections.csv",
              "report.json", "technical-report.html", "manifest.json"]
    start = time.monotonic()
    with (dest / "stdout.txt").open("wb") as out, (dest / "stderr.txt").open("wb") as err:
        with subprocess.Popen(args, stdout=out, stderr=err) as proc:
            while proc.poll() is None:
                elapsed = time.monotonic() - start
                for path in report.glob(".requests-*"):
                    try:
                        with path.open("rb") as spool:
                            spool.seek(0, 2)
                            peak_spool = max(peak_spool, spool.tell())
                    except FileNotFoundError:
                        pass
                for stage in stages:
                    if stage not in marks and (report / stage).exists():
                        marks[stage] = round(elapsed, 3)
                time.sleep(0.1)
            seconds = time.monotonic() - start
            memory = ProcessMemory()
            memory.cb = ctypes.sizeof(memory)
            if not ctypes.windll.psapi.GetProcessMemoryInfo(
                wintypes.HANDLE(proc._handle), ctypes.byref(memory), memory.cb
            ):
                raise ctypes.WinError()
    files = [p for p in report.rglob("*") if p.is_file()]
    with source.open("rb") as f:
        input_digest = hashlib.file_digest(f, "sha256").hexdigest()
    result = dict(mode=mode, windows_version=platform.version(), input_bytes=source.stat().st_size,
                  input_sha256=input_digest,
                  seconds=round(seconds, 3), peak_rss_bytes=memory.peak_working_set,
                  sampled_peak_spool_bytes=peak_spool, exit_code=proc.returncode,
                  bundle_bytes=sum(p.stat().st_size for p in files),
                  stdout_bytes=(dest / "stdout.txt").stat().st_size,
                  manifest_complete=None, first_seen_seconds=marks)
    manifest = report / "manifest.json"
    if manifest.is_file():
        with manifest.open(encoding="utf8") as f:
            data = json.load(f)
        result["manifest_complete"] = data["complete"]
        result["warnings"] = data["warnings"]
        result["artifact_count"] = len(data["artifacts"])
    csv.field_size_limit(2**31 - 1)
    for name in ["suspicious-requests.csv", "related-requests.csv"]:
        if (report / name).is_file():
            with (report / name).open(encoding="utf-8-sig", newline="") as f:
                result[name] = {"rows": sum(1 for _ in csv.reader(f))-1,
                                "bytes": (report / name).stat().st_size}
    (dest / "measurement.json").write_text(json.dumps(result, indent=2), encoding="utf8")
    print(json.dumps(result, ensure_ascii=True), flush=True)


if __name__ == "__main__":
    if sys.platform != "win32" or len(sys.argv) != 5 or sys.argv[4] not in ("bundle", "analysis"):
        sys.exit(__doc__)
    measure(*[Path(s).resolve() for s in sys.argv[1:4]], sys.argv[4])
