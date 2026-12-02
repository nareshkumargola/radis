"""
collectors/patch_jobs.py - patch jobs (v9.3): install updates, roll back an update,
OS version upgrade (pre-check, then upgrade), with a reboot policy.

Console commands (registered through utils.commands):

  patch_precheck    the checks the console shows per agent before a job starts:
                    privileges (root / SYSTEM), free disk, pending reboot, battery / AC,
                    package manager present and not locked (Windows: installer busy)
  patch_install     {job_id, scope: security|critical_important|all|items, items: [KB / package],
                     reboot: {policy: never|if_required|always, delay_minutes, message}}
  patch_rollback    {job_id, kb (Windows) | transaction_id (dnf/yum) | package (apt) [+ version: roll back
                    to that exact version] | action "boot_kernel" + kernel (boot an installed older kernel), reboot}
  patch_history     the rollback picker: dnf/yum transactions (+ packages of one); for an apt package the
                    previous version, every version installable now (repo + .deb cache) and, for a kernel,
                    the kernels still installed on the machine (bootable without any download)
  os_upgrade_check  {job_id, method: auto|iso, iso_path, target}: leapp preupgrade (Oracle Linux /
                    RHEL / Alma / Rocky 7->8, 8->9), do-release-upgrade -c (Ubuntu), Windows feature
                    update offered by Windows Update or setup.exe /compat scanonly from an ISO path
  os_upgrade        {job_id, method, iso_path, target, precheck_job_id, reboot}: only when this
                    machine's own pre-check passed within 24 h
  patch_job_status  {job_id, verify}: the job as stored on disk (+ log tail); with verify after a
                    reboot: "back online", post-scan and verification run in the worker

Every job runs in ONE worker thread (the command answers at once; installs can take an
hour), never two at a time (lock), and is idempotent per job id: the job record lives in
<agent dir>/patch-jobs/<job_id>.json with its text log next to it, so a second
patch_install with the same id answers the stored state instead of installing again, and
the state survives the reboot. Progress goes to the server as `patch_job_progress` events
(searching, downloading n/m, installing n/m with names, reboot scheduled / started, back
online, post-scan, finished) through the agent's dispatcher like self_update._emit.

Windows uses the Windows Update Agent COM API (Microsoft.Update.Session ->
IUpdateSearcher / IUpdateDownloader / IUpdateInstaller through pywin32) - no
PSWindowsUpdate. Linux uses dnf / yum / apt-get. Every string printed or logged at run
time is ASCII (the Windows service log is cp1252).
"""
from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
from functools import cmp_to_key
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Callable, Optional

SCHEMA = 1
LOG_TAIL_LINES = 400
PRECHECK_VALID_SECONDS = 24 * 3600
MIN_FREE_MB = {"install": 1024, "rollback": 512, "os_upgrade_check": 10240, "os_upgrade": 10240}
MIN_FREE_MB_WINDOWS_UPGRADE = 20480
LOCK_WAIT_PATTERNS = (
    "waiting for process with pid", "another app is currently holding the yum lock",
    "could not get lock", "unable to acquire the dpkg frontend lock", "is another process using it",
    "existing lock /var/run/yum.pid", "rpmdb lock",
)
WU_UPGRADES_CATEGORY = "3689bdc8-b205-4af4-8d4a-a63924c5e9d5"
WU_SECURITY_CATEGORY = "0fa1201d-4330-4fa8-8ae9-b877473b6441"
WU_CRITICAL_CATEGORY = "e6cf1350-c01b-414d-a61f-263d14d133b4"

# overridable in tests
PLATFORM = sys.platform
JOBS_DIR: Optional[str] = None
OS_RELEASE = "/etc/os-release"
LEAPP_REPORT = "/var/log/leapp/leapp-report.json"
DPKG_LOG_GLOB = "/var/log/dpkg.log*"
APT_ARCHIVES = "/var/cache/apt/archives"
POWER_SUPPLY_DIR = "/sys/class/power_supply"
LINUX_LOCK_PIDFILES = ("/var/run/yum.pid", "/run/yum.pid", "/var/run/dnf.pid", "/run/dnf.pid",
                       "/var/lib/dnf/rpmdb_lock.pid", "/var/cache/dnf/metadata_lock.pid")
LINUX_LOCK_FILES = ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock")

STATE: dict = {
    "emit": None,             # tests: fn(event) instead of the agent dispatcher
    "com": None,              # tests: fn(progid) -> fake COM object (Windows Update Agent)
    "boot_time": None,        # tests: fn() -> epoch seconds of the last boot
    "scan": None,             # tests: fn() -> patch inventory dict (post-scan)
    "power": None,            # tests: fn() -> {"ac": bool|None, "battery": bool, "percent": int|None}
    "admin": None,            # tests: fn() -> (bool, user)
    "free_mb": None,          # tests: fn(path) -> int
    "reboot_pending": None,   # tests: fn() -> (bool|None, detail)
    "run_reboot": None,       # tests: fn(cmd) -> (rc, text) instead of really rebooting
    "current": None,          # job id of the running job (this process)
    "thread": None,
}
_lock = threading.Lock()


# ═════════════════════════════════ helpers ════════════════════════════════════
def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _a(s, limit: int = 4000) -> str:
    """ASCII only (the Windows service log is cp1252; PowerShell 5.1 reads ANSI)."""
    t = str(s if s is not None else "")
    t = t.replace("\u2192", "->").replace("\u2014", "-").replace("\u2013", "-").replace("\u2026", "...")
    t = t.encode("ascii", "replace").decode("ascii")
    return t[:limit]


def is_windows() -> bool:
    return PLATFORM == "win32"


def jobs_dir(create: bool = True) -> str:
    if JOBS_DIR:
        d = JOBS_DIR
    else:
        try:
            from config.unique_info import app_dir
            base = app_dir()
        except Exception:  # noqa: BLE001
            base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        d = os.path.join(base, "patch-jobs")
    if create:
        os.makedirs(d, exist_ok=True)
    return d


def _safe_id(job_id) -> str:
    s = re.sub(r"[^A-Za-z0-9_.-]", "_", str(job_id or ""))[:64]
    if not s:
        raise ValueError("job_id is required")
    return s


def _job_path(job_id) -> str:
    return os.path.join(jobs_dir(), f"{_safe_id(job_id)}.json")


def _log_path(job_id) -> str:
    return os.path.join(jobs_dir(), f"{_safe_id(job_id)}.log")


def load_job(job_id) -> Optional[dict]:
    try:
        with open(_job_path(job_id), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def save_job(job: dict) -> None:
    path = _job_path(job["job_id"])
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="ascii", errors="replace") as fh:
        json.dump(job, fh, ensure_ascii=True, default=str)
    os.replace(tmp, path)


def log_tail(job_id, lines: int = LOG_TAIL_LINES) -> str:
    try:
        with open(_log_path(job_id), encoding="ascii", errors="replace") as fh:
            return "".join(fh.readlines()[-lines:])
    except OSError:
        return ""


def _append_log(job_id, text: str) -> None:
    try:
        with open(_log_path(job_id), "a", encoding="ascii", errors="replace") as fh:
            fh.write(_a(text, 20000).rstrip("\n") + "\n")
    except OSError:
        pass


def _dispatch(event: dict) -> None:
    fn = STATE.get("emit")
    if fn is not None:
        fn(event)
        return
    try:
        from collectors import self_update
        agent = self_update.STATE.get("agent")
        dispatcher = getattr(agent, "_dispatcher", None) if agent is not None else None
        if dispatcher is not None:
            dispatcher.push(event, getattr(agent, "machine_info", {}) or {})
    except Exception as e:  # noqa: BLE001
        print(_a(f"[patch-job] progress event not sent: {e}"))


def emit(job: dict, phase: str, detail: str = "", *, n: Optional[int] = None, m: Optional[int] = None,
         item: Optional[str] = None, save: bool = True, **extra) -> None:
    """Record one progress step on the job (disk + text log) and send it to the server. Never raises."""
    detail = _a(detail, 2000)
    t = _now()
    job["phase"] = phase
    if n is not None or m is not None:
        job["progress"] = {"phase": phase, "n": n, "m": m, "item": _a(item, 300) if item else None}
    line = f"{t} [{phase}]" + (f" ({n}/{m})" if n is not None and m else "") + (f" {detail}" if detail else "")
    _append_log(job["job_id"], line)
    try:
        print(_a(f"[patch-job {job['job_id']}] {phase}: {detail}")[:400])
    except Exception:  # noqa: BLE001
        pass
    if save:
        try:
            save_job(job)
        except OSError:
            pass
    ev = {"category": "patch_job_progress", "action": phase, "job_id": job["job_id"], "kind": job.get("kind"),
          "phase": phase, "detail": detail, "state": job.get("state"), "timestamp": t, "n": n, "m": m,
          "item": _a(item, 300) if item else None, **extra}
    try:
        _dispatch(ev)
    except Exception:  # noqa: BLE001
        pass


def _env() -> dict:
    env = dict(os.environ, LC_ALL="C", LANG="C")
    env.setdefault("DEBIAN_FRONTEND", "noninteractive")
    env.setdefault("NEEDRESTART_MODE", "a")
    try:
        from collectors.self_update import clean_env
        env = clean_env(env)
    except Exception:  # noqa: BLE001
        pass
    return env


def _decode(raw: bytes) -> str:
    for enc in ("utf-8", "cp437", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def run(cmd: list, timeout: float = 600.0, env: Optional[dict] = None) -> tuple[int, str]:
    """Run a command, (rc, ASCII text). Never raises."""
    try:
        kw = {}
        if is_windows() and sys.platform == "win32":
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env or _env(), **kw)
        return p.returncode, _a(_decode((p.stdout or b"") + (b"\n" + p.stderr if p.stderr else b"")), 200000)
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {int(timeout)} s: {' '.join(map(str, cmd))}"
    except OSError as e:
        return 127, _a(str(e))


def run_stream(cmd: list, on_line: Callable[[str], Optional[str]], timeout: float = 4 * 3600.0,
               env: Optional[dict] = None) -> tuple[int, str]:
    """Run a command, call on_line(line) for every output line (stdout + stderr). on_line may return
    "abort:<reason>" to stop the process (package manager lock). Returns (rc, last 400 lines)."""
    tail: list[str] = []
    try:
        kw = {}
        if sys.platform == "win32":
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             env=env or _env(), **kw)
    except OSError as e:
        return 127, _a(str(e))
    deadline = time.monotonic() + timeout
    abort = None
    timer = threading.Timer(timeout, lambda: p.kill())
    timer.daemon = True
    timer.start()
    try:
        for raw in iter(p.stdout.readline, b""):
            line = _a(_decode(raw).rstrip("\r\n"), 2000)
            tail.append(line)
            if len(tail) > 400:
                del tail[:100]
            try:
                r = on_line(line)
            except Exception:  # noqa: BLE001
                r = None
            if isinstance(r, str) and r.startswith("abort:"):
                abort = r[6:]
                p.kill()
                break
        p.wait()
    finally:
        timer.cancel()
    if abort:
        tail.append(f"ABORTED: {abort}")
        return 125, "\n".join(tail)
    if time.monotonic() > deadline:
        tail.append(f"timed out after {int(timeout)} s")
        return 124, "\n".join(tail)
    return p.returncode, "\n".join(tail)


def lock_message(text: str) -> Optional[str]:
    low = (text or "").lower()
    for pat in LOCK_WAIT_PATTERNS:
        if pat in low:
            m = re.search(r"pid[ =:]+(\d+)", low) or re.search(r"held by process (\d+)", low)
            return "the package manager is locked by another process" + (f" (pid {m.group(1)})" if m else "") + \
                   " - wait for it to finish (or stop it) and retry"
    return None


def os_release() -> dict:
    d = {}
    try:
        with open(OS_RELEASE, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if "=" in line:
                    k, v = line.split("=", 1)
                    d[k.strip()] = v.strip().strip('"')
    except OSError:
        pass
    return d


def os_version() -> dict:
    """What the machine runs now: {name, version, build}. Windows: build + UBR from the registry."""
    if is_windows():
        out = {"name": "Windows", "version": None, "build": None}
        try:
            import winreg
            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
            def _q(n):
                try:
                    return winreg.QueryValueEx(k, n)[0]
                except OSError:
                    return None
            out["name"] = _q("ProductName") or "Windows"
            out["version"] = _q("DisplayVersion") or _q("ReleaseId")
            b, ubr = _q("CurrentBuild"), _q("UBR")
            out["build"] = f"{b}.{ubr}" if b and ubr is not None else b
        except Exception:  # noqa: BLE001
            import platform
            out["build"] = platform.version()
        return out
    r = os_release()
    import platform
    return {"name": r.get("PRETTY_NAME") or r.get("NAME"), "id": r.get("ID"), "version": r.get("VERSION_ID"),
            "build": platform.release()}


def boot_time() -> Optional[float]:
    fn = STATE.get("boot_time")
    if fn is not None:
        return fn()
    try:
        import psutil
        return float(psutil.boot_time())
    except Exception:  # noqa: BLE001
        pass
    try:
        with open("/proc/stat", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("btime"):
                    return float(line.split()[1])
    except OSError:
        pass
    return None


def package_manager() -> Optional[str]:
    if is_windows():
        return "wua"
    for name in ("dnf", "yum"):
        if shutil.which(name):
            return name
    if shutil.which("apt-get"):
        return "apt"
    return None


# ═════════════════════════════════ pre-checks ═════════════════════════════════
def _admin() -> tuple[bool, str]:
    fn = STATE.get("admin")
    if fn is not None:
        return fn()
    if is_windows():
        user = os.environ.get("USERNAME") or "?"
        try:
            import ctypes
            ok = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:  # noqa: BLE001
            ok = False
        return ok, user
    try:
        import pwd
        user = pwd.getpwuid(os.geteuid()).pw_name
    except Exception:  # noqa: BLE001
        user = str(os.geteuid())
    return os.geteuid() == 0, user


def _free_mb(path: str) -> Optional[int]:
    fn = STATE.get("free_mb")
    if fn is not None:
        return fn(path)
    try:
        return int(shutil.disk_usage(path).free // (1024 * 1024))
    except OSError:
        return None


def power_status() -> dict:
    """{ac: True|False|None, battery: bool, percent}. Windows: GetSystemPowerStatus; Linux: /sys/class/power_supply."""
    fn = STATE.get("power")
    if fn is not None:
        return fn()
    if is_windows():
        try:
            import ctypes

            class SPS(ctypes.Structure):
                _fields_ = [("ACLineStatus", ctypes.c_byte), ("BatteryFlag", ctypes.c_byte),
                            ("BatteryLifePercent", ctypes.c_byte), ("SystemStatusFlag", ctypes.c_byte),
                            ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]
            s = SPS()
            if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(s)):
                return {"ac": None, "battery": False, "percent": None}
            flag = s.BatteryFlag & 0xFF
            has_batt = not (flag & 128) and flag != 255
            ac = {0: False, 1: True}.get(s.ACLineStatus & 0xFF)
            pct = s.BatteryLifePercent & 0xFF
            return {"ac": ac, "battery": has_batt, "percent": None if pct == 255 else pct}
        except Exception:  # noqa: BLE001
            return {"ac": None, "battery": False, "percent": None}
    return linux_power(POWER_SUPPLY_DIR)


def linux_power(base: str) -> dict:
    out = {"ac": None, "battery": False, "percent": None}
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return out
    for n in names:
        d = os.path.join(base, n)

        def rd(f):
            try:
                with open(os.path.join(d, f), encoding="ascii", errors="replace") as fh:
                    return fh.read().strip()
            except OSError:
                return None
        typ = (rd("type") or "").lower()
        if typ == "mains":
            online = rd("online")
            if online in ("0", "1"):
                out["ac"] = (online == "1") if out["ac"] is not True else True
        elif typ == "battery":
            if (rd("scope") or "").lower() == "device":      # a mouse / keyboard battery
                continue
            out["battery"] = True
            cap = rd("capacity")
            if cap and cap.isdigit():
                out["percent"] = int(cap)
            if out["ac"] is None and (rd("status") or "").lower() == "discharging":
                out["ac"] = False
    return out


def windows_reboot_pending() -> tuple[Optional[bool], str]:
    try:
        import winreg
    except ImportError:
        return None, "winreg not available"
    flags = []
    for path, name in ((r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending", "cbs"),
                       (r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired", "wu")):
        try:
            winreg.CloseKey(winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path))
            flags.append(name)
        except OSError:
            pass
    try:
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager")
        v = winreg.QueryValueEx(k, "PendingFileRenameOperations")[0]
        if v:
            flags.append("file_rename")
    except OSError:
        pass
    return bool(flags), ", ".join(flags) or "no reboot flag set"


def reboot_pending() -> tuple[Optional[bool], str]:
    fn = STATE.get("reboot_pending")
    if fn is not None:
        return fn()
    if is_windows():
        return windows_reboot_pending()
    try:
        from collectors.patch_collector import linux_kernel, linux_needs_restarting
        k = linux_kernel()
        nr = linux_needs_restarting()
    except Exception as e:  # noqa: BLE001
        return None, _a(f"could not check: {e}")
    if k.get("kernel_reboot_needed"):
        return True, f"kernel {k.get('kernel_installed')} installed, {k.get('kernel_running')} running"
    if nr.get("reboot_required_hint"):
        return True, "needs-restarting -r / reboot-required says a reboot is required"
    if k.get("kernel_reboot_needed") is None and nr.get("reboot_required_hint") is None:
        return None, "unknown (no needs-restarting, no reboot-required file)"
    return False, "no reboot needed"


def linux_lock_holder() -> Optional[str]:
    """A package-manager lock held right now, or None. pid files with a live pid; dpkg/apt fcntl locks."""
    for pf in LINUX_LOCK_PIDFILES:
        try:
            with open(pf, encoding="ascii", errors="replace") as fh:
                pid = int((fh.read().strip() or "0").split()[0])
        except (OSError, ValueError, IndexError):
            continue
        if pid > 0 and pid != os.getpid():
            try:
                os.kill(pid, 0)
                return f"{pf} (pid {pid})"
            except ProcessLookupError:
                continue
            except PermissionError:
                return f"{pf} (pid {pid})"
    try:
        import fcntl
    except ImportError:
        return None
    for lf in LINUX_LOCK_FILES:
        if not os.path.exists(lf):
            continue
        try:
            fd = os.open(lf, os.O_RDWR)
        except OSError:
            continue
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.lockf(fd, fcntl.LOCK_UN)
        except OSError:
            return lf
        finally:
            os.close(fd)
    return None


def windows_installer_busy() -> Optional[bool]:
    """IUpdateInstaller.IsBusy. Runs on the command thread, which has no COM apartment of its own."""
    com_init = False
    if sys.platform == "win32" and STATE.get("com") is None:
        try:
            import pythoncom
            pythoncom.CoInitialize()
            com_init = True
        except Exception:  # noqa: BLE001
            pass
    try:
        inst = _com("Microsoft.Update.Session").CreateUpdateInstaller()
        return bool(inst.IsBusy)
    except Exception:  # noqa: BLE001
        return None
    finally:
        if com_init:
            try:
                import pythoncom
                pythoncom.CoUninitialize()
            except Exception:  # noqa: BLE001
                pass


def prechecks(kind: str = "install", method: str = "auto") -> dict:
    """The checks shown per agent before a job starts. status ok | warn | fail; `blocking` lists the fails."""
    checks = []

    def add(cid, label, status, detail):
        checks.append({"id": cid, "label": label, "status": status, "detail": _a(detail, 400)})

    ok, user = _admin()
    add("privileges", "Agent runs as SYSTEM / root", "ok" if ok else "fail",
        f"running as {user}" + ("" if ok else " - installing updates needs SYSTEM (Windows service) or root (Linux)"))
    if is_windows():
        path = (os.environ.get("SystemDrive") or "C:") + "\\"
    else:
        path = "/var" if os.path.isdir("/var") else "/"
    need = MIN_FREE_MB.get(kind, 1024)
    if is_windows() and kind in ("os_upgrade_check", "os_upgrade"):
        need = MIN_FREE_MB_WINDOWS_UPGRADE
    free = _free_mb(path)
    if free is None:
        add("disk", "Free disk space", "warn", f"could not read free space on {path}")
    else:
        add("disk", "Free disk space", "ok" if free >= need else "fail",
            f"{free} MB free on {path} (needs {need} MB for {kind.replace('_', ' ')})")
    rb, why = reboot_pending()
    if rb is None:
        add("reboot", "No reboot pending", "warn", why)
    elif rb:
        add("reboot", "No reboot pending", "fail" if kind in ("os_upgrade_check", "os_upgrade") else "warn",
            f"a reboot is pending ({why})" + (" - reboot before the OS upgrade" if kind.startswith("os_") else
                                              " - updates install, but some may wait for that reboot"))
    else:
        add("reboot", "No reboot pending", "ok", why)
    pw = power_status()
    if not pw.get("battery"):
        add("power", "On AC power", "ok", "no battery (desktop / server / VM)")
    elif pw.get("ac") is False:
        add("power", "On AC power", "fail", f"laptop on battery ({pw.get('percent')}%) - connect the charger; an update or reboot "
                                            "interrupted by an empty battery can leave Windows / the package database broken")
    elif pw.get("ac") is None:
        add("power", "On AC power", "warn", "battery present, AC state unknown")
    else:
        add("power", "On AC power", "ok", f"on AC power (battery {pw.get('percent')}%)")
    pm = package_manager()
    if is_windows():
        busy = windows_installer_busy()
        if busy is None:
            add("package_manager", "Windows Update Agent available", "warn", "could not open Microsoft.Update.Session (pywin32 / COM)")
        else:
            add("package_manager", "Windows installer idle", "fail" if busy else "ok",
                "another installation is running (IUpdateInstaller.IsBusy)" if busy else "Windows Update Agent ready, installer idle")
    elif pm is None:
        add("package_manager", "Package manager", "fail", "no dnf, yum or apt-get on this machine")
    else:
        holder = linux_lock_holder()
        add("package_manager", f"{pm} not locked", "fail" if holder else "ok",
            f"lock held: {holder}" if holder else f"{pm} found, no lock held")
    blocking = [c["id"] for c in checks if c["status"] == "fail"]
    return {"success": True, "kind": kind, "checks": checks, "blocking": blocking, "ok": not blocking,
            "os": os_version(), "package_manager": pm, "boot_time": boot_time(), "checked_at": _now(),
            "running_job": STATE.get("current")}


# ═════════════════════════════════ reboot ═════════════════════════════════════
def decide_reboot(policy: str, required: Optional[bool]) -> bool:
    policy = (policy or "if_required").lower()
    if policy == "always":
        return True
    if policy == "never":
        return False
    return bool(required)


def reboot_command(platform: str, delay_seconds: int, message: str = "") -> list[str]:
    """The reboot command line. Windows: shutdown /r /t <s> /c "<msg>" /d p:2:17 (planned, hot fix);
    Linux: systemctl reboot (no delay) or shutdown -r +<minutes> "<msg>"."""
    delay = max(0, int(delay_seconds or 0))
    msg = _a(message or "RADIS: restarting to finish installing updates", 500).replace('"', "'").replace("\n", " ")
    if platform == "win32":
        return ["shutdown", "/r", "/t", str(min(delay, 315360000)), "/c", msg, "/d", "p:2:17"]
    if delay <= 0:
        return ["systemctl", "reboot"] if shutil.which("systemctl") else ["shutdown", "-r", "now", msg]
    return ["shutdown", "-r", f"+{max(1, math.ceil(delay / 60))}", msg]


def _do_reboot(job: dict, required: Optional[bool], why: str) -> bool:
    """Apply the reboot policy at the end of a job. True when a reboot was scheduled."""
    rb = job.get("args", {}).get("reboot") or {}
    policy = str(rb.get("policy") or "if_required")
    delay = int(float(rb.get("delay_minutes") or 0) * 60)
    job["reboot"] = {"required": required, "policy": policy, "why": _a(why, 300)}
    if not decide_reboot(policy, required):
        if required:
            emit(job, "reboot_skipped", f"a reboot is required ({why}) but the policy is '{policy}' - reboot the machine to finish")
        return False
    cmd = reboot_command(PLATFORM, delay, rb.get("message") or "")
    job["reboot"].update({"command": " ".join(cmd), "scheduled_at": _now(), "delay_seconds": delay,
                          "boot_time_before": boot_time(), "at_epoch": time.time() + delay})
    job["state"] = "reboot_scheduled"
    emit(job, "reboot_scheduled", f"reboot in {delay // 60} min ({policy}; {why}): {' '.join(cmd)}")
    fn = STATE.get("run_reboot")
    if fn is not None:
        rc, out = fn(cmd)
    else:
        if delay <= 0:
            emit(job, "reboot_started", "restarting now")
        rc, out = run(cmd, timeout=60)
    if rc != 0:
        job["state"] = "running"
        emit(job, "reboot_failed", f"the reboot command failed (exit {rc}): {out.strip()[:300]}")
        job["reboot"]["error"] = _a(out.strip()[:300])
        return False
    if delay > 0:
        emit(job, "reboot_scheduled", f"reboot command accepted; the machine restarts in {delay // 60} min")
    return True


# ═════════════════════════════════ Windows Update Agent (COM) ═════════════════
def _com(progid: str):
    fn = STATE.get("com")
    if fn is not None:
        return fn(progid)
    import win32com.client  # pywin32
    return win32com.client.Dispatch(progid)


def _items(coll) -> list:
    """A COM collection (Count / Item(i)) or a Python list as a list."""
    if coll is None:
        return []
    if isinstance(coll, (list, tuple)):
        return list(coll)
    try:
        return [coll.Item(i) for i in range(int(coll.Count))]
    except Exception:  # noqa: BLE001
        try:
            return list(coll)
        except Exception:  # noqa: BLE001
            return []


def wu_update_info(u) -> dict:
    cats = _items(getattr(u, "Categories", None))
    kbs = [str(k) for k in _items(getattr(u, "KBArticleIDs", None))]
    title = str(getattr(u, "Title", "") or "")
    kb = f"KB{kbs[0]}" if kbs else (("KB" + re.search(r"KB\s?(\d{5,8})", title, re.I).group(1)) if re.search(r"KB\s?(\d{5,8})", title, re.I) else None)
    return {"title": _a(title, 300), "kb": kb, "kbs": [f"KB{k}" for k in kbs] or ([kb] if kb else []),
            "severity": str(getattr(u, "MsrcSeverity", "") or ""),
            "categories": [str(getattr(c, "Name", "")) for c in cats],
            "category_ids": [str(getattr(c, "CategoryID", "")).lower() for c in cats],
            "reboot_required": bool(getattr(u, "RebootRequired", False)),
            "downloaded": bool(getattr(u, "IsDownloaded", False)),
            "size_mb": int((getattr(u, "MaxDownloadSize", 0) or 0) // (1024 * 1024))}


def wu_matches(info: dict, scope: str, items: list[str]) -> bool:
    """Install scope on Windows: security (classification Security Updates or an MSRC severity),
    critical_important (MSRC Critical / Important, or classification Critical Updates), all (everything
    except feature upgrades), items (these KBs)."""
    ids = set(info["category_ids"])
    if WU_UPGRADES_CATEGORY in ids or any(c.lower() == "upgrades" for c in info["categories"]):
        return False                       # feature updates are an OS upgrade, never part of a patch job
    sev = info["severity"].lower()
    if scope == "items":
        want = {str(i).upper().replace(" ", "") for i in items}
        return bool(want & {k.upper() for k in info["kbs"]}) or info["title"] in items
    if scope == "security":
        return WU_SECURITY_CATEGORY in ids or "security updates" in [c.lower() for c in info["categories"]] or bool(sev)
    if scope == "critical_important":
        return sev in ("critical", "important") or WU_CRITICAL_CATEGORY in ids or "critical updates" in [c.lower() for c in info["categories"]]
    return True


WU_RESULT = {0: "not started", 1: "in progress", 2: "succeeded", 3: "succeeded with errors", 4: "failed", 5: "aborted"}


def _hr(v) -> str:
    try:
        return f"0x{int(v) & 0xFFFFFFFF:08X}"
    except (TypeError, ValueError):
        return str(v)


def windows_search(session, criteria: str) -> list:
    searcher = session.CreateUpdateSearcher()
    try:
        searcher.Online = True
    except Exception:  # noqa: BLE001
        pass
    res = searcher.Search(criteria)
    return _items(res.Updates)


def windows_install(job: dict, updates: list, phase_prefix: str = "") -> dict:
    """Download, then install one update at a time (progress n/m with the title). Returns
    {installed: [...], failed: [...], reboot_required: bool}."""
    session = job["_session"]
    m = len(updates)
    downloaded = []
    for i, u in enumerate(updates, 1):
        info = wu_update_info(u)
        if not info["downloaded"]:
            emit(job, "downloading", info["title"], n=i, m=m, item=info["kb"] or info["title"])
            coll = _com("Microsoft.Update.UpdateColl")
            coll.Add(u)
            dl = session.CreateUpdateDownloader()
            dl.Updates = coll
            r = dl.Download()
            code = int(getattr(r, "ResultCode", 4))
            if code not in (2, 3):
                job.setdefault("_failed", []).append({"id": info["kb"] or info["title"], "title": info["title"],
                                                      "error": f"download {WU_RESULT.get(code, code)} ({_hr(getattr(r, 'HResult', ''))})"})
                emit(job, "download_failed", f"{info['title']}: {WU_RESULT.get(code, code)} {_hr(getattr(r, 'HResult', ''))}", n=i, m=m)
                continue
        else:
            emit(job, "downloading", f"{info['title']} (already downloaded)", n=i, m=m, item=info["kb"] or info["title"])
        downloaded.append((u, info))
    installed, failed = [], list(job.pop("_failed", []))
    reboot = False
    for i, (u, info) in enumerate(downloaded, 1):
        emit(job, "installing", info["title"], n=i, m=len(downloaded), item=info["kb"] or info["title"])
        coll = _com("Microsoft.Update.UpdateColl")
        coll.Add(u)
        inst = session.CreateUpdateInstaller()
        try:
            inst.ForceQuiet = True
            inst.AllowSourcePrompts = False
        except Exception:  # noqa: BLE001
            pass
        inst.Updates = coll
        try:
            r = inst.Install()
        except Exception as e:  # noqa: BLE001
            failed.append({"id": info["kb"] or info["title"], "title": info["title"], "error": _a(e, 300)})
            emit(job, "install_failed", f"{info['title']}: {e}", n=i, m=len(downloaded))
            continue
        code = int(getattr(r, "ResultCode", 4))
        rr = bool(getattr(r, "RebootRequired", False))
        try:
            ur = r.GetUpdateResult(0)
            hr = getattr(ur, "HResult", 0)
            rr = rr or bool(getattr(ur, "RebootRequired", False))
        except Exception:  # noqa: BLE001
            hr = getattr(r, "HResult", 0)
        if code in (2, 3):
            installed.append({"id": info["kb"] or info["title"], "title": info["title"], "reboot_required": rr})
            reboot = reboot or rr
            emit(job, "installed", f"{info['title']}: {WU_RESULT[code]}" + (" (reboot required)" if rr else ""), n=i, m=len(downloaded))
        else:
            failed.append({"id": info["kb"] or info["title"], "title": info["title"], "error": f"{WU_RESULT.get(code, code)} ({_hr(hr)})"})
            emit(job, "install_failed", f"{info['title']}: {WU_RESULT.get(code, code)} {_hr(hr)}", n=i, m=len(downloaded))
    return {"installed": installed, "failed": failed, "reboot_required": reboot}


# ═════════════════════════════════ Linux parsers (pure) ═══════════════════════
DNF_STEP = re.compile(r"^\s*(Installing|Upgrading|Updating|Downgrading|Reinstalling|Obsoleting|Cleanup|Erasing|Verifying|"
                      r"Running scriptlet|Preparing)\s*:\s*(\S+)\s+(\d+)\s*/\s*(\d+)\s*$")
DNF_DOWNLOAD = re.compile(r"^\((\d+)/(\d+)\):\s*(\S+)")
APT_GET = re.compile(r"^Get:(\d+)\s+\S+\s+\S+(?:\s+\S+)?\s+(\S+)\s")
APT_UNPACK = re.compile(r"^Unpacking (\S+?)(?::\S+)? \(([^)]*)\)")
APT_SETUP = re.compile(r"^Setting up (\S+?)(?::\S+)? \(([^)]*)\)")


def rpm_name(nevra: str) -> str:
    """openssl-libs-1:3.0.7-27.el9.x86_64 -> openssl-libs"""
    s = re.sub(r"\.(x86_64|i686|noarch|aarch64|ppc64le|s390x|src)$", "", nevra)
    return re.sub(r"-(\d+:)?[^-]+-[^-]+$", "", s)


def dnf_scope_args(tool: str, scope: str, items: list[str]) -> list[str]:
    verb = "upgrade" if tool == "dnf" else "update"
    if scope == "security":
        return [verb, "--security"]
    if scope == "critical_important":
        if tool == "dnf":
            return [verb, "--sec-severity=Critical", "--sec-severity=Important"]
        return [verb, "--sec-severity=Critical,Important"]
    if scope == "items":
        names = [re.sub(r"[^A-Za-z0-9_.+:~-]", "", str(i)) for i in items]
        names = [n for n in names if n and not n.startswith("-")]
        if not names:
            raise ValueError("no packages given")
        return [verb] + names
    return [verb]


def parse_dnf_history_list(text: str) -> list[dict]:
    """`dnf history list` / `yum history list` table -> [{id, command, date, actions, altered}]."""
    out = []
    for line in (text or "").splitlines():
        if "|" not in line:
            continue
        cols = [c.strip() for c in line.split("|")]
        if not cols or not cols[0].isdigit():
            continue
        alt = re.match(r"(\d+)", cols[4]) if len(cols) > 4 else None
        out.append({"id": int(cols[0]), "command": cols[1] if len(cols) > 1 else "", "date": cols[2] if len(cols) > 2 else "",
                    "actions": cols[3] if len(cols) > 3 else "", "altered": int(alt.group(1)) if alt else None,
                    "flags": (cols[4][alt.end():].strip() if alt else "") if len(cols) > 4 else ""})
    return out


def parse_dnf_history_info(text: str) -> dict:
    """`dnf history info <id>` / `yum history info <id>` -> {id, begin, end, user, return_code, command,
    packages: [{action, package, name, repo}]}."""
    out: dict = {"packages": []}
    in_pk = False
    last_name = None
    keys = {"transaction id": "id", "begin time": "begin", "end time": "end", "user": "user",
            "return-code": "return_code", "command line": "command"}
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        if in_pk and line[:1].isspace():
            p = line.split()
            if len(p) >= 2:
                action, pkg, repo = p[0], p[1], (p[2] if len(p) > 2 else "")
                if re.match(r"^\d", pkg) and last_name:          # yum: "Update   1:1.0.2k-26.el7_9.x86_64"
                    pkg = f"{last_name}-{pkg}"
                else:
                    last_name = rpm_name(pkg)
                out["packages"].append({"action": action, "package": pkg, "name": rpm_name(pkg), "repo": repo})
            continue
        in_pk = False
        if ":" in line:
            k, _, v = line.partition(":")
            k = k.strip().lower()
            if k.startswith("packages altered"):
                in_pk = True
                continue
            if k in keys and keys[k] not in out:
                out[keys[k]] = v.strip()
    if "id" in out:
        try:
            out["id"] = int(str(out["id"]).split()[0])
        except ValueError:
            pass
    return out


def parse_leapp_report(data) -> dict:
    """/var/log/leapp/leapp-report.json -> {inhibitors, high, entries, counts}. An entry is an inhibitor when
    'inhibitor' is in its groups (leapp >= 0.15) or flags (older)."""
    if isinstance(data, (str, bytes)):
        data = json.loads(data)
    entries = data.get("entries") or [] if isinstance(data, dict) else []
    out = {"inhibitors": [], "high": [], "entries": [], "counts": {}, "run_id": (data or {}).get("leapp_run_id") if isinstance(data, dict) else None}
    for e in entries:
        if not isinstance(e, dict):
            continue
        tags = [str(x).lower() for x in (e.get("groups") or []) + (e.get("flags") or [])]
        sev = str(e.get("severity") or "info").lower()
        rem = (e.get("detail") or {}).get("remediations") or []
        hints = [_a(r.get("context"), 600) for r in rem if isinstance(r, dict) and r.get("type") == "hint"]
        cmds = []
        for r in rem:
            if isinstance(r, dict) and r.get("type") == "command":
                c = r.get("context")
                cmds.append(_a(" ".join(c) if isinstance(c, list) else c, 600))
        item = {"title": _a(e.get("title"), 300), "summary": _a(e.get("summary"), 2000), "severity": sev,
                "inhibitor": "inhibitor" in tags, "groups": tags, "hints": hints, "commands": cmds,
                "key": e.get("key") or e.get("id")}
        out["entries"].append(item)
        out["counts"][sev] = out["counts"].get(sev, 0) + 1
        if item["inhibitor"]:
            out["inhibitors"].append(item)
        elif sev == "high":
            out["high"].append(item)
    out["counts"]["inhibitor"] = len(out["inhibitors"])
    return out


def parse_apt_policy(text: str) -> dict:
    """`apt-cache policy pkg` -> {installed, candidate, versions: [...]} (the Version table, newest first)."""
    out = {"installed": None, "candidate": None, "versions": []}
    in_table = False
    for line in (text or "").splitlines():
        s = line.strip()
        if s.startswith("Installed:"):
            out["installed"] = s.split(":", 1)[1].strip()
        elif s.startswith("Candidate:"):
            out["candidate"] = s.split(":", 1)[1].strip()
        elif s.startswith("Version table:"):
            in_table = True
        elif in_table:
            m = re.match(r"^(?:\*\*\*\s+)?(\S+)\s+(-?\d+)$", s)
            if m and not m.group(1).isdigit():
                out["versions"].append(m.group(1))
    return out


def dpkg_previous_version(package: str, logs: list[str]) -> tuple[Optional[str], Optional[str]]:
    """From dpkg.log lines `date time upgrade pkg:arch old new`: (old, new) of the newest upgrade of `package`."""
    best = None
    for text in logs:
        for line in text.splitlines():
            p = line.split()
            if len(p) >= 6 and p[2] == "upgrade" and p[3].split(":")[0] == package:
                key = f"{p[0]} {p[1]}"
                if best is None or key >= best[0]:
                    best = (key, p[4], p[5])
    return (best[1], best[2]) if best else (None, None)


def apt_cached_deb(package: str, version: str, archives: str) -> Optional[str]:
    if not version:
        return None
    ver = version.replace(":", "%3a")
    try:
        for n in sorted(os.listdir(archives)):
            if n.startswith(f"{package}_{ver}_") and n.endswith(".deb"):
                return os.path.join(archives, n)
    except OSError:
        pass
    return None


APT_SAME_RUN_SECONDS = 900      # upgrades this close to the package's own upgrade count as "the same update"
APT_DEP_ERROR = re.compile(r"held broken packages|unmet dependencies|Depends:|Breaks:", re.I)


def _dpkg_time(date: str, clock: str) -> Optional[float]:
    try:
        return datetime.strptime(f"{date} {clock}", "%Y-%m-%d %H:%M:%S").timestamp()
    except ValueError:
        return None


def dpkg_upgrades_near(package: str, logs: list[str], window: int = APT_SAME_RUN_SECONDS) -> dict:
    """{other package: (old, new)} for the packages dpkg upgraded in the same update as the newest upgrade of
    `package` (dpkg.log lines within `window` seconds of it). The package itself is not in the answer."""
    rows, mine = [], None
    for text in logs:
        for line in text.splitlines():
            q = line.split()
            if len(q) >= 6 and q[2] == "upgrade":
                t = _dpkg_time(q[0], q[1])
                if t is None:
                    continue
                name = q[3].split(":")[0]
                rows.append((t, name, q[4], q[5]))
                if name == package and (mine is None or t >= mine):
                    mine = t
    out: dict = {}
    if mine is None:
        return out
    for t, name, old, new in sorted(rows):
        if name != package and abs(t - mine) <= window:
            out[name] = (old, new)
    return out


def parse_exact_depends(show_text: str) -> dict:
    """{dependency: version} for the `name (= version)` entries of Depends / Pre-Depends in `apt-cache show` output."""
    out: dict = {}
    for line in show_text.splitlines():
        if not re.match(r"^(Pre-)?Depends:", line):
            continue
        for part in line.split(":", 1)[1].split(","):
            if "|" in part:
                continue                                    # an alternative is not a hard pin
            m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9+.-]*)(?::\S+)?\s*\(=\s*([^)\s]+)\s*\)\s*$", part)
            if m:
                out[m.group(1)] = m.group(2)
    return out


def parse_dpkg_query(text: str) -> dict:
    """{package: {"source", "version"}} from `dpkg-query -W -f='${Package}\\t${source:Package}\\t${Version}\\t${db:Status-Abbrev}\\n'`."""
    out: dict = {}
    for line in text.splitlines():
        q = line.split("\t")
        if len(q) >= 4 and q[3].strip().startswith("ii"):
            out[q[0]] = {"source": q[1] or q[0], "version": q[2]}
    return out


def apt_unmet(text: str) -> str:
    """The lines of apt's answer that say which dependency stands in the way (at most five)."""
    keep = [re.sub(r"\s+", " ", l).strip() for l in text.splitlines() if re.search(r"Depends:|Breaks:|Conflicts:", l)]
    return "; ".join(keep[:5])


def apt_where(package: str, version: str) -> tuple[Optional[str], Optional[str]]:
    """Where `package` `version` can be installed from: ("repository", None), ("cache", path of the .deb) or (None, None)."""
    rc, txt = run(["apt-cache", "policy", package], 60)
    if rc == 0 and version in (parse_apt_policy(txt).get("versions") or []):
        return "repository", None
    deb = apt_cached_deb(package, version, APT_ARCHIVES)
    return ("cache", deb) if deb else (None, None)


def apt_companions(pkg: str, old: str, logs: list[str]) -> list[dict]:
    """The packages that have to go back together with `pkg`, each {package, from, to, source, deb, why}:
    - packages of the same source package that the same update moved forward (libdw1 and libelf1 are both built
      from elfutils and each needs exactly the other's version), still at the version that update installed;
    - packages the old version of `pkg` needs at one exact version that is not the installed one."""
    near = dpkg_upgrades_near(pkg, logs)
    rc, show = run(["apt-cache", "show", f"{pkg}={old}"], 60)
    pins = parse_exact_depends(show) if rc == 0 else {}
    names = sorted(set(near) | set(pins))
    if not names:
        return []
    rc, txt = run(["dpkg-query", "-W", "-f=${Package}\\t${source:Package}\\t${Version}\\t${db:Status-Abbrev}\\n", pkg] + names, 60)
    inst = parse_dpkg_query(txt)
    mine = (inst.get(pkg) or {}).get("source")
    out = []
    for n in names:
        i = inst.get(n)
        if not i:
            continue                                        # not installed: nothing to put back
        to, why = None, None
        if n in pins and i["version"] != pins[n]:
            to, why = pins[n], f"{pkg} {old} needs exactly {n} {pins[n]}"
        elif n in near and mine and i["source"] == mine and i["version"] == near[n][1] and near[n][0] != near[n][1]:
            to, why = near[n][0], f"built from the same source ({mine}) and updated together with {pkg}"
        if not to:
            continue
        src, deb = apt_where(n, to)
        out.append({"package": n, "from": i["version"], "to": to, "source": src, "deb": deb, "why": why})
    return out


WUSA_CODES = {
    0: ("ok", "uninstalled"),
    3010: ("ok_reboot", "uninstalled - a reboot is required to finish"),
    1641: ("ok_reboot", "uninstalled - the system is restarting"),
    0x240007: ("not_installed", "this update is not installed on the machine"),
    0x240006: ("not_installed", "this update is not installed on the machine"),
    87: ("error", "wusa rejected the arguments (invalid KB number)"),
    1618: ("busy", "another installation is in progress - retry later"),
    0x80070005: ("error", "access denied - the agent must run as SYSTEM"),
    0x800F0825: ("permanent", "this update cannot be removed (permanent package / servicing stack)"),
    0x800F0905: ("permanent", "this update cannot be removed with wusa (combined servicing stack + cumulative update)"),
    0x80240017: ("not_installed", "the update is not applicable / not installed"),
}
PERMANENT_HINT = ("Remove the cumulative part with DISM instead - Windows - PowerShell (Run as Administrator): "
                  "DISM /Online /Get-Packages | findstr Rollup  then  DISM /Online /Remove-Package /PackageName:<name> - "
                  "or restore the VM snapshot / backup taken before the update. Servicing stack updates can never be removed.")


def wusa_result(rc: int) -> tuple[str, str]:
    code = rc & 0xFFFFFFFF if rc is not None else -1
    return WUSA_CODES.get(code, ("error", f"wusa exit code {code} ({_hr(code)})"))


SETUP_CODES = {
    0xC1900210: ("pass", "no compatibility issues found"),
    0xC1900208: ("fail", "incompatible apps or drivers block the upgrade (see the compatibility list)"),
    0xC1900204: ("fail", "migration choice not available - edition, language or architecture of the ISO does not match this Windows"),
    0xC1900200: ("fail", "this machine does not meet the minimum requirements of the new Windows version (TPM 2.0 / CPU / Secure Boot / RAM)"),
    0xC190020E: ("fail", "not enough free disk space for the upgrade"),
    0xC1900101: ("fail", "a driver caused setup to fail - update the drivers first"),
    0xC1900107: ("fail", "a cleanup operation from a previous upgrade is pending - reboot and retry"),
    0xC1800118: ("fail", "WSUS / setup content problem"),
    0: ("pass", "setup finished"),
}


def setup_result(rc: int) -> tuple[str, str]:
    code = rc & 0xFFFFFFFF if rc is not None else -1
    return SETUP_CODES.get(code, ("fail", f"setup.exe exit code {_hr(code)}"))


def parse_compat_xml(text: str) -> list[dict]:
    """Blocking items from setup's CompatData_*.xml: elements with <CompatibilityInfo BlockingType="Hard"/>."""
    out = []
    for m in re.finditer(r"<(Program|Device|DriverPackage|HardwareItem)\b([^>]*)>(.*?)</\1>", text or "", re.S):
        body = m.group(3)
        if re.search(r'BlockingType="Hard"', body) or re.search(r'BlockMigration="True"', m.group(2)):
            name = re.search(r'Name="([^"]*)"', m.group(2))
            title = re.search(r'Title="([^"]*)"', body)
            msg = re.search(r'Message="([^"]*)"', body)
            out.append({"kind": m.group(1), "name": _a(name.group(1) if name else "?", 200),
                        "title": _a(title.group(1) if title else "", 300), "message": _a(msg.group(1) if msg else "", 500)})
    return out


# ═════════════════════════════════ job runners ════════════════════════════════
def _post_scan() -> dict:
    fn = STATE.get("scan")
    if fn is not None:
        return fn()
    from collectors import patch_collector as PC
    if PC._INSTANCE is not None:
        return PC._INSTANCE.report()       # also sends the new inventory to the server
    return PC.collect()


def verify_install(job: dict, inv: dict) -> dict:
    """After the install (and reboot): what the job installed must be installed and no longer pending."""
    res = job.get("result") or {}
    want = [i["id"] for i in res.get("installed") or [] if i.get("id")]
    pending = {str(i.get("id") or "").lower() for i in inv.get("items") or [] if i.get("kind") == "pending"}
    installed = {str(i.get("id") or "").lower() for i in inv.get("items") or [] if i.get("kind") == "installed"}
    still = [w for w in want if w.lower() in pending]
    if is_windows():
        missing = [w for w in want if w.lower().startswith("kb") and w.lower() not in installed]
    else:
        missing = []
    ok = not still and not missing
    return {"ok": ok, "checked": len(want), "still_pending": still, "not_in_installed_list": missing,
            "pending_after": inv.get("pending_total"), "pending_security_after": inv.get("pending_security"),
            "reboot_pending_after": inv.get("reboot_pending"), "scanned_at": inv.get("scanned_at")}


def _finish(job: dict, state: str, error: Optional[str] = None) -> None:
    job["state"] = state
    job["error"] = _a(error, 1000) if error else None
    job["finished_at"] = _now()
    emit(job, "finished", error or state, result={k: v for k, v in (job.get("result") or {}).items()}, final_state=state)


def _post_scan_and_verify(job: dict) -> None:
    emit(job, "post_scan", "collecting the patch inventory again")
    try:
        inv = _post_scan()
    except Exception as e:  # noqa: BLE001
        job.setdefault("result", {})["verification"] = {"ok": None, "error": _a(e, 300)}
        _finish(job, "done" if not (job.get("result") or {}).get("failed") else "partial", None)
        return
    kind = job.get("kind")
    if kind == "install":
        v = verify_install(job, inv)
    elif kind == "rollback":
        v = verify_rollback(job, inv)
    elif kind == "os_upgrade":
        now = os_version()
        before = job.get("os_before") or {}
        changed = (now.get("version") != before.get("version")) or (is_windows() and now.get("build") != before.get("build")
                                                                       and str(now.get("build", "")).split(".")[0] != str(before.get("build", "")).split(".")[0])
        v = {"ok": bool(changed), "os_before": before, "os_after": now}
        job.setdefault("result", {})["os_after"] = now
    else:
        v = {"ok": True}
    job.setdefault("result", {})["verification"] = v
    emit(job, "verified" if v.get("ok") else "verify_failed", json.dumps(v, default=str)[:600])
    failed = (job.get("result") or {}).get("failed") or []
    if v.get("ok") is False:
        _finish(job, "failed", "verification failed: " + (
            f"still pending: {', '.join(v.get('still_pending') or [])}" if v.get("still_pending") else
            f"not in the installed list: {', '.join(v.get('not_in_installed_list') or [])}" if v.get("not_in_installed_list") else
            f"OS version unchanged ({(v.get('os_after') or {}).get('version')})" if kind == "os_upgrade" else
            v.get("detail") or "see the log"))
    else:
        _finish(job, "partial" if failed else "done", f"{len(failed)} update(s) failed" if failed else None)


def verify_rollback(job: dict, inv: dict) -> dict:
    a = job.get("args") or {}
    if a.get("kb"):
        kb = str(a["kb"]).upper()
        inst = {str(i.get("id") or "").upper() for i in inv.get("items") or [] if i.get("kind") == "installed"}
        return {"ok": kb not in inst, "detail": f"{kb} {'still' if kb in inst else 'no longer'} in the installed list"}
    if a.get("package"):
        target = (job.get("result") or {}).get("target_version")
        got = None
        for i in inv.get("items") or []:
            if i.get("kind") == "installed" and i.get("id") == a["package"]:
                got = i.get("version")
        return {"ok": got == target if target and got else None, "detail": f"{a['package']} is now {got or 'unknown'} (target {target})"}
    return {"ok": True, "detail": "transaction undone"}


def run_linux_install(job: dict) -> None:
    a = job["args"]
    scope, items = a.get("scope") or "security", a.get("items") or []
    pm = package_manager()
    if pm in ("dnf", "yum"):
        cmd = [pm, "-y"] + dnf_scope_args(pm, scope, items)
        _run_pm(job, cmd, pm)
        if job.get("state") == "failed":
            return
        if job["result"].get("installed"):
            rc, out = run([pm, "history", "list"], 120)
            hist = parse_dnf_history_list(out)
            if hist:
                job["result"]["transaction_id"] = hist[0]["id"]     # what "Roll back" undoes later
    elif pm == "apt":
        emit(job, "searching", "apt-get update")
        rc, out = run(["apt-get", "update"], 900)
        lk = lock_message(out)
        if lk:
            return _finish(job, "failed", lk)
        if rc != 0:
            emit(job, "searching", f"apt-get update exit {rc}: {out.strip()[-300:]} - continuing with the cached lists")
        rc, out = run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade"], 600)
        from collectors.patch_collector import parse_apt_simulate
        pend = parse_apt_simulate(out) if rc == 0 else []
        if scope in ("security", "critical_important"):
            names = [p["id"] for p in pend if p["severity"] == "security"]
        elif scope == "items":
            names = [re.sub(r"[^A-Za-z0-9_.+:~-]", "", str(i)) for i in items]
            names = [n for n in names if n and not n.startswith("-")]
        else:
            names = [p["id"] for p in pend]
        job["result"]["planned"] = names
        if not names:
            job["result"].update({"installed": [], "failed": [], "nothing_to_do": True})
            emit(job, "searching", "nothing to install for this scope")
            return
        emit(job, "searching", f"{len(names)} package(s) to install: {', '.join(names[:20])}{' ...' if len(names) > 20 else ''}", n=0, m=len(names))
        base = ["apt-get", "-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"]
        cmd = base + (["dist-upgrade"] if scope == "all" else ["install", "--only-upgrade"] + names)
        job["_m"] = len(names)
        _run_pm(job, cmd, "apt")
    else:
        _finish(job, "failed", "no dnf, yum or apt-get on this machine")


def _run_pm(job: dict, cmd: list, pm: str) -> None:
    """Run a dnf / yum / apt-get transaction streaming progress. Sets result installed / failed."""
    res = job.setdefault("result", {})
    res.setdefault("installed", [])
    res.setdefault("failed", [])
    st = {"dl": 0, "unpack": 0, "nothing": False, "last_emit": 0.0, "error": []}
    emit(job, "searching", f"{' '.join(cmd)}")

    def on_line(line: str):
        _append_log(job["job_id"], "  | " + line)
        lk = lock_message(line)
        if lk:
            return "abort:" + lk
        low = line.lower()
        if "nothing to do" in low or "no packages marked for update" in low or "0 upgraded, 0 newly installed" in low:
            st["nothing"] = True
        if line.startswith("Error:") or line.startswith("E: "):
            st["error"].append(line)
        m = DNF_DOWNLOAD.match(line.strip())
        if m:
            emit(job, "downloading", m.group(3), n=int(m.group(1)), m=int(m.group(2)), item=m.group(3))
            return None
        m = DNF_STEP.match(line)
        if m and m.group(1) in ("Installing", "Upgrading", "Updating", "Downgrading", "Reinstalling"):
            name = m.group(2)
            if name not in res.setdefault("installed_names", []):
                res["installed_names"].append(name)
            emit(job, "installing", f"{m.group(1).lower()} {name}", n=int(m.group(3)), m=int(m.group(4)), item=name)
            return None
        m = APT_GET.match(line)
        if m:
            st["dl"] += 1
            emit(job, "downloading", m.group(2), n=st["dl"], m=job.get("_m"), item=m.group(2))
            return None
        m = APT_UNPACK.match(line)
        if m:
            st["unpack"] += 1
            res.setdefault("installed_names", []).append(f"{m.group(1)}={m.group(2)}")
            emit(job, "installing", f"unpacking {m.group(1)} {m.group(2)}", n=st["unpack"], m=job.get("_m"), item=m.group(1))
            return None
        if APT_SETUP.match(line) and time.monotonic() - st["last_emit"] > 5:
            st["last_emit"] = time.monotonic()
            emit(job, "installing", line.strip()[:200])
        return None

    rc, tail = run_stream(cmd, on_line)
    names = res.pop("installed_names", [])
    if pm == "apt":
        res["installed"] = [{"id": n.split("=")[0], "title": n} for n in names]
    else:
        seen = []
        for n in names:
            nm = rpm_name(n)
            if nm not in [s["id"] for s in seen]:
                seen.append({"id": nm, "title": n})
        res["installed"] = seen
    if rc == 125:
        return _finish(job, "failed", tail.splitlines()[-1].replace("ABORTED: ", ""))
    if rc != 0:
        lk = lock_message(tail)
        msg = lk or ("; ".join(st["error"][-3:]) if st["error"] else f"{cmd[0]} exit {rc}: {tail.strip()[-400:]}")
        res["failed"] = [{"id": "transaction", "title": " ".join(cmd), "error": _a(msg, 600)}]
        return _finish(job, "failed", msg)
    if st["nothing"] and not res["installed"]:
        res["nothing_to_do"] = True
        emit(job, "installing", "nothing to install for this scope")


def run_windows_install(job: dict) -> None:
    a = job["args"]
    session = _com("Microsoft.Update.Session")
    try:
        session.ClientApplicationID = "GuardLynx agent"
    except Exception:  # noqa: BLE001
        pass
    job["_session"] = session
    emit(job, "searching", "Windows Update: IsInstalled=0 and IsHidden=0 and Type='Software'")
    ups = windows_search(session, "IsInstalled=0 and IsHidden=0 and Type='Software'")
    chosen = [u for u in ups if wu_matches(wu_update_info(u), a.get("scope") or "security", a.get("items") or [])]
    job["result"]["planned"] = [wu_update_info(u)["kb"] or wu_update_info(u)["title"] for u in chosen]
    emit(job, "searching", f"{len(ups)} update(s) offered, {len(chosen)} match the scope '{a.get('scope')}'", n=0, m=len(chosen))
    if not chosen:
        job["result"].update({"installed": [], "failed": [], "nothing_to_do": True})
        return
    for u in chosen:
        try:
            if not bool(getattr(u, "EulaAccepted", True)):
                u.AcceptEula()
        except Exception:  # noqa: BLE001
            pass
    r = windows_install(job, chosen)
    job.pop("_session", None)
    job["result"].update({"installed": r["installed"], "failed": r["failed"], "reboot_required_by_wu": r["reboot_required"]})


def run_install(job: dict) -> None:
    job.setdefault("result", {})
    if is_windows():
        run_windows_install(job)
    else:
        run_linux_install(job)
    if job.get("state") in ("failed", "done", "partial"):
        return
    res = job["result"]
    if res.get("nothing_to_do") and not res.get("installed"):
        emit(job, "nothing_to_do", "no update matched the scope")
    req = res.get("reboot_required_by_wu")
    rb, why = reboot_pending()
    required = bool(req) or bool(rb)
    if req and not rb:
        why = "Windows Update reports a reboot is required"
    if not res.get("installed") and res.get("failed") and not res.get("nothing_to_do"):
        return _finish(job, "failed", f"{len(res['failed'])} update(s) failed, none installed")
    if _do_reboot(job, required, why if required else "policy 'always'"):
        save_job(job)
        return                                 # verification after the machine is back (patch_job_status verify)
    _post_scan_and_verify(job)


def run_rollback(job: dict) -> None:
    a = job["args"]
    job.setdefault("result", {})
    if is_windows():
        kb = str(a.get("kb") or "").upper().replace(" ", "")
        m = re.match(r"^KB(\d{5,8})$", kb)
        if not m:
            return _finish(job, "failed", "a KB number (KB1234567) is required to roll back on Windows")
        title = str(a.get("title") or "")
        if re.search(r"servicing stack", title, re.I):
            return _finish(job, "failed", f"{kb} is a servicing stack update - Windows never allows removing it (not with wusa, not with "
                                          "DISM). If it causes a problem, restore the VM snapshot / backup taken before the update.")
        cmd = ["wusa.exe", "/uninstall", f"/kb:{m.group(1)}", "/quiet", "/norestart"]
        emit(job, "uninstalling", " ".join(cmd), n=1, m=1, item=kb)
        rc, out = run(cmd, 3600)
        status, text = wusa_result(rc)
        job["result"].update({"wusa_exit": rc, "wusa_status": status})
        if status in ("ok", "ok_reboot"):
            job["result"]["removed"] = [kb]
            emit(job, "uninstalled", f"{kb}: {text}")
            required = status == "ok_reboot"
        else:
            detail = f"{kb}: {text}" + (f". {PERMANENT_HINT}" if status == "permanent" else "")
            if status == "error" and re.search(r"cumulative", title, re.I):
                detail += f". Cumulative updates often cannot be removed with wusa: {PERMANENT_HINT}"
            return _finish(job, "failed", detail)
    elif a.get("action") == "boot_kernel":
        # roll back a kernel by booting an older one that is STILL INSTALLED on the machine - no download needed
        rel = re.sub(r"[^A-Za-z0-9_.+~-]", "", str(a.get("kernel") or ""))
        if not rel:
            return _finish(job, "failed", "kernel (the release to boot, e.g. 5.15.0-185-generic) is required")
        job["result"]["target_kernel"] = rel
        if rel == running_kernel():
            return _finish(job, "done", f"{rel} is already the running kernel - nothing to do")
        emit(job, "searching", f"selecting installed kernel {rel} for the next boot")
        ok, detail = set_boot_kernel(rel)
        if not ok:
            return _finish(job, "failed", detail)
        job["result"]["boot_selected"] = detail
        emit(job, "selected", detail)
        # booting another kernel only takes effect after a restart
        if not _do_reboot(job, True, f"boot kernel {rel}"):
            return _finish(job, "done", detail + " - reboot when ready to boot it")
        save_job(job)
        return
    else:
        pm = package_manager()
        if pm in ("dnf", "yum"):
            tid = a.get("transaction_id")
            try:
                tid = int(tid)
            except (TypeError, ValueError):
                return _finish(job, "failed", "transaction_id (from the transaction list) is required for dnf / yum")
            rc, out = run([pm, "history", "info", str(tid)], 120)
            info = parse_dnf_history_info(out)
            job["result"]["transaction"] = info
            emit(job, "searching", f"undo transaction {tid}: {len(info.get('packages') or [])} package change(s)")
            _run_pm(job, [pm, "-y", "history", "undo", str(tid)], pm)
            if job.get("state") == "failed":
                err = job.get("error") or ""
                if re.search(r"no package|cannot find rpm|not available|unable to find", err, re.I):
                    job["error"] = _a(err + " - the previous package versions are no longer in the enabled repositories or the "
                                            "dnf cache, so this transaction cannot be undone", 1000)
                    save_job(job)
                return
        elif pm == "apt":
            pkg = re.sub(r"[^A-Za-z0-9_.+-]", "", str(a.get("package") or ""))
            if not pkg:
                return _finish(job, "failed", "package is required to roll back with apt")
            info = apt_previous(pkg)
            req_ver = str(a.get("version") or "").strip()
            if req_ver:
                # roll back to a specific version the console offered (from apt-cache policy or the .deb cache)
                if not VER_RE.match(req_ver):
                    return _finish(job, "failed", f"invalid version {req_ver!r}")
                if req_ver == info.get("installed"):
                    return _finish(job, "done", f"{pkg} {req_ver} is already installed - nothing to do")
                src, deb = apt_where(pkg, req_ver)
                if src is None:
                    return _finish(job, "failed", f"{pkg} {req_ver} is not in the repositories or the apt cache "
                                                  f"({APT_ARCHIVES}) - pick a version the machine still has")
                chosen, source, chosen_deb = req_ver, src, deb
            else:
                if not info.get("previous"):
                    return _finish(job, "failed", f"no earlier version of {pkg} in /var/log/dpkg.log - nothing to roll back to")
                if info.get("source") is None:
                    return _finish(job, "failed", f"{pkg} {info['previous']} is no longer in the repositories or the apt cache "
                                                  f"({APT_ARCHIVES}) - it cannot be reinstalled")
                chosen, source, chosen_deb = info["previous"], info["source"], info.get("deb")
            job["result"]["target_version"] = chosen
            target = chosen_deb if source == "cache" else f"{pkg}={chosen}"
            targets = [target]
            base = ["apt-get", "-y", "--allow-downgrades", "-o", "Dpkg::Options::=--force-confold", "install"]
            # v9.21.2: a dry run first. apt refuses to put ONE package back when another package needs exactly its
            # version ("E: Unable to correct problems, you have held broken packages"), e.g. libdw1 without libelf1.
            # Then the packages the same update moved together go back together, and the job says which.
            rc, sim = run(["apt-get", "-s"] + base[1:] + targets, 300)
            if rc != 0 and APT_DEP_ERROR.search(sim):
                comps = apt_companions(pkg, chosen, info.get("_logs") or [])
                gone = [c for c in comps if not c["source"]]
                if gone:
                    return _finish(job, "failed", f"{pkg} {chosen} can only go back together with "
                                   + ", ".join(f"{c['package']} {c['to']}" for c in gone)
                                   + f", which is no longer in the repositories or the apt cache ({APT_ARCHIVES})")
                if comps:
                    targets += [c["deb"] if c["source"] == "cache" else f"{c['package']}={c['to']}" for c in comps]
                    job["result"]["also_rolled_back"] = [{"package": c["package"], "from": c["from"], "to": c["to"], "why": c["why"]} for c in comps]
                    emit(job, "searching", f"{pkg} cannot go back alone; rolling back together: "
                         + "; ".join(f"{c['package']} {c['from']} -> {c['to']} ({c['why']})" for c in comps))
                    rc, sim = run(["apt-get", "-s"] + base[1:] + targets, 300)
                if rc != 0 and APT_DEP_ERROR.search(sim):
                    why = apt_unmet(sim)
                    return _finish(job, "failed", f"apt cannot roll {pkg} back to {chosen}: another installed package "
                                   "needs the current version" + (f" ({why})" if why else "")
                                   + ". Nothing was changed. Roll back that package too, or restore the snapshot taken before the update.")
            job["_m"] = len(targets)
            _run_pm(job, base + targets, "apt")
            if job.get("state") == "failed":
                return
        else:
            return _finish(job, "failed", "no dnf, yum or apt-get on this machine")
        rb, why = reboot_pending()
        required = bool(rb)
    if _do_reboot(job, required, "rollback" if required else "policy 'always'"):
        save_job(job)
        return
    _post_scan_and_verify(job)


def apt_previous(pkg: str) -> dict:
    import glob
    logs = []
    for f in sorted(glob.glob(DPKG_LOG_GLOB)):
        if f.endswith(".gz"):
            continue
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                logs.append(fh.read())
        except OSError:
            continue
    old, new = dpkg_previous_version(pkg, logs)
    out = {"package": pkg, "previous": old, "current": new, "source": None, "deb": None, "_logs": logs}
    if not old:
        return out
    rc, txt = run(["apt-cache", "policy", pkg], 60)
    pol = parse_apt_policy(txt) if rc == 0 else {"versions": []}
    out["installed"] = pol.get("installed")
    out["repository_versions"] = pol.get("versions")
    if old in (pol.get("versions") or []):
        out["source"] = "repository"
    else:
        deb = apt_cached_deb(pkg, old, APT_ARCHIVES)
        if deb:
            out["source"], out["deb"] = "cache", deb
    # v9.38.x: every version this machine could actually install right now (repo + local .deb cache),
    # plus, for a kernel, the kernels still installed on disk (bootable without any download).
    out["installed"] = out.get("installed") or pol.get("installed")
    out["available"] = apt_available_versions(pkg, pol, out.get("installed"))
    if is_kernel_package(pkg):
        out["installed_kernels"] = installed_kernels()
    return out


# ── available older versions + kernel rollback ───────────────────────────────
VER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+:~-]{0,127}$")


def dpkg_vercompare(a: str, op: str, b: str) -> bool:
    """`dpkg --compare-versions a op b` (op: lt, le, eq, ge, gt). False if dpkg is missing or the versions are odd."""
    if not a or not b:
        return False
    rc, _ = run(["dpkg", "--compare-versions", a, op, b], 15)
    return rc == 0


def apt_cached_versions(package: str, archives: str) -> dict:
    """{version: /var/cache/apt/archives/<deb>} for every cached .deb of `package` (any version)."""
    out: dict = {}
    try:
        names = sorted(os.listdir(archives))
    except OSError:
        return out
    pre = f"{package}_"
    for n in names:
        if n.startswith(pre) and n.endswith(".deb"):
            mid = n[len(pre):n.rfind("_")] if "_" in n[len(pre):] else None
            if mid:
                out[mid.replace("%3a", ":")] = os.path.join(archives, n)
    return out


def apt_available_versions(package: str, policy: Optional[dict] = None, installed: Optional[str] = None) -> list:
    """Every version of `package` this machine can install now, newest first. Each:
    {version, sources: ["repository"|"cache"], deb, installed: bool, older: bool}."""
    if policy is None:
        rc, txt = run(["apt-cache", "policy", package], 60)
        policy = parse_apt_policy(txt) if rc == 0 else {"versions": [], "installed": None}
    installed = installed or policy.get("installed")
    repo = list(policy.get("versions") or [])
    cached = apt_cached_versions(package, APT_ARCHIVES)
    order = list(repo)
    for v in cached:
        if v not in order:
            order.append(v)
    out = []
    for v in order:
        srcs = []
        if v in repo:
            srcs.append("repository")
        if v in cached:
            srcs.append("cache")
        if not srcs:
            continue
        out.append({"version": v, "sources": srcs, "deb": cached.get(v),
                    "installed": bool(installed and v == installed),
                    "older": bool(installed and v != installed and dpkg_vercompare(v, "lt", installed))})
    return out                                                           # apt-cache policy order: newest first


KERNEL_META_RE = re.compile(r"^linux-(image|headers|modules(-extra)?|generic|virtual|lowlatency)"
                            r"(-(generic|virtual|lowlatency|aws|azure|gcp|oracle|kvm|hwe[-0-9.]*))?$")
KERNEL_IMAGE_RE = re.compile(r"^linux-image-(\d[\w.+-]*?)(-(generic|virtual|lowlatency|aws|azure|gcp|oracle|kvm))?$")


def is_kernel_package(pkg: str) -> bool:
    """A kernel metapackage / image where 'rolling back' really means booting an older, still-installed kernel."""
    return bool(KERNEL_META_RE.match(pkg or "")) or bool(re.match(r"^linux-image-\d", pkg or ""))


def running_kernel() -> str:
    rc, out = run(["uname", "-r"], 10)
    return out.strip() if rc == 0 else ""


def installed_kernels() -> list:
    """Kernels still installed on this machine (bootable without any download), newest first. Each:
    {package, version, release, running: bool, vmlinuz: bool}. `release` is what GRUB boots, e.g. 5.15.0-185-generic."""
    rc, txt = run(["dpkg-query", "-W", "-f=${Package}\\t${Version}\\t${db:Status-Abbrev}\\n", "linux-image-*"], 60)
    if rc != 0:
        return []
    run_rel = running_kernel()
    out = []
    for line in txt.splitlines():
        q = line.split("\t")
        if len(q) < 3 or not q[2].strip().startswith("ii"):
            continue
        m = re.match(r"^linux-image-(\d[\w.+-]*)$", q[0])
        if not m:                                                        # skip the meta (linux-image-generic) itself
            continue
        rel = m.group(1)
        out.append({"package": q[0], "version": q[1], "release": rel,
                    "running": rel == run_rel, "vmlinuz": os.path.exists(f"/boot/vmlinuz-{rel}")})
    out.sort(key=cmp_to_key(lambda x, y: (1 if dpkg_vercompare(x["version"], "lt", y["version"]) else -1)))
    return out


def grub_cfg_path() -> Optional[str]:
    for p in ("/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", "/boot/efi/EFI/grub.cfg"):
        if os.path.isfile(p):
            return p
    return None


def grub_kernel_target(release: str, cfg_path: Optional[str] = None) -> Optional[str]:
    """The `grub-reboot` target for an installed kernel: the "<advanced-index>>&<entry-index>" path into the
    'Advanced options' submenu, parsed from grub.cfg. None if it cannot be found."""
    cfg_path = cfg_path or grub_cfg_path()
    if not cfg_path:
        return None
    try:
        with open(cfg_path, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return None
    needle = f"with linux {release}".lower()
    top, adv_idx, sub, depth, in_adv = -1, None, -1, 0, False
    for line in lines:
        s = line.strip().lower()
        if depth == 0 and (s.startswith("menuentry ") or s.startswith("submenu ")):
            top += 1
            if s.startswith("submenu ") and "advanced options" in s:
                in_adv, adv_idx, sub = True, top, -1
        elif depth == 1 and in_adv and (s.startswith("menuentry ") or s.startswith("submenu ")):
            sub += 1
            if needle in s and "recovery" not in s:
                return f"{adv_idx}>{sub}"
        depth += line.count("{") - line.count("}")
        if in_adv and depth <= 0:
            in_adv = False
    return None


def set_boot_kernel(release: str) -> tuple[bool, str]:
    """One-time boot of an installed kernel on the next reboot (GRUB). ("ok", detail) or (False, why)."""
    if not os.path.exists(f"/boot/vmlinuz-{release}"):
        return False, f"kernel {release} is not installed on this machine (/boot/vmlinuz-{release} is missing)"
    target = grub_kernel_target(release)
    for tool in ("grub-reboot", "grub2-reboot"):
        if shutil.which(tool):
            if target is None:
                return False, "could not find the kernel's entry in grub.cfg to select it"
            rc, out = run([tool, target], 60)
            if rc == 0:
                return True, f"GRUB will boot {release} on the next reboot (entry {target}, one-time via {tool})"
            return False, f"{tool} {target} failed: {out.strip()[-200:]}"
    return False, "no grub-reboot / grub2-reboot on this machine to select the kernel"


# ── OS upgrade ──────────────────────────────────────────────────────────────
EL_IDS = ("ol", "rhel", "almalinux", "rocky", "centos")
DISTRO_NAME = {"ol": "Oracle Linux", "rhel": "RHEL", "almalinux": "AlmaLinux", "rocky": "Rocky Linux", "centos": "CentOS"}


def upgrade_path() -> dict:
    """Which upgrade tool applies here: leapp (EL 7/8), do-release-upgrade (Ubuntu), windows, or unsupported."""
    if is_windows():
        return {"tool": "windows", "os": os_version()}
    r = os_release()
    osid = (r.get("ID") or "").lower()
    major = (r.get("VERSION_ID") or "").split(".")[0]
    if osid in EL_IDS and major in ("7", "8"):
        return {"tool": "leapp", "id": osid, "from": r.get("VERSION_ID"), "to_major": str(int(major) + 1), "name": r.get("PRETTY_NAME")}
    if osid in EL_IDS:
        return {"tool": None, "reason": f"{r.get('PRETTY_NAME') or osid} {r.get('VERSION_ID')}: leapp upgrades 7->8 and 8->9 only"}
    if osid == "ubuntu":
        return {"tool": "do-release-upgrade", "id": osid, "from": r.get("VERSION_ID"), "name": r.get("PRETTY_NAME")}
    return {"tool": None, "reason": f"{r.get('PRETTY_NAME') or osid or 'this OS'}: no supported in-place upgrade path "
                                    "(Oracle Linux / RHEL / Alma / Rocky 7->8, 8->9 with leapp; Ubuntu with do-release-upgrade; Windows)"}


def leapp_flags(osid: str, args: dict) -> list[str]:
    f = []
    if osid == "ol":
        f.append("--oraclelinux")
    if osid == "rhel" and not shutil.which("subscription-manager"):
        f.append("--no-rhsm")
    tgt = str(args.get("target") or "").strip()
    if re.match(r"^\d+\.\d+$", tgt):
        f += ["--target", tgt]
    return f


def leapp_install_cmd(osid: str, major: str, pm: str) -> list[list[str]]:
    """Commands that install leapp-upgrade from the vendor repository."""
    if osid == "ol":
        repos = "ol7_leapp,ol7_latest" if major == "7" else "ol8_leapp,ol8_appstream,ol8_baseos_latest"
        return [[pm, "-y", "install", f"--enablerepo={repos}", "leapp-upgrade"]]
    if osid in ("almalinux", "rocky", "centos"):
        data = {"almalinux": "leapp-data-almalinux", "rocky": "leapp-data-rocky", "centos": "leapp-data-almalinux"}[osid]
        return [[pm, "-y", "install", f"http://repo.almalinux.org/elevate/elevate-release-latest-el{major}.noarch.rpm"],
                [pm, "-y", "install", "leapp-upgrade", data]]
    if osid == "rhel":
        if major == "7":
            return [[pm, "-y", "install", "--enablerepo=rhel-7-server-extras-rpms", "leapp-upgrade"]]
        return [[pm, "-y", "install", "leapp-upgrade"]]
    return []


def _leapp(job: dict, path: dict, verb: str) -> Optional[dict]:
    """Install leapp if needed, run `leapp <verb>`, parse the report. Returns the report dict or None (job finished)."""
    pm = package_manager() or "yum"
    if not shutil.which("leapp"):
        for cmd in leapp_install_cmd(path["id"], path["from"].split(".")[0], pm):
            emit(job, "preparing", "installing leapp: " + " ".join(cmd))
            rc, out = run(cmd, 1800)
            _append_log(job["job_id"], out[-4000:])
            lk = lock_message(out)
            if rc != 0:
                _finish(job, "failed", lk or f"could not install leapp-upgrade (exit {rc}): {out.strip()[-400:]}")
                return None
    cmd = ["leapp", verb] + leapp_flags(path["id"], job["args"])
    emit(job, "checking" if verb == "preupgrade" else "upgrading", " ".join(cmd))
    lines = {"n": 0}

    def on_line(line):
        _append_log(job["job_id"], "  | " + line)
        lines["n"] += 1
        if lines["n"] % 50 == 0:
            emit(job, "checking" if verb == "preupgrade" else "upgrading", line.strip()[:200])
        return None
    rc, tail = run_stream(cmd, on_line, timeout=6 * 3600)
    job["result"]["leapp_exit"] = rc
    try:
        with open(LEAPP_REPORT, encoding="utf-8", errors="replace") as fh:
            rep = parse_leapp_report(fh.read())
    except (OSError, ValueError) as e:
        _finish(job, "failed", f"leapp {verb} exit {rc} and no report at {LEAPP_REPORT} ({e}): {tail.strip()[-400:]}")
        return None
    job["result"]["report"] = {"inhibitors": rep["inhibitors"], "high": rep["high"][:30], "counts": rep["counts"],
                               "entries": len(rep["entries"])}
    job["result"]["exit_code"] = rc
    return rep


def run_os_check(job: dict) -> None:
    job.setdefault("result", {})
    a = job["args"]
    pc = prechecks("os_upgrade_check")
    job["result"]["prechecks"] = pc["checks"]
    path = upgrade_path()
    job["result"]["path"] = path
    job["os_before"] = os_version()
    if path.get("tool") is None:
        return _finish(job, "failed", path.get("reason"))
    blockers = []
    if path["tool"] == "leapp":
        rep = _leapp(job, path, "preupgrade")
        if rep is None:
            return
        blockers = [i["title"] for i in rep["inhibitors"]]
        job["result"]["target"] = f"{DISTRO_NAME.get(path['id'], path['id'])} {job['args'].get('target') or path['to_major']}"
    elif path["tool"] == "do-release-upgrade":
        rb, why = reboot_pending()
        if rb:
            blockers.append(f"reboot pending ({why}) - do-release-upgrade refuses to run")
        rc, out = run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade"], 600)
        from collectors.patch_collector import parse_apt_simulate
        pend = parse_apt_simulate(out) if rc == 0 else []
        if pend:
            blockers.append(f"{len(pend)} package update(s) pending - install all updates first (do-release-upgrade needs an up-to-date system)")
        emit(job, "checking", "do-release-upgrade -c")
        rc, out = run(["do-release-upgrade", "-c"], 600)
        _append_log(job["job_id"], out[-4000:])
        m = re.search(r"New release '([^']+)' available", out)
        job["result"]["exit_code"] = rc
        if rc == 0 and m:
            job["result"]["target"] = f"Ubuntu {m.group(1)}"
        else:
            blockers.append("no new release offered (do-release-upgrade -c: " + (out.strip().splitlines() or ["no output"])[-1][:200] +
                            ") - check Prompt=lts|normal in /etc/update-manager/release-upgrades")
        job["result"]["report"] = {"inhibitors": [{"title": b, "summary": "", "severity": "high", "hints": [], "commands": []} for b in blockers]}
    else:
        if (a.get("method") or "auto") == "iso":
            r = windows_setup(job, scan_only=True)
            if r is None:
                return
            blockers = r
        else:
            session = _com("Microsoft.Update.Session")
            emit(job, "checking", "Windows Update: feature updates (Upgrades category)")
            try:
                ups = windows_search(session, f"IsInstalled=0 and Type='Software' and CategoryIDs contains '{WU_UPGRADES_CATEGORY.upper()}'")
            except Exception as e:  # noqa: BLE001
                return _finish(job, "failed", f"Windows Update search failed: {e}")
            offered = [wu_update_info(u) for u in ups]
            job["result"]["offered"] = offered
            if offered:
                job["result"]["target"] = offered[0]["title"]
            else:
                blockers.append("Windows Update offers no feature update for this machine (not eligible, or held by policy: "
                                "TargetReleaseVersion / WSUS approval / hardware requirements) - use an ISO path instead")
        job["result"].setdefault("report", {"inhibitors": [{"title": b, "summary": "", "severity": "high", "hints": [], "commands": []} for b in blockers]})
    fails = [c for c in pc["checks"] if c["status"] == "fail"]
    for c in fails:
        blockers.append(f"pre-check: {c['label']} - {c['detail']}")
    job["result"]["blockers"] = blockers
    job["result"]["passed"] = not blockers
    _finish(job, "done" if not blockers else "failed",
            None if not blockers else f"{len(blockers)} blocker(s): " + "; ".join(blockers[:5]))


def _iso_setup_path(iso_path: str) -> tuple[Optional[str], Optional[str]]:
    """setup.exe for a folder / drive / .iso path (an .iso is mounted with Mount-DiskImage). (path, error)."""
    p = str(iso_path or "").strip().strip('"')
    if not p:
        return None, "an ISO / setup folder path is required"
    if p.lower().endswith(".iso"):
        ps = ("$ErrorActionPreference='Stop'; $i = Mount-DiskImage -ImagePath '" + p.replace("'", "''") +
              "' -PassThru; ($i | Get-Volume).DriveLetter")
        rc, out = run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps], 300)
        letter = (out.strip().splitlines() or [""])[-1].strip()
        if rc != 0 or not re.match(r"^[A-Za-z]$", letter):
            return None, f"could not mount {p}: {out.strip()[-300:]}"
        p = f"{letter}:\\"
    setup = p if p.lower().endswith("setup.exe") else os.path.join(p, "setup.exe")
    if not os.path.isfile(setup):
        return None, f"setup.exe not found at {setup}"
    return setup, None


def windows_setup(job: dict, scan_only: bool) -> Optional[list]:
    setup, err = _iso_setup_path(job["args"].get("iso_path"))
    if err:
        _finish(job, "failed", err)
        return None
    cmd = [setup, "/auto", "upgrade", "/quiet", "/noreboot"] + (["/compat", "scanonly"] if scan_only else ["/dynamicupdate", "enable"])
    emit(job, "checking" if scan_only else "upgrading", " ".join(cmd))
    rc, out = run(cmd, 4 * 3600)
    status, text = setup_result(rc)
    job["result"]["setup_exit"] = _hr(rc)
    if scan_only:
        blockers = [] if status == "pass" else [text]
        compat = []
        panther = os.path.join((os.environ.get("SystemDrive") or "C:") + "\\", "$WINDOWS.~BT", "Sources", "Panther")
        try:
            for n in sorted(os.listdir(panther)):
                if n.lower().startswith("compatdata") and n.lower().endswith(".xml"):
                    with open(os.path.join(panther, n), encoding="utf-8", errors="replace") as fh:
                        compat += parse_compat_xml(fh.read())
        except OSError:
            pass
        job["result"]["compat"] = compat[:50]
        blockers += [f"{c['kind']} {c['name']}: {c['title'] or c['message']}" for c in compat[:20]]
        job["result"]["target"] = f"Windows setup at {setup}"
        return blockers
    if rc != 0:
        _finish(job, "failed", f"setup.exe: {text}")
        return None
    return []


def run_os_upgrade(job: dict) -> None:
    job.setdefault("result", {})
    a = job["args"]
    pre = load_job(a.get("precheck_job_id")) if a.get("precheck_job_id") else None
    ok_at = None
    if pre and pre.get("kind") == "os_upgrade_check" and pre.get("state") == "done" and (pre.get("result") or {}).get("passed"):
        try:
            ok_at = datetime.fromisoformat(str(pre.get("finished_at"))).timestamp()
        except ValueError:
            ok_at = None
    if not ok_at or time.time() - ok_at > PRECHECK_VALID_SECONDS:
        return _finish(job, "failed", "refused: this machine has no passed OS upgrade pre-check from the last 24 h "
                                      f"(pre-check job {a.get('precheck_job_id') or '-'}) - run the pre-check again")
    job["os_before"] = os_version()
    path = upgrade_path()
    job["result"]["path"] = path
    if path.get("tool") == "leapp":
        rep = _leapp(job, path, "upgrade")
        if rep is None:
            return
        if rep["inhibitors"] or job["result"].get("leapp_exit") not in (0, None):
            return _finish(job, "failed", f"leapp upgrade stopped (exit {job['result'].get('leapp_exit')}): " +
                           "; ".join(i["title"] for i in rep["inhibitors"][:5]))
        emit(job, "upgrading", "leapp staged the upgrade - it runs during the next boot (the machine is offline 30-90 min)")
        required, why = True, "leapp continues the upgrade in the next boot"
    elif path.get("tool") == "do-release-upgrade":
        cmd = ["do-release-upgrade", "-f", "DistUpgradeViewNonInteractive"]
        lines = {"n": 0}

        def on_line(line):
            _append_log(job["job_id"], "  | " + line)
            lines["n"] += 1
            if lines["n"] % 100 == 0:
                emit(job, "upgrading", line.strip()[:200])
            return "abort:" + lock_message(line) if lock_message(line) else None
        emit(job, "upgrading", " ".join(cmd))
        rc, tail = run_stream(cmd, on_line, timeout=6 * 3600)
        job["result"]["exit_code"] = rc
        if rc != 0:
            return _finish(job, "failed", f"do-release-upgrade exit {rc}: {tail.strip()[-400:]}")
        required, why = True, "release upgrade installed"
    elif path.get("tool") == "windows":
        if (a.get("method") or "auto") == "iso":
            if windows_setup(job, scan_only=False) is None:
                return
        else:
            session = _com("Microsoft.Update.Session")
            job["_session"] = session
            emit(job, "searching", "Windows Update: feature updates (Upgrades category)")
            ups = windows_search(session, f"IsInstalled=0 and Type='Software' and CategoryIDs contains '{WU_UPGRADES_CATEGORY.upper()}'")
            if not ups:
                job.pop("_session", None)
                return _finish(job, "failed", "Windows Update no longer offers a feature update for this machine")
            for u in ups[:1]:
                try:
                    if not bool(getattr(u, "EulaAccepted", True)):
                        u.AcceptEula()
                except Exception:  # noqa: BLE001
                    pass
            r = windows_install(job, ups[:1])
            job.pop("_session", None)
            job["result"].update({"installed": r["installed"], "failed": r["failed"]})
            if not r["installed"]:
                return _finish(job, "failed", "the feature update did not install: " + "; ".join(f["error"] for f in r["failed"]))
        required, why = True, "the feature update finishes during the restart"
    else:
        return _finish(job, "failed", path.get("reason") or "no supported upgrade path")
    if _do_reboot(job, required, why):
        save_job(job)
        return
    job["result"]["note"] = "upgrade staged; it completes when the machine is restarted (reboot policy 'never')"
    _finish(job, "done", None)


RUNNERS = {"install": run_install, "rollback": run_rollback, "os_upgrade_check": run_os_check, "os_upgrade": run_os_upgrade}


# ═════════════════════════════════ worker / commands ══════════════════════════
def _worker(job: dict, fn: Callable[[dict], None]) -> None:
    com_init = False
    if sys.platform == "win32" and STATE.get("com") is None:
        try:
            import pythoncom
            pythoncom.CoInitialize()
            com_init = True
        except Exception:  # noqa: BLE001
            pass
    try:
        fn(job)
        if job.get("state") == "running":
            _finish(job, "done", None)
    except Exception as e:  # noqa: BLE001
        job.pop("_session", None)
        _finish(job, "failed", f"{type(e).__name__}: {e}")
    finally:
        job.pop("_session", None)
        try:
            save_job(job)
        except OSError:
            pass
        STATE["current"] = None
        _release_lockfile(job["job_id"])
        if com_init:
            try:
                import pythoncom
                pythoncom.CoUninitialize()
            except Exception:  # noqa: BLE001
                pass


def _lockfile() -> str:
    return os.path.join(jobs_dir(), "running.lock")


def _release_lockfile(job_id) -> None:
    try:
        with open(_lockfile(), encoding="ascii") as fh:
            if fh.read().split()[0] == _safe_id(job_id):
                os.remove(_lockfile())
    except (OSError, IndexError):
        pass


def _other_running() -> Optional[str]:
    """Another job running now (this process), or a lock file of a live process (another agent instance)."""
    cur = STATE.get("current")
    if cur:
        return str(cur)
    try:
        with open(_lockfile(), encoding="ascii") as fh:
            p = fh.read().split()
        jid, pid = p[0], int(p[1])
    except (OSError, IndexError, ValueError):
        return None
    if pid == os.getpid():
        return None
    try:
        os.kill(pid, 0)
        return jid
    except OSError:
        return None


def summary(job: Optional[dict], tail: bool = True) -> dict:
    if not job:
        return {"success": False, "error": "unknown job"}
    out = {k: v for k, v in job.items() if not k.startswith("_")}
    out["success"] = True
    if tail:
        out["log"] = log_tail(job["job_id"])
    out["boot_time"] = boot_time()
    out["os_now"] = os_version()
    out["running_job"] = STATE.get("current")
    return out


def start_job(kind: str, args: dict, wait: bool = False) -> dict:
    """Start `kind` for args.job_id in the worker. Idempotent: a known job id answers its stored state."""
    args = dict(args or {})
    try:
        jid = _safe_id(args.get("job_id"))
    except ValueError as e:
        return {"success": False, "error": str(e)}
    with _lock:
        existing = load_job(jid)
        if existing is not None:
            s = summary(existing)
            s.update({"accepted": False, "duplicate": True, "message": f"job {jid} is already known here ({existing.get('state')})"})
            return s
        other = _other_running()
        if other:
            return {"success": False, "busy": True, "error": f"another patch job ({other}) is running on this machine - one at a time"}
        job = {"schema": SCHEMA, "job_id": jid, "kind": kind, "args": {k: v for k, v in args.items() if k != "job_id"},
               "state": "running", "phase": "accepted", "started_at": _now(), "finished_at": None, "pid": os.getpid(),
               "boot_time_at_start": boot_time(), "os_before": None, "result": {}, "error": None, "progress": None}
        save_job(job)
        try:
            with open(_lockfile(), "w", encoding="ascii") as fh:
                fh.write(f"{jid} {os.getpid()}\n")
        except OSError:
            pass
        STATE["current"] = jid
    emit(job, "accepted", f"{kind} accepted by the agent")
    t = threading.Thread(target=_worker, args=(job, RUNNERS[kind]), name=f"patch-job-{jid}", daemon=True)
    STATE["thread"] = t
    t.start()
    if wait:
        t.join()
    return {"success": True, "accepted": True, "job_id": jid, "kind": kind, "state": job["state"], "os": os_version(),
            "boot_time": boot_time()}


def _verify_after_reboot(job: dict) -> dict:
    """patch_job_status verify: the machine restarted since the reboot was scheduled -> back online,
    post-scan, verification (in the worker; the answer says 'verifying')."""
    rb = job.get("reboot") or {}
    bt = boot_time()
    before = rb.get("boot_time_before")
    if bt is None or before is None or bt <= float(before) + 1:
        s = summary(job)
        s["rebooted"] = False
        return s
    with _lock:
        if STATE.get("current"):
            s = summary(job)
            s["rebooted"] = True
            return s
        job["state"] = "verifying"
        job["back_online_at"] = _now()
        save_job(job)
        STATE["current"] = job["job_id"]
    emit(job, "back_online", f"the machine restarted (boot at {datetime.fromtimestamp(bt, timezone.utc).isoformat()}); "
                             f"now {os_version().get('name')} {os_version().get('version') or ''} {os_version().get('build') or ''}")
    t = threading.Thread(target=_worker, args=(job, _post_scan_and_verify), name=f"patch-verify-{job['job_id']}", daemon=True)
    STATE["thread"] = t
    t.start()
    s = summary(job)
    s["rebooted"] = True
    return s


KEEP_DAYS = 90


def recover_interrupted() -> list[str]:
    """At load: jobs left 'running' by an earlier agent process were interrupted (agent restart / crash);
    finished job records older than KEEP_DAYS are deleted (the server keeps its own copy)."""
    out = []
    try:
        names = os.listdir(jobs_dir(create=False))
    except OSError:
        return out
    cutoff = time.time() - KEEP_DAYS * 86400
    for n in list(names):
        p = os.path.join(jobs_dir(create=False), n)
        if n.endswith((".json", ".log")):
            try:
                if os.path.getmtime(p) < cutoff:
                    job = load_job(n.rsplit(".", 1)[0]) if n.endswith(".json") else None
                    if job is None or job.get("state") not in ("running", "verifying", "reboot_scheduled"):
                        os.remove(p)
                        names.remove(n)
            except OSError:
                pass
    for n in names:
        if not n.endswith(".json"):
            continue
        job = load_job(n[:-5])
        if not job or job.get("state") not in ("running", "verifying") or job.get("pid") == os.getpid():
            continue
        job["state"] = "interrupted"
        job["error"] = (f"the agent restarted (pid {job.get('pid')} -> {os.getpid()}) while the job was "
                        f"in phase '{job.get('phase')}' - check the package manager / Windows Update history")
        job["finished_at"] = _now()
        _append_log(job["job_id"], f"{_now()} [interrupted] {job['error']}")
        try:
            save_job(job)
        except OSError:
            pass
        out.append(job["job_id"])
    try:
        os.remove(_lockfile()) if os.path.exists(_lockfile()) and _other_running() is None else None
    except OSError:
        pass
    return out


# ── the commands ────────────────────────────────────────────────────────────
def cmd_precheck(args: dict) -> dict:
    a = args or {}
    return prechecks(str(a.get("kind") or "install"), str(a.get("method") or "auto"))


def cmd_install(args: dict) -> dict:
    a = args or {}
    if (a.get("scope") or "security") not in ("security", "critical_important", "all", "items"):
        return {"success": False, "error": f"unknown scope {a.get('scope')!r}"}
    if a.get("scope") == "items" and not a.get("items"):
        return {"success": False, "error": "scope 'items' needs a list of KBs / packages"}
    if not a.get("force"):
        pc = prechecks("install")
        if pc["blocking"]:
            return {"success": False, "refused": True, "prechecks": pc["checks"],
                    "error": "pre-checks failed: " + "; ".join(f"{c['label']}: {c['detail']}" for c in pc["checks"] if c["status"] == "fail")}
    return start_job("install", a)


def cmd_rollback(args: dict) -> dict:
    a = args or {}
    if a.get("action") == "boot_kernel":
        if not a.get("kernel"):
            return {"success": False, "error": "kernel (the installed release to boot) is required for action boot_kernel"}
    elif not (a.get("kb") or a.get("transaction_id") or a.get("package")):
        return {"success": False, "error": "kb (Windows), transaction_id (dnf / yum) or package (apt) is required"}
    pc = prechecks("rollback")
    if pc["blocking"]:
        return {"success": False, "refused": True, "prechecks": pc["checks"],
                "error": "pre-checks failed: " + "; ".join(f"{c['label']}: {c['detail']}" for c in pc["checks"] if c["status"] == "fail")}
    return start_job("rollback", a)


def cmd_os_check(args: dict) -> dict:
    return start_job("os_upgrade_check", args or {})


def cmd_os_upgrade(args: dict) -> dict:
    a = args or {}
    if not a.get("precheck_job_id"):
        return {"success": False, "refused": True, "error": "precheck_job_id is required (a passed pre-check from the last 24 h)"}
    return start_job("os_upgrade", a)


def cmd_status(args: dict) -> dict:
    a = args or {}
    if not a.get("job_id"):
        return {"success": True, "running_job": STATE.get("current"), "boot_time": boot_time(), "os_now": os_version()}
    job = load_job(a["job_id"])
    if job is None:
        return {"success": False, "unknown": True, "error": f"job {a['job_id']} is not known on this machine",
                "running_job": STATE.get("current"), "boot_time": boot_time()}
    if a.get("verify") and job.get("state") == "reboot_scheduled":
        return _verify_after_reboot(job)
    return summary(job)


def cmd_history(args: dict) -> dict:
    """Rollback picker. Linux dnf/yum: {transactions} or with transaction_id {transaction}; apt: {package} ->
    previous version and whether it can be installed; Windows: the KB list comes from the inventory."""
    a = args or {}
    if is_windows():
        return {"success": True, "tool": "wusa", "note": "Windows: pick the KB from the installed list; wusa /uninstall removes it"}
    pm = package_manager()
    if pm in ("dnf", "yum"):
        if a.get("transaction_id"):
            rc, out = run([pm, "history", "info", str(int(a["transaction_id"]))], 120)
            if rc != 0:
                return {"success": False, "error": f"{pm} history info exit {rc}: {out.strip()[-300:]}"}
            return {"success": True, "tool": pm, "transaction": parse_dnf_history_info(out)}
        rc, out = run([pm, "history", "list"], 120)
        if rc != 0:
            return {"success": False, "error": lock_message(out) or f"{pm} history list exit {rc}: {out.strip()[-300:]}"}
        return {"success": True, "tool": pm, "transactions": parse_dnf_history_list(out)[:100]}
    if pm == "apt":
        pkg = re.sub(r"[^A-Za-z0-9_.+-]", "", str(a.get("package") or ""))
        if not pkg:
            return {"success": True, "tool": "apt", "note": "give a package name"}
        info = apt_previous(pkg)
        info.pop("_logs", None)                             # the raw dpkg.log is for the rollback itself, not for the answer
        return {"success": True, "tool": "apt", "package": info}
    return {"success": False, "error": "no dnf, yum or apt-get on this machine"}


try:                                                             # console commands (utils/commands.py registry)
    recover_interrupted()
except Exception:                                                # noqa: BLE001
    pass

try:
    from utils.commands import register as _register
    _register("patch_precheck", cmd_precheck)
    _register("patch_install", cmd_install)
    _register("patch_rollback", cmd_rollback)
    _register("patch_history", cmd_history)
    _register("os_upgrade_check", cmd_os_check)
    _register("os_upgrade", cmd_os_upgrade)
    _register("patch_job_status", cmd_status)
except Exception:                                                # noqa: BLE001 - unit tests import this module standalone
    pass
