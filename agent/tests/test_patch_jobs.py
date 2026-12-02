"""Patch jobs (collectors/patch_jobs.py, v9.3): install / roll back / OS upgrade.

    cd agent && python -m pytest tests/test_patch_jobs.py -q

Nothing here touches the sandbox's own packages: the Windows Update Agent is a fake COM
object tree, dnf / yum / apt-get / leapp / do-release-upgrade / wusa.exe are bash scripts
on a private PATH (bash builtins only), the reboot is captured, /etc/os-release, the leapp
report, dpkg.log, the apt cache and /sys/class/power_supply are temp files.
"""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import patch_jobs as PJ      # noqa: E402
from utils import commands as REG            # noqa: E402

LINUX = sys.platform.startswith("linux")


# ── fake Windows Update Agent (COM) ─────────────────────────────────────────
class Coll:
    def __init__(self, items=None):
        self.items = list(items or [])

    @property
    def Count(self):
        return len(self.items)

    def Item(self, i):
        return self.items[i]

    def Add(self, x):
        self.items.append(x)
        return len(self.items) - 1


class Cat:
    def __init__(self, name, cid):
        self.Name, self.CategoryID = name, cid


SEC = Cat("Security Updates", "0FA1201D-4330-4FA8-8AE9-B877473B6441")
CRIT = Cat("Critical Updates", "E6CF1350-C01B-414D-A61F-263D14D133B4")
DRV = Cat("Drivers", "EBFC1FC5-71A4-4F7B-9ACA-3B9A503104A0")
UPG = Cat("Upgrades", "3689BDC8-B205-4AF4-8D4A-A63924C5E9D5")


class Upd:
    def __init__(self, title, kb=None, sev="", cats=(), reboot=False, downloaded=False):
        self.Title = title
        self.KBArticleIDs = Coll([kb] if kb else [])
        self.MsrcSeverity = sev
        self.Categories = Coll(cats)
        self.RebootRequired = reboot
        self.IsDownloaded = downloaded
        self.EulaAccepted = False
        self.MaxDownloadSize = 50 * 1024 * 1024
        self.accepted = False

    def AcceptEula(self):
        self.accepted = True
        self.EulaAccepted = True


class R:
    def __init__(self, code=2, reboot=False, hr=0):
        self.ResultCode, self.RebootRequired, self.HResult = code, reboot, hr

    def GetUpdateResult(self, i):
        return R(self.ResultCode, self.RebootRequired, self.HResult)


class Session:
    def __init__(self, updates, fail_download=(), fail_install=(), busy=False):
        self.updates = updates
        self.fail_download, self.fail_install, self.busy = set(fail_download), set(fail_install), busy
        self.criteria, self.downloaded, self.installed = [], [], []
        self.ClientApplicationID = None

    def CreateUpdateSearcher(self):
        sess = self

        class S:
            Online = False

            def Search(self, criteria):
                sess.criteria.append(criteria)
                if "CategoryIDs contains" in criteria:
                    ups = [u for u in sess.updates if any(c is UPG for c in u.Categories.items)]
                else:
                    ups = [u for u in sess.updates if not any(c is UPG for c in u.Categories.items)]
                return type("Res", (), {"Updates": Coll(ups)})()
        return S()

    def CreateUpdateDownloader(self):
        sess = self

        class D:
            Updates = None

            def Download(self):
                u = self.Updates.Item(0)
                kb = u.KBArticleIDs.Item(0) if u.KBArticleIDs.Count else u.Title
                if kb in sess.fail_download:
                    return R(4, hr=0x80240022)
                sess.downloaded.append(kb)
                return R(2)
        return D()

    def CreateUpdateInstaller(self):
        sess = self

        class I:
            Updates = None
            ForceQuiet = False
            AllowSourcePrompts = True
            IsBusy = sess.busy

            def Install(self):
                u = self.Updates.Item(0)
                kb = u.KBArticleIDs.Item(0) if u.KBArticleIDs.Count else u.Title
                assert self.ForceQuiet is True
                if kb in sess.fail_install:
                    return R(4, hr=0x80070643)
                sess.installed.append(kb)
                return R(2, reboot=u.RebootRequired)
        return I()


def com_factory(session):
    def f(progid):
        if progid == "Microsoft.Update.Session":
            return session
        if progid == "Microsoft.Update.UpdateColl":
            return Coll()
        raise AssertionError(progid)
    return f


# ── fake binaries ───────────────────────────────────────────────────────────
DNF_UPGRADE = r'''#!/bin/bash
echo "$0 $*" >> "$FAKE_CALLS"
case "$*" in
  *"history list"*)
    echo "ID     | Command line             | Date and time    | Action(s)      | Altered"
    echo "-------------------------------------------------------------------------------"
    echo "    13 | -y upgrade --security    | 2026-11-06 10:00 | Upgrade        |    2   "
    echo "    12 | install leapp-upgrade    | 2026-10-01 10:00 | Install        |   12 EE"
    exit 0 ;;
  *"history info 12"*)
    echo "Transaction ID : 12"
    echo "Begin time     : Thu 01 Oct 2026 10:00:00 AM UTC"
    echo "User           : root <root>"
    echo "Return-Code    : Success"
    echo "Command Line   : install leapp-upgrade"
    echo "Packages Altered:"
    echo "    Install  leapp-upgrade-el8toel9-0.20.0-2.0.1.el8.noarch @ol8_leapp"
    echo "    Upgrade  openssl-libs-1:3.0.7-27.el9.x86_64 @ol9_baseos_latest"
    echo "    Upgraded openssl-libs-1:3.0.7-25.el9.x86_64 @@System"
    exit 0 ;;
  *"history undo 12"*)
    if [ -n "$FAKE_UNDO_MISSING" ]; then
      echo "Error: No package openssl-libs-1:3.0.7-25.el9.x86_64 available."
      exit 1
    fi
    echo "Downloading Packages:"
    echo "(1/1): openssl-libs-3.0.7-25.el9.x86_64.rpm   1.2 MB/s | 2.1 MB  00:01"
    echo "  Downgrading      : openssl-libs-1:3.0.7-25.el9.x86_64     1/2"
    echo "  Cleanup          : openssl-libs-1:3.0.7-27.el9.x86_64     2/2"
    echo "Complete!"
    exit 0 ;;
  *"--sec-severity"*|*"--security"*|*" upgrade"*|*"upgrade "*)
    if [ -n "$FAKE_LOCK" ]; then
      echo "Waiting for process with pid 4242 to finish."
      while :; do :; done
    fi
    if [ -n "$FAKE_NOTHING" ]; then
      echo "Last metadata expiration check: 0:10:00 ago."
      echo "Dependencies resolved."
      echo "Nothing to do."
      echo "Complete!"
      exit 0
    fi
    echo "Last metadata expiration check: 0:10:00 ago."
    echo "Dependencies resolved."
    echo "Downloading Packages:"
    echo "(1/2): openssl-libs-3.0.7-27.el9.x86_64.rpm   1.2 MB/s | 2.1 MB  00:01"
    echo "(2/2): kernel-core-5.14.0-427.el9.x86_64.rpm  9.9 MB/s |  20 MB  00:02"
    echo "Running transaction"
    echo "  Preparing        :                                                1/1"
    echo "  Upgrading        : openssl-libs-1:3.0.7-27.el9.x86_64             1/3"
    echo "  Installing       : kernel-core-5.14.0-427.el9.x86_64              2/3"
    echo "  Cleanup          : openssl-libs-1:3.0.7-25.el9.x86_64             3/3"
    echo "Complete!"
    exit 0 ;;
esac
echo "unexpected: $*" >&2
exit 2
'''

APT_GET = r'''#!/bin/bash
echo "$0 $*" >> "$FAKE_CALLS"
case "$*" in
  update) echo "Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease"; echo "Reading package lists..."; exit 0 ;;
  *"-s"*dist-upgrade*)
    echo "Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])"
    echo "Inst curl [8.5.0-2ubuntu10.1] (8.5.0-2ubuntu10.4 Ubuntu:24.04/noble-updates [amd64])"
    exit 0 ;;
  *"install --only-upgrade openssl"*)
    if [ -n "$FAKE_LOCK" ]; then
      echo "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 777 (unattended-upgr)"
      exit 100
    fi
    echo "Get:1 http://security.ubuntu.com/ubuntu noble-security/main amd64 openssl amd64 3.0.13-0ubuntu3.4 [1002 kB]"
    echo "Unpacking openssl (3.0.13-0ubuntu3.4) over (3.0.13-0ubuntu3.1) ..."
    echo "Setting up openssl (3.0.13-0ubuntu3.4) ..."
    exit 0 ;;
  *"--allow-downgrades"*)
    echo "Unpacking openssl (3.0.13-0ubuntu3.1) over (3.0.13-0ubuntu3.4) ..."
    echo "Setting up openssl (3.0.13-0ubuntu3.1) ..."
    exit 0 ;;
esac
echo "unexpected: $*" >&2
exit 2
'''

APT_CACHE = r'''#!/bin/bash
echo "$0 $*" >> "$FAKE_CALLS"
echo "$1:"
echo "  Installed: 3.0.13-0ubuntu3.4"
echo "  Candidate: 3.0.13-0ubuntu3.4"
echo "  Version table:"
echo " *** 3.0.13-0ubuntu3.4 500"
echo "        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages"
echo "        100 /var/lib/dpkg/status"
if [ -z "$FAKE_NO_OLD" ]; then
echo "     3.0.13-0ubuntu3.1 500"
echo "        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages"
fi
echo "     3.0.13-0ubuntu3 500"
echo "        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages"
'''

# v9.21.2 - libdw1 and libelf1 are built from one source (elfutils) and each needs exactly the other's version:
# apt refuses to put libdw1 back alone. These fakes answer like apt does on such a machine.
APT_GET_PINNED = r"""#!/bin/bash
echo "$0 $*" >> "$FAKE_CALLS"
case "$*" in
  *"--allow-downgrades"*)
    if [[ "$*" != *"libelf1=0.186-1ubuntu0.1"* || -n "$FAKE_STILL_BROKEN" ]]; then
      echo "Some packages could not be installed. This may mean that you have"
      echo "requested an impossible situation."
      echo "The following packages have unmet dependencies:"
      echo " libdw1 : Depends: libelf1 (= 0.186-1ubuntu0.1) but 0.186-1ubuntu0.2 is to be installed"
      echo "E: Unable to correct problems, you have held broken packages."
      exit 100
    fi
    [[ "$*" == *" -s "* || "$1" == "-s" ]] && { echo "Inst libelf1 [0.186-1ubuntu0.2] (0.186-1ubuntu0.1)"; echo "Inst libdw1 [0.186-1ubuntu0.2] (0.186-1ubuntu0.1)"; exit 0; }
    echo "Unpacking libelf1:amd64 (0.186-1ubuntu0.1) over (0.186-1ubuntu0.2) ..."
    echo "Unpacking libdw1:amd64 (0.186-1ubuntu0.1) over (0.186-1ubuntu0.2) ..."
    echo "Setting up libelf1:amd64 (0.186-1ubuntu0.1) ..."
    exit 0 ;;
esac
echo "unexpected: $*" >&2
exit 2
"""

APT_CACHE_PINNED = r"""#!/bin/bash
echo "$0 $*" >> "$FAKE_CALLS"
if [ "$1" = "show" ]; then
  echo "Package: libdw1"; echo "Source: elfutils"; echo "Version: 0.186-1ubuntu0.1"
  echo "Depends: libbz2-1.0, libc6 (>= 2.34), libelf1 (= 0.186-1ubuntu0.1), liblzma5 (>= 5.1.1alpha+20120614), zlib1g (>= 1:1.2.2.3)"
  exit 0
fi
echo "$2:"
echo "  Installed: 0.186-1ubuntu0.2"
echo "  Version table:"
echo " *** 0.186-1ubuntu0.2 500"
echo "        500 http://security.ubuntu.com/ubuntu jammy-security/main amd64 Packages"
if [ -z "$FAKE_NO_OLD_ELF" ] || [ "$2" != "libelf1" ]; then
echo "     0.186-1ubuntu0.1 500"
echo "        500 http://archive.ubuntu.com/ubuntu jammy-updates/main amd64 Packages"
fi
"""

DPKG_QUERY_PINNED = r"""#!/bin/bash
echo "$0 $*" >> "$FAKE_CALLS"
for a in "$@"; do
  case "$a" in
    libdw1|libelf1) printf '%s\telfutils\t0.186-1ubuntu0.2\tii \n' "$a" ;;
    curl) printf 'curl\tcurl\t7.81.0-1ubuntu1.20\tii \n' ;;
  esac
done
"""

LEAPP = r'''#!/bin/bash
echo "$0 $*" >> "$FAKE_CALLS"
echo "==> Processing phase FactsCollection"
echo "====> * scan_installed_target_kernel"
printf '%s' "$FAKE_LEAPP_REPORT_JSON" > "$FAKE_LEAPP_REPORT"
if [ -n "$FAKE_LEAPP_INHIBIT" ]; then
  echo "Upgrade has been inhibited due to the following problems:"
  echo "    1. Missing required answers in the answer file"
  exit 1
fi
echo "A report has been generated at /var/log/leapp/leapp-report.json"
exit 0
'''

LEAPP_REPORT = {
    "leapp_run_id": "b6b2e8b8-6c6e-4a8a-9d39-5a7e0c7c1c11",
    "entries": [
        {"actor": "verify_check_results", "audience": "sysadmin", "groups": ["inhibitor", "authentication", "security", "tools"],
         "flags": ["inhibitor"], "hostname": "ol8-db1", "id": "e1", "key": "8e7c1a0c",
         "severity": "high", "title": "Missing required answers in the answer file",
         "summary": "One or more sections in answerfile are missing user choices: remove_pam_pkcs11_module_check.confirm",
         "detail": {"remediations": [
             {"type": "hint", "context": "Please register user choices with leapp answer cli command or by manually editing the answerfile."},
             {"type": "command", "context": ["leapp", "answer", "--section", "remove_pam_pkcs11_module_check.confirm=True"]}]},
         "timeStamp": "2026-11-06T10:00:00.000000Z"},
        {"actor": "check_os_release", "audience": "sysadmin", "groups": ["upgrade process"], "id": "e2", "key": "k2",
         "severity": "high", "title": "Packages not signed by Oracle found on the system",
         "summary": "The following packages have not been signed by Oracle and may be removed during the upgrade process",
         "detail": {}, "timeStamp": "2026-11-06T10:00:00.000000Z"},
        {"actor": "x", "groups": ["kernel"], "id": "e3", "key": "k3", "severity": "info",
         "title": "Current PAM and nsswitch.conf configuration will be kept.", "summary": "", "detail": {}},
    ],
}


def write_exe(d, name, body):
    p = os.path.join(d, name)
    with open(p, "w", encoding="ascii") as fh:
        fh.write(body)
    os.chmod(p, 0o755)
    return p


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pj-")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        self.calls = os.path.join(self.tmp, "calls.txt")
        open(self.calls, "w").close()
        self.events = []
        self.reboots = []
        self.boot = [1000.0]
        self.inv = {"items": [], "pending_total": 0, "pending_security": 0, "reboot_pending": False, "scanned_at": "x"}
        self.saved = {k: getattr(PJ, k) for k in ("PLATFORM", "JOBS_DIR", "OS_RELEASE", "LEAPP_REPORT", "DPKG_LOG_GLOB", "APT_ARCHIVES",
                                                  "POWER_SUPPLY_DIR", "LINUX_LOCK_PIDFILES", "LINUX_LOCK_FILES")}
        self.state = dict(PJ.STATE)
        PJ.JOBS_DIR = os.path.join(self.tmp, "jobs")
        PJ.POWER_SUPPLY_DIR = os.path.join(self.tmp, "power")
        PJ.LINUX_LOCK_PIDFILES = (os.path.join(self.tmp, "yum.pid"),)
        PJ.LINUX_LOCK_FILES = (os.path.join(self.tmp, "lock-frontend"),)
        PJ.OS_RELEASE = os.path.join(self.tmp, "os-release")
        PJ.LEAPP_REPORT = os.path.join(self.tmp, "leapp-report.json")
        PJ.STATE.update({"emit": self.events.append, "boot_time": lambda: self.boot[0], "scan": lambda: self.inv,
                         "admin": lambda: (True, "root"), "free_mb": lambda p: 50000, "reboot_pending": lambda: (False, "no reboot needed"),
                         "run_reboot": lambda cmd: (self.reboots.append(cmd) or (0, "")), "power": lambda: {"ac": None, "battery": False, "percent": None},
                         "current": None, "thread": None, "com": None})
        self.env = mock.patch.dict(os.environ, {"PATH": self.bin, "FAKE_CALLS": self.calls})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        t = PJ.STATE.get("thread")
        if t is not None:
            t.join(10)
        for k, v in self.saved.items():
            setattr(PJ, k, v)
        PJ.STATE.clear()
        PJ.STATE.update(self.state)

    def run_job(self, fn, args):
        res = fn(args)
        t = PJ.STATE.get("thread")
        if t is not None:
            t.join(30)
        return res, PJ.load_job(args["job_id"])

    def phases(self, job_id=None):
        return [e["phase"] for e in self.events if job_id is None or e["job_id"] == job_id]

    def calls_text(self):
        with open(self.calls, encoding="ascii") as fh:
            return fh.read()


# ═══════════════════════════════ Windows (COM) ════════════════════════════════
class WindowsInstall(Base):
    def setUp(self):
        super().setUp()
        PJ.PLATFORM = "win32"
        self.sess = Session([
            Upd("2026-11 Cumulative Update for Windows 11 24H2 (KB5070000)", "5070000", "Critical", [SEC], reboot=True),
            Upd("2026-11 .NET Framework Security Update (KB5070100)", "5070100", "Important", [SEC]),
            Upd("Update for Windows (KB5070200)", "5070200", "", [CRIT]),
            Upd("Intel - Display - 31.0.101.5592", None, "", [DRV]),
            Upd("Windows 11, version 25H2", None, "", [UPG]),
            Upd("Security Intelligence Update (KB2267602)", "2267602", "Moderate", [SEC], downloaded=True),
        ], fail_install={"5070100"})
        PJ.STATE["com"] = com_factory(self.sess)

    def test_scope_matching(self):
        infos = [PJ.wu_update_info(u) for u in self.sess.updates]
        sel = lambda scope, items=(): [i["kb"] or i["title"] for i in infos if PJ.wu_matches(i, scope, list(items))]
        self.assertEqual(sel("security"), ["KB5070000", "KB5070100", "KB2267602"])
        self.assertEqual(sel("critical_important"), ["KB5070000", "KB5070100", "KB5070200"])
        self.assertNotIn("Windows 11, version 25H2", sel("all"))                     # feature updates never in a patch job
        self.assertIn("Intel - Display - 31.0.101.5592", sel("all"))
        self.assertEqual(sel("items", ["KB5070200", "kb2267602"]), ["KB5070200", "KB2267602"])

    def test_install_progress_reboot_and_verify_after_reboot(self):
        res, job = self.run_job(PJ.cmd_install, {"job_id": "41", "scope": "security",
                                                 "reboot": {"policy": "if_required", "delay_minutes": 10, "message": "Patching — save your work"}})
        self.assertTrue(res["success"] and res["accepted"], res)
        self.assertEqual(self.sess.ClientApplicationID, "GuardLynx agent")
        self.assertIn("IsInstalled=0 and IsHidden=0 and Type='Software'", self.sess.criteria[0])
        self.assertEqual(self.sess.downloaded, ["5070000", "5070100"])          # KB2267602 already downloaded
        self.assertEqual(self.sess.installed, ["5070000", "2267602"])
        self.assertTrue(all(u.accepted for u in self.sess.updates[:2]))         # EULA accepted
        ph = self.phases("41")
        self.assertEqual(ph[0], "accepted")
        for p in ("searching", "downloading", "installing", "installed", "install_failed", "reboot_scheduled"):
            self.assertIn(p, ph)
        inst = [e for e in self.events if e["phase"] == "installing"]
        self.assertEqual([(e["n"], e["m"]) for e in inst], [(1, 3), (2, 3), (3, 3)])
        self.assertEqual(inst[0]["item"], "KB5070000")
        self.assertEqual(job["state"], "reboot_scheduled")
        self.assertEqual(self.reboots, [["shutdown", "/r", "/t", "600", "/c", "Patching - save your work", "/d", "p:2:17"]])
        self.assertEqual([i["id"] for i in job["result"]["installed"]], ["KB5070000", "KB2267602"])
        self.assertEqual(job["result"]["failed"][0]["id"], "KB5070100")
        self.assertIn("0x80070643", job["result"]["failed"][0]["error"])
        # every event is ASCII
        for e in self.events:
            json.dumps(e, ensure_ascii=False).encode("ascii")
        # status before the reboot: nothing happens
        st = PJ.cmd_status({"job_id": "41", "verify": True})
        self.assertFalse(st["rebooted"])
        self.assertEqual(st["state"], "reboot_scheduled")
        # the machine restarted: back online, post-scan, verification (KB5070000 installed, not pending)
        self.boot[0] = 5000.0
        self.inv = {"items": [{"kind": "installed", "id": "KB5070000"}, {"kind": "installed", "id": "KB2267602"},
                              {"kind": "pending", "id": "KB5070100"}], "pending_total": 1, "pending_security": 1,
                    "reboot_pending": False, "scanned_at": "2026-11-06T12:00:00Z"}
        st = PJ.cmd_status({"job_id": "41", "verify": True})
        self.assertTrue(st["rebooted"])
        PJ.STATE["thread"].join(10)
        job = PJ.load_job("41")
        self.assertEqual(job["state"], "partial")                                # one update failed, the rest verified
        self.assertTrue(job["result"]["verification"]["ok"])
        self.assertIn("back_online", self.phases("41"))
        self.assertIn("post_scan", self.phases("41"))
        self.assertEqual(self.events[-1]["phase"], "finished")
        log = PJ.log_tail("41")
        self.assertIn("[reboot_scheduled]", log)
        self.assertIn("[back_online]", log)
        log.encode("ascii")

    def test_never_policy_and_nothing_to_do(self):
        self.inv = {"items": [{"kind": "installed", "id": "KB5070000"}], "pending_total": 0}
        res, job = self.run_job(PJ.cmd_install, {"job_id": "42", "scope": "items", "items": ["KB5070000"], "reboot": {"policy": "never"}})
        self.assertEqual(job["state"], "done")
        self.assertEqual(self.reboots, [])
        self.assertIn("reboot_skipped", self.phases("42"))
        self.assertTrue(job["reboot"]["required"])
        res, job = self.run_job(PJ.cmd_install, {"job_id": "43", "scope": "items", "items": ["KB9999999"]})
        self.assertEqual(job["state"], "done")
        self.assertTrue(job["result"]["nothing_to_do"])

    def test_busy_installer_refuses(self):
        self.sess.busy = True
        res = PJ.cmd_install({"job_id": "44", "scope": "security"})
        self.assertFalse(res["success"])
        self.assertTrue(res["refused"])
        self.assertIn("another installation", res["error"])

    def test_verify_fails_when_still_pending(self):
        self.sess.fail_install = set()
        res, job = self.run_job(PJ.cmd_install, {"job_id": "45", "scope": "items", "items": ["KB5070000"], "reboot": {"policy": "always"}})
        self.assertEqual(job["state"], "reboot_scheduled")
        self.boot[0] = 9000.0
        self.inv = {"items": [{"kind": "pending", "id": "KB5070000"}], "pending_total": 1}
        PJ.cmd_status({"job_id": "45", "verify": True})
        PJ.STATE["thread"].join(10)
        job = PJ.load_job("45")
        self.assertEqual(job["state"], "failed")
        self.assertIn("still pending: KB5070000", job["error"])

    def test_wusa_rollback(self):
        write_exe(self.bin, "wusa.exe", '#!/bin/bash\necho "$0 $*" >> "$FAKE_CALLS"\nexit ${FAKE_WUSA_RC:-0}\n')
        self.inv = {"items": [{"kind": "installed", "id": "KB5041065"}]}
        res, job = self.run_job(PJ.cmd_rollback, {"job_id": "50", "kb": "KB5062553", "reboot": {"policy": "never"}})
        self.assertIn("wusa.exe /uninstall /kb:5062553 /quiet /norestart", self.calls_text())
        self.assertEqual(job["state"], "done", job)
        self.assertEqual(job["result"]["removed"], ["KB5062553"])
        self.assertTrue(job["result"]["verification"]["ok"])
        with mock.patch.dict(os.environ, {"FAKE_WUSA_RC": "87"}):
            res, job = self.run_job(PJ.cmd_rollback, {"job_id": "51", "kb": "KB5062553"})
        self.assertEqual(job["state"], "failed")
        self.assertIn("invalid KB", job["error"])
        # servicing stack updates are refused before wusa runs
        res, job = self.run_job(PJ.cmd_rollback, {"job_id": "52", "kb": "KB5005112", "title": "2021-08 Servicing Stack Update for Windows 10 (KB5005112)"})
        self.assertEqual(job["state"], "failed")
        self.assertIn("servicing stack", job["error"])
        self.assertIn("never allows removing it", job["error"])
        # a combined SSU + LCU: wusa says it cannot be removed -> DISM hint
        with mock.patch.object(PJ, "run", return_value=(0x800F0905, "")):
            res, job = self.run_job(PJ.cmd_rollback, {"job_id": "53", "kb": "KB5070000", "title": "2026-11 Cumulative Update (KB5070000)"})
        self.assertEqual(job["state"], "failed")
        self.assertIn("cannot be removed", job["error"])
        self.assertIn("DISM", job["error"])
        self.assertIn("Windows - PowerShell (Run as Administrator)", job["error"])

    def test_wusa_codes(self):
        self.assertEqual(PJ.wusa_result(3010)[0], "ok_reboot")
        self.assertEqual(PJ.wusa_result(2359303)[0], "not_installed")
        self.assertEqual(PJ.wusa_result(-2146498299)[0], "permanent")             # 0x800F0905 signed
        self.assertEqual(PJ.wusa_result(12345)[0], "error")

    def test_feature_update_check_and_upgrade(self):
        res, job = self.run_job(PJ.cmd_os_check, {"job_id": "60", "method": "auto"})
        self.assertEqual(job["state"], "done", job)
        self.assertTrue(job["result"]["passed"])
        self.assertEqual(job["result"]["target"], "Windows 11, version 25H2")
        self.assertIn("CategoryIDs contains '3689BDC8-B205-4AF4-8D4A-A63924C5E9D5'", self.sess.criteria[-1])
        # upgrade refused without / with an old pre-check
        res, job = self.run_job(PJ.cmd_os_upgrade, {"job_id": "61", "precheck_job_id": "nope"})
        self.assertEqual(job["state"], "failed")
        self.assertIn("no passed OS upgrade pre-check", job["error"])
        res, job = self.run_job(PJ.cmd_os_upgrade, {"job_id": "62", "precheck_job_id": "60", "reboot": {"policy": "always", "delay_minutes": 0}})
        self.assertEqual(job["state"], "reboot_scheduled", job)
        self.assertEqual(self.sess.installed[-1], "Windows 11, version 25H2")
        self.assertEqual(self.reboots[-1][:4], ["shutdown", "/r", "/t", "0"])
        # no feature update offered -> blocker
        self.sess.updates = [u for u in self.sess.updates if not any(c is UPG for c in u.Categories.items)]
        res, job = self.run_job(PJ.cmd_os_check, {"job_id": "63"})
        self.assertEqual(job["state"], "failed")
        self.assertIn("offers no feature update", job["error"])

    def test_setup_codes_and_compat(self):
        self.assertEqual(PJ.setup_result(0xC1900210)[0], "pass")
        self.assertEqual(PJ.setup_result(-1047526896)[0], "pass")                   # same code, signed
        self.assertIn("minimum requirements", PJ.setup_result(0xC1900200)[1])
        xml = ('<CompatReport><Programs><Program Name="Old VPN Client" Id="1"><CompatibilityInfo BlockingType="Hard" '
               'Title="Old VPN Client" Message="Uninstall this app now"/></Program><Program Name="Notepad++"><CompatibilityInfo '
               'BlockingType="None"/></Program></Programs></CompatReport>')
        c = PJ.parse_compat_xml(xml)
        self.assertEqual([x["name"] for x in c], ["Old VPN Client"])


# ═══════════════════════════════ Linux: dnf / yum ═════════════════════════════
@unittest.skipUnless(LINUX, "fake binaries are bash scripts")
class DnfJobs(Base):
    def setUp(self):
        super().setUp()
        PJ.PLATFORM = "linux"
        write_exe(self.bin, "dnf", DNF_UPGRADE)

    def test_install_security_progress_and_transaction(self):
        self.inv = {"items": [{"kind": "installed", "id": "openssl-libs"}], "pending_total": 0}
        res, job = self.run_job(PJ.cmd_install, {"job_id": "70", "scope": "security", "reboot": {"policy": "never"}})
        self.assertEqual(job["state"], "done", job)
        self.assertIn("dnf -y upgrade --security", self.calls_text())
        self.assertEqual([i["id"] for i in job["result"]["installed"]], ["openssl-libs", "kernel-core"])
        self.assertEqual(job["result"]["transaction_id"], 13)
        dl = [(e["n"], e["m"]) for e in self.events if e["phase"] == "downloading"]
        self.assertEqual(dl, [(1, 2), (2, 2)])
        inst = [e for e in self.events if e["phase"] == "installing"]
        self.assertEqual([(e["n"], e["m"], e["item"]) for e in inst][:2],
                         [(1, 3, "openssl-libs-1:3.0.7-27.el9.x86_64"), (2, 3, "kernel-core-5.14.0-427.el9.x86_64")])
        self.assertTrue(job["result"]["verification"]["ok"])
        self.assertIn("  | Complete!", PJ.log_tail("70"))

    def test_scope_args(self):
        self.assertEqual(PJ.dnf_scope_args("dnf", "critical_important", []), ["upgrade", "--sec-severity=Critical", "--sec-severity=Important"])
        self.assertEqual(PJ.dnf_scope_args("yum", "critical_important", []), ["update", "--sec-severity=Critical,Important"])
        self.assertEqual(PJ.dnf_scope_args("yum", "all", []), ["update"])
        self.assertEqual(PJ.dnf_scope_args("dnf", "items", ["openssl", "-rf;rm", "bash"]), ["upgrade", "openssl", "bash"])

    def test_reboot_if_required_after_kernel(self):
        PJ.STATE["reboot_pending"] = lambda: (True, "kernel 5.14.0-427 installed, 5.14.0-362 running")
        res, job = self.run_job(PJ.cmd_install, {"job_id": "71", "scope": "all", "reboot": {"policy": "if_required", "delay_minutes": 5}})
        # the pre-check only warns about the pending reboot; the install runs and schedules the reboot
        self.assertEqual(job["state"], "reboot_scheduled", job)
        self.assertEqual(self.reboots, [["shutdown", "-r", "+5", "RADIS: restarting to finish installing updates"]])

    def test_lock_aborts_with_a_clear_message(self):
        with mock.patch.dict(os.environ, {"FAKE_LOCK": "1"}):
            res, job = self.run_job(PJ.cmd_install, {"job_id": "72", "scope": "security", "force": True})
        self.assertEqual(job["state"], "failed")
        self.assertIn("locked by another process (pid 4242)", job["error"])

    def test_lock_precheck(self):
        with open(PJ.LINUX_LOCK_PIDFILES[0], "w") as fh:
            fh.write(str(os.getppid()))                                       # a live process holds yum.pid
        res = PJ.cmd_install({"job_id": "73", "scope": "security"})
        self.assertFalse(res["success"])
        self.assertIn("lock held", res["error"])
        self.assertIsNone(PJ.load_job("73"))

    def test_nothing_to_do(self):
        with mock.patch.dict(os.environ, {"FAKE_NOTHING": "1"}):
            res, job = self.run_job(PJ.cmd_install, {"job_id": "74", "scope": "critical_important"})
        self.assertEqual(job["state"], "done")
        self.assertTrue(job["result"]["nothing_to_do"])
        self.assertIn("--sec-severity=Critical --sec-severity=Important", self.calls_text())

    def test_history_and_undo(self):
        h = PJ.cmd_history({})
        self.assertEqual([t["id"] for t in h["transactions"]], [13, 12])
        self.assertEqual(h["transactions"][1]["altered"], 12)
        self.assertEqual(h["transactions"][1]["flags"], "EE")
        info = PJ.cmd_history({"transaction_id": 12})["transaction"]
        self.assertEqual(info["id"], 12)
        self.assertEqual(info["command"], "install leapp-upgrade")
        self.assertEqual([(p["action"], p["name"]) for p in info["packages"]],
                         [("Install", "leapp-upgrade-el8toel9"), ("Upgrade", "openssl-libs"), ("Upgraded", "openssl-libs")])
        res, job = self.run_job(PJ.cmd_rollback, {"job_id": "80", "transaction_id": 12, "reboot": {"policy": "never"}})
        self.assertEqual(job["state"], "done", job)
        self.assertIn("dnf -y history undo 12", self.calls_text())
        self.assertEqual(len(job["result"]["transaction"]["packages"]), 3)
        with mock.patch.dict(os.environ, {"FAKE_UNDO_MISSING": "1"}):
            res, job = self.run_job(PJ.cmd_rollback, {"job_id": "81", "transaction_id": 12})
        self.assertEqual(job["state"], "failed")
        self.assertIn("no longer in the enabled repositories", job["error"])

    def test_yum_history_info_format(self):
        txt = ("Loaded plugins: fastestmirror\nTransaction ID : 5\nBegin time     : Tue Oct 20 09:12:00 2026\n"
               "User           : root <root>\nReturn-Code    : Success\nCommand Line   : update --security\n"
               "Transaction performed with:\n    Installed     rpm-4.11.3-48.el7_9.x86_64 @updates\n"
               "Packages Altered:\n    Updated openssl-libs-1:1.0.2k-25.el7_9.x86_64 @updates\n"
               "    Update               1:1.0.2k-26.el7_9.x86_64 @updates\nhistory info\n")
        info = PJ.parse_dnf_history_info(txt)
        self.assertEqual(info["id"], 5)
        self.assertEqual([p["package"] for p in info["packages"]],
                         ["openssl-libs-1:1.0.2k-25.el7_9.x86_64", "openssl-libs-1:1.0.2k-26.el7_9.x86_64"])

    def test_idempotent_and_one_at_a_time(self):
        gate = threading.Event()
        orig = PJ.RUNNERS["install"]
        PJ.RUNNERS["install"] = lambda job: gate.wait(10)
        try:
            r1 = PJ.cmd_install({"job_id": "90", "scope": "security"})
            self.assertTrue(r1["accepted"])
            r2 = PJ.cmd_install({"job_id": "91", "scope": "security"})
            self.assertFalse(r2["success"])
            self.assertTrue(r2["busy"])
            self.assertIn("one at a time", r2["error"])
            r3 = PJ.cmd_install({"job_id": "90", "scope": "security"})       # same id again: the stored state, no second run
            self.assertFalse(r3["accepted"])
            self.assertTrue(r3["duplicate"])
            self.assertEqual(r3["state"], "running")
            gate.set()
            PJ.STATE["thread"].join(10)
        finally:
            PJ.RUNNERS["install"] = orig
        self.assertEqual(PJ.load_job("90")["state"], "done")
        r4 = PJ.cmd_install({"job_id": "90", "scope": "security"})
        self.assertTrue(r4["duplicate"])
        self.assertEqual(r4["state"], "done")
        st = PJ.cmd_status({"job_id": "nope"})
        self.assertTrue(st["unknown"])

    def test_interrupted_job_is_recovered(self):
        os.makedirs(PJ.JOBS_DIR, exist_ok=True)
        PJ.save_job({"job_id": "95", "kind": "install", "state": "running", "phase": "installing", "pid": 999999, "args": {}})
        PJ.save_job({"job_id": "96", "kind": "install", "state": "reboot_scheduled", "phase": "reboot_scheduled", "pid": 999999, "args": {}})
        self.assertEqual(PJ.recover_interrupted(), ["95"])
        self.assertEqual(PJ.load_job("95")["state"], "interrupted")
        self.assertIn("agent restarted", PJ.load_job("95")["error"])
        self.assertEqual(PJ.load_job("96")["state"], "reboot_scheduled")
        # finished records older than KEEP_DAYS are removed
        PJ.save_job({"job_id": "97", "kind": "install", "state": "done", "pid": 1, "args": {}})
        old = time.time() - (PJ.KEEP_DAYS + 1) * 86400
        os.utime(os.path.join(PJ.JOBS_DIR, "97.json"), (old, old))
        PJ.recover_interrupted()
        self.assertIsNone(PJ.load_job("97"))
        self.assertIsNotNone(PJ.load_job("95"))


@unittest.skipUnless(LINUX, "fake binaries are bash scripts")
class YumJobs(Base):
    def test_yum_is_used_when_no_dnf(self):
        PJ.PLATFORM = "linux"
        write_exe(self.bin, "yum", DNF_UPGRADE)
        res, job = self.run_job(PJ.cmd_install, {"job_id": "100", "scope": "critical_important", "reboot": {"policy": "never"}})
        self.assertEqual(job["state"], "done", job)
        self.assertIn("yum -y update --sec-severity=Critical,Important", self.calls_text())


# ═══════════════════════════════ Linux: apt ═══════════════════════════════════
@unittest.skipUnless(LINUX, "fake binaries are bash scripts")
class AptJobs(Base):
    def setUp(self):
        super().setUp()
        PJ.PLATFORM = "linux"
        write_exe(self.bin, "apt-get", APT_GET)
        write_exe(self.bin, "apt-cache", APT_CACHE)
        logs = os.path.join(self.tmp, "dpkg.log")
        with open(logs, "w") as fh:
            fh.write("2026-10-01 09:00:00 install openssl:amd64 <none> 3.0.13-0ubuntu3\n"
                     "2026-10-10 09:00:00 upgrade openssl:amd64 3.0.13-0ubuntu3 3.0.13-0ubuntu3.1\n"
                     "2026-11-05 09:00:00 upgrade openssl:amd64 3.0.13-0ubuntu3.1 3.0.13-0ubuntu3.4\n")
        PJ.DPKG_LOG_GLOB = os.path.join(self.tmp, "dpkg.log*")
        PJ.APT_ARCHIVES = os.path.join(self.tmp, "archives")
        os.makedirs(PJ.APT_ARCHIVES)

    def test_security_install_only_security_packages(self):
        res, job = self.run_job(PJ.cmd_install, {"job_id": "110", "scope": "security", "reboot": {"policy": "never"}})
        self.assertEqual(job["state"], "done", job)
        c = self.calls_text()
        self.assertIn("apt-get update", c)
        self.assertIn("install --only-upgrade openssl", c)
        self.assertNotIn("curl", c.split("install --only-upgrade")[1])
        self.assertEqual(job["result"]["installed"], [{"id": "openssl", "title": "openssl=3.0.13-0ubuntu3.4"}])
        self.assertIn((1, 1), [(e["n"], e["m"]) for e in self.events if e["phase"] == "downloading"])

    def test_dpkg_lock(self):
        with mock.patch.dict(os.environ, {"FAKE_LOCK": "1"}):
            res, job = self.run_job(PJ.cmd_install, {"job_id": "111", "scope": "security"})
        self.assertEqual(job["state"], "failed")
        self.assertIn("locked by another process (pid 777)", job["error"])

    def test_previous_version_and_rollback(self):
        self.assertEqual(PJ.dpkg_previous_version("openssl", [open(os.path.join(self.tmp, "dpkg.log")).read()]),
                         ("3.0.13-0ubuntu3.1", "3.0.13-0ubuntu3.4"))
        h = PJ.cmd_history({"package": "openssl"})["package"]
        self.assertEqual(h["previous"], "3.0.13-0ubuntu3.1")
        self.assertEqual(h["source"], "repository")
        self.inv = {"items": [{"kind": "installed", "id": "openssl", "version": "3.0.13-0ubuntu3.1"}]}
        res, job = self.run_job(PJ.cmd_rollback, {"job_id": "120", "package": "openssl", "reboot": {"policy": "never"}})
        self.assertEqual(job["state"], "done", job)
        self.assertIn("--allow-downgrades -o Dpkg::Options::=--force-confold install openssl=3.0.13-0ubuntu3.1", self.calls_text())
        self.assertTrue(job["result"]["verification"]["ok"])
        # not in the repository any more, but in the apt cache
        with mock.patch.dict(os.environ, {"FAKE_NO_OLD": "1"}):
            open(os.path.join(PJ.APT_ARCHIVES, "openssl_3.0.13-0ubuntu3.1_amd64.deb"), "w").close()
            h = PJ.cmd_history({"package": "openssl"})["package"]
            self.assertEqual(h["source"], "cache")
            os.remove(os.path.join(PJ.APT_ARCHIVES, "openssl_3.0.13-0ubuntu3.1_amd64.deb"))
            res, job = self.run_job(PJ.cmd_rollback, {"job_id": "121", "package": "openssl"})
        self.assertEqual(job["state"], "failed")
        self.assertIn("no longer in the repositories or the apt cache", job["error"])

    def test_apt_policy_parser(self):
        txt = os.popen(f"FAKE_CALLS=/dev/null {os.path.join(self.bin, 'apt-cache')} openssl").read()
        p = PJ.parse_apt_policy(txt)
        self.assertEqual(p["installed"], "3.0.13-0ubuntu3.4")
        self.assertEqual(p["versions"], ["3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.1", "3.0.13-0ubuntu3"])

    # v9.38.x — available older versions + rolling back to a chosen one
    def test_available_versions_list(self):
        h = PJ.cmd_history({"package": "openssl"})["package"]
        self.assertIn("available", h)
        self.assertEqual([v["version"] for v in h["available"]],
                         ["3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.1", "3.0.13-0ubuntu3"])
        installed = [v for v in h["available"] if v["installed"]]
        self.assertEqual([v["version"] for v in installed], ["3.0.13-0ubuntu3.4"])
        self.assertEqual(h["available"][0]["sources"], ["repository"])
        # a version that is only in the local .deb cache shows up with source "cache"
        open(os.path.join(PJ.APT_ARCHIVES, "openssl_3.0.13-0ubuntu2_amd64.deb"), "w").close()
        h2 = PJ.cmd_history({"package": "openssl"})["package"]
        got = {v["version"]: v["sources"] for v in h2["available"]}
        self.assertEqual(got.get("3.0.13-0ubuntu2"), ["cache"])

    def test_rollback_to_specific_version(self):
        self.inv = {"items": [{"kind": "installed", "id": "openssl", "version": "3.0.13-0ubuntu3"}]}
        res, job = self.run_job(PJ.cmd_rollback, {"job_id": "131", "package": "openssl",
                                                  "version": "3.0.13-0ubuntu3", "reboot": {"policy": "never"}})
        self.assertEqual(job["state"], "done", job)
        self.assertEqual(job["result"]["target_version"], "3.0.13-0ubuntu3")
        self.assertIn("install openssl=3.0.13-0ubuntu3", self.calls_text())

    def test_rollback_specific_version_not_available(self):
        res, job = self.run_job(PJ.cmd_rollback, {"job_id": "132", "package": "openssl",
                                                  "version": "9.9.9-nope", "reboot": {"policy": "never"}})
        self.assertEqual(job["state"], "failed")
        self.assertIn("not in the repositories or the apt cache", job["error"])


GRUB_CFG = """
menuentry 'Ubuntu' --class ubuntu {
    linux /boot/vmlinuz-5.15.0-204-generic root=/dev/sda1
}
submenu 'Advanced options for Ubuntu' $menuentry_id_option 'adv' {
    menuentry 'Ubuntu, with Linux 5.15.0-204-generic' {
        linux /boot/vmlinuz-5.15.0-204-generic root=/dev/sda1
    }
    menuentry 'Ubuntu, with Linux 5.15.0-204-generic (recovery mode)' {
        linux /boot/vmlinuz-5.15.0-204-generic root=/dev/sda1 recovery
    }
    menuentry 'Ubuntu, with Linux 5.15.0-185-generic' {
        linux /boot/vmlinuz-5.15.0-185-generic root=/dev/sda1
    }
}
"""


@unittest.skipUnless(LINUX, "kernel rollback is linux-only")
class KernelRollback(unittest.TestCase):
    def test_is_kernel_package(self):
        self.assertTrue(PJ.is_kernel_package("linux-image-generic"))
        self.assertTrue(PJ.is_kernel_package("linux-image-5.15.0-185-generic"))
        self.assertTrue(PJ.is_kernel_package("linux-generic"))
        self.assertFalse(PJ.is_kernel_package("openssl"))

    def test_installed_kernels(self):
        dpkg_out = ("linux-image-5.15.0-204-generic\t5.15.0.204.176\tii \n"
                    "linux-image-5.15.0-185-generic\t5.15.0.185.166\tii \n"
                    "linux-image-generic\t5.15.0.204.176\tii \n"
                    "linux-image-5.15.0-170-generic\t5.15.0.170.160\trc \n")   # rc = config-only (removed): skip

        def fake_run(cmd, timeout=600, env=None):
            if cmd[:2] == ["dpkg-query", "-W"]:
                return 0, dpkg_out
            if cmd == ["uname", "-r"]:
                return 0, "5.15.0-204-generic\n"
            return 1, ""

        with mock.patch.object(PJ, "run", side_effect=fake_run), \
             mock.patch.object(PJ.os.path, "exists", return_value=True):
            ks = PJ.installed_kernels()
        rels = {k["release"]: k for k in ks}
        self.assertIn("5.15.0-204-generic", rels)
        self.assertIn("5.15.0-185-generic", rels)
        self.assertNotIn("5.15.0-170-generic", rels)           # the meta and the removed one are excluded
        self.assertNotIn("generic", rels)
        self.assertTrue(rels["5.15.0-204-generic"]["running"])
        self.assertFalse(rels["5.15.0-185-generic"]["running"])

    def test_grub_kernel_target(self):
        import tempfile
        cfg = tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False)
        cfg.write(GRUB_CFG)
        cfg.close()
        self.addCleanup(os.unlink, cfg.name)
        self.assertEqual(PJ.grub_kernel_target("5.15.0-185-generic", cfg.name), "1>2")
        self.assertIsNone(PJ.grub_kernel_target("9.9.9-nope", cfg.name))

    def test_set_boot_kernel(self):
        calls = []

        def fake_run(cmd, timeout=600, env=None):
            calls.append(cmd)
            return 0, ""

        with mock.patch.object(PJ.os.path, "exists", return_value=True), \
             mock.patch.object(PJ.shutil, "which", side_effect=lambda n: "/usr/sbin/grub-reboot" if n == "grub-reboot" else None), \
             mock.patch.object(PJ, "grub_kernel_target", return_value="1>2"), \
             mock.patch.object(PJ, "run", side_effect=fake_run):
            ok, detail = PJ.set_boot_kernel("5.15.0-185-generic")
        self.assertTrue(ok, detail)
        self.assertIn(["grub-reboot", "1>2"], calls)

    def test_set_boot_kernel_not_installed(self):
        with mock.patch.object(PJ.os.path, "exists", return_value=False):
            ok, detail = PJ.set_boot_kernel("5.15.0-185-generic")
        self.assertFalse(ok)
        self.assertIn("not installed", detail)

    def test_cmd_rollback_requires_kernel_for_boot_action(self):
        r = PJ.cmd_rollback({"action": "boot_kernel"})
        self.assertFalse(r["success"])
        self.assertIn("kernel", r["error"])



# ═══════════════ Linux: apt rollback of packages that only go back together ═══════════════
@unittest.skipUnless(LINUX, "fake binaries are bash scripts")
class AptRollbackTogether(Base):
    def setUp(self):
        super().setUp()
        PJ.PLATFORM = "linux"
        write_exe(self.bin, "apt-get", APT_GET_PINNED)
        write_exe(self.bin, "apt-cache", APT_CACHE_PINNED)
        write_exe(self.bin, "dpkg-query", DPKG_QUERY_PINNED)
        with open(os.path.join(self.tmp, "dpkg.log"), "w") as fh:
            fh.write("2026-11-20 08:00:00 upgrade curl:amd64 7.81.0-1ubuntu1.19 7.81.0-1ubuntu1.20\n"     # another day, another source
                     "2026-11-26 12:40:01 startup archives unpack\n"
                     "2026-11-26 12:40:02 upgrade libelf1:amd64 0.186-1ubuntu0.1 0.186-1ubuntu0.2\n"
                     "2026-11-26 12:40:03 upgrade libdw1:amd64 0.186-1ubuntu0.1 0.186-1ubuntu0.2\n")
        PJ.DPKG_LOG_GLOB = os.path.join(self.tmp, "dpkg.log*")
        PJ.APT_ARCHIVES = os.path.join(self.tmp, "archives")
        os.makedirs(PJ.APT_ARCHIVES)

    def test_parsers(self):
        logs = [open(os.path.join(self.tmp, "dpkg.log")).read()]
        self.assertEqual(PJ.dpkg_upgrades_near("libdw1", logs), {"libelf1": ("0.186-1ubuntu0.1", "0.186-1ubuntu0.2")})   # not curl
        self.assertEqual(PJ.parse_exact_depends("Depends: libc6 (>= 2.34), libelf1 (= 0.186-1), a (= 1) | b, x:any (= 2)\nSuggests: y (= 9)"),
                         {"libelf1": "0.186-1", "x": "2"})
        self.assertEqual(PJ.parse_dpkg_query("libdw1\telfutils\t0.186\tii \nold\told\t\tun \n"), {"libdw1": {"source": "elfutils", "version": "0.186"}})
        self.assertIn("libdw1 : Depends: libelf1 (= 0.186-1ubuntu0.1)", PJ.apt_unmet(" libdw1 : Depends: libelf1 (= 0.186-1ubuntu0.1) but x\nE: held"))

    def test_the_sibling_goes_back_with_it(self):
        self.inv = {"items": [{"kind": "installed", "id": "libdw1", "version": "0.186-1ubuntu0.1"}]}
        res, job = self.run_job(PJ.cmd_rollback, {"job_id": "130", "package": "libdw1", "reboot": {"policy": "never"}})
        self.assertEqual(job["state"], "done", job)
        real = [l for l in self.calls_text().splitlines() if "apt-get" in l and "--allow-downgrades" in l and " -s " not in l]
        self.assertEqual(len(real), 1, real)                       # one real transaction, and only after the dry runs
        self.assertIn("install libdw1=0.186-1ubuntu0.1 libelf1=0.186-1ubuntu0.1", real[0])
        self.assertEqual([(c["package"], c["from"], c["to"]) for c in job["result"]["also_rolled_back"]],
                         [("libelf1", "0.186-1ubuntu0.2", "0.186-1ubuntu0.1")])
        self.assertTrue(any("cannot go back alone" in (e.get("detail") or "") and "libelf1" in (e.get("detail") or "") for e in self.events))
        self.assertTrue(job["result"]["verification"]["ok"])
        self.assertNotIn("_logs", PJ.cmd_history({"package": "libdw1"})["package"])   # the raw dpkg.log never leaves the machine

    def test_the_sibling_is_gone_from_the_repositories(self):
        with mock.patch.dict(os.environ, {"FAKE_NO_OLD_ELF": "1"}):
            res, job = self.run_job(PJ.cmd_rollback, {"job_id": "131", "package": "libdw1"})
        self.assertEqual(job["state"], "failed")
        self.assertIn("can only go back together with libelf1 0.186-1ubuntu0.1", job["error"])
        self.assertFalse([l for l in self.calls_text().splitlines() if "--allow-downgrades" in l and " -s " not in l])   # nothing was changed

    def test_still_impossible_says_which_dependency_and_changes_nothing(self):
        with mock.patch.dict(os.environ, {"FAKE_STILL_BROKEN": "1"}):
            res, job = self.run_job(PJ.cmd_rollback, {"job_id": "132", "package": "libdw1"})
        self.assertEqual(job["state"], "failed")
        self.assertIn("Depends: libelf1 (= 0.186-1ubuntu0.1)", job["error"])
        self.assertIn("Nothing was changed", job["error"])
        self.assertFalse([l for l in self.calls_text().splitlines() if "--allow-downgrades" in l and " -s " not in l])

# ═══════════════════════════════ OS upgrade (Linux) ═══════════════════════════
@unittest.skipUnless(LINUX, "fake binaries are bash scripts")
class LeappJobs(Base):
    def setUp(self):
        super().setUp()
        PJ.PLATFORM = "linux"
        with open(PJ.OS_RELEASE, "w") as fh:
            fh.write('NAME="Oracle Linux Server"\nVERSION="8.10"\nID="ol"\nVERSION_ID="8.10"\nPRETTY_NAME="Oracle Linux Server 8.10"\n')
        write_exe(self.bin, "leapp", LEAPP)
        write_exe(self.bin, "dnf", '#!/bin/bash\necho "$0 $*" >> "$FAKE_CALLS"\nexit 0\n')

    def test_report_parsing(self):
        rep = PJ.parse_leapp_report(json.dumps(LEAPP_REPORT))
        self.assertEqual(len(rep["inhibitors"]), 1)
        inh = rep["inhibitors"][0]
        self.assertEqual(inh["title"], "Missing required answers in the answer file")
        self.assertEqual(inh["commands"], ["leapp answer --section remove_pam_pkcs11_module_check.confirm=True"])
        self.assertIn("leapp answer cli", inh["hints"][0])
        self.assertEqual([h["title"] for h in rep["high"]], ["Packages not signed by Oracle found on the system"])
        self.assertEqual(rep["counts"], {"high": 2, "info": 1, "inhibitor": 1})
        old = {"entries": [{"title": "x", "flags": ["inhibitor"], "severity": "high"}]}           # leapp < 0.15: flags only
        self.assertEqual(len(PJ.parse_leapp_report(old)["inhibitors"]), 1)

    def test_preupgrade_with_inhibitor_then_clean(self):
        env = {"FAKE_LEAPP_REPORT": PJ.LEAPP_REPORT, "FAKE_LEAPP_REPORT_JSON": json.dumps(LEAPP_REPORT), "FAKE_LEAPP_INHIBIT": "1"}
        with mock.patch.dict(os.environ, env):
            res, job = self.run_job(PJ.cmd_os_check, {"job_id": "130"})
        self.assertEqual(job["state"], "failed")
        self.assertFalse(job["result"]["passed"])
        self.assertIn("leapp preupgrade --oraclelinux", self.calls_text())
        self.assertEqual(job["result"]["report"]["inhibitors"][0]["commands"][0], "leapp answer --section remove_pam_pkcs11_module_check.confirm=True")
        self.assertEqual(job["result"]["target"], "Oracle Linux 9")
        clean = {"leapp_run_id": "r2", "entries": [LEAPP_REPORT["entries"][1]]}
        with mock.patch.dict(os.environ, {"FAKE_LEAPP_REPORT": PJ.LEAPP_REPORT, "FAKE_LEAPP_REPORT_JSON": json.dumps(clean)}):
            res, job = self.run_job(PJ.cmd_os_check, {"job_id": "131", "target": "9.4"})
            self.assertEqual(job["state"], "done", job)
            self.assertTrue(job["result"]["passed"])
            self.assertIn("leapp preupgrade --oraclelinux --target 9.4", self.calls_text())
            res, job = self.run_job(PJ.cmd_os_upgrade, {"job_id": "132", "precheck_job_id": "131", "reboot": {"policy": "always", "delay_minutes": 0}})
        self.assertEqual(job["state"], "reboot_scheduled", job)
        self.assertIn("leapp upgrade --oraclelinux", self.calls_text())
        self.assertEqual(self.reboots[-1], ["shutdown", "-r", "now", "RADIS: restarting to finish installing updates"])   # no systemctl on PATH
        # back after the upgrade: the version changed -> done
        with open(PJ.OS_RELEASE, "w") as fh:
            fh.write('ID="ol"\nVERSION_ID="9.4"\nPRETTY_NAME="Oracle Linux Server 9.4"\n')
        self.boot[0] = 99999.0
        PJ.cmd_status({"job_id": "132", "verify": True})
        PJ.STATE["thread"].join(10)
        job = PJ.load_job("132")
        self.assertEqual(job["state"], "done", job)
        self.assertEqual(job["result"]["verification"]["os_after"]["version"], "9.4")

    def test_leapp_missing_is_installed_from_vendor_repo(self):
        os.remove(os.path.join(self.bin, "leapp"))
        res, job = self.run_job(PJ.cmd_os_check, {"job_id": "133"})
        self.assertIn("dnf -y install --enablerepo=ol8_leapp,ol8_appstream,ol8_baseos_latest leapp-upgrade", self.calls_text())
        self.assertEqual(job["state"], "failed")                       # the fake dnf installs nothing -> leapp still missing
        self.assertIn("leapp", job["error"])

    def test_upgrade_paths(self):
        with open(PJ.OS_RELEASE, "w") as fh:
            fh.write('ID="rocky"\nVERSION_ID="9.4"\n')
        self.assertIsNone(PJ.upgrade_path()["tool"])
        with open(PJ.OS_RELEASE, "w") as fh:
            fh.write('ID="almalinux"\nVERSION_ID="8.9"\n')
        p = PJ.upgrade_path()
        self.assertEqual((p["tool"], p["to_major"]), ("leapp", "9"))
        self.assertEqual(PJ.leapp_install_cmd("almalinux", "8", "dnf")[0][-1], "http://repo.almalinux.org/elevate/elevate-release-latest-el8.noarch.rpm")
        self.assertEqual(PJ.leapp_install_cmd("ol", "7", "yum"), [["yum", "-y", "install", "--enablerepo=ol7_leapp,ol7_latest", "leapp-upgrade"]])
        with open(PJ.OS_RELEASE, "w") as fh:
            fh.write('ID="debian"\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n')
        self.assertIn("no supported in-place upgrade path", PJ.upgrade_path()["reason"])

    def test_ubuntu_release_check(self):
        with open(PJ.OS_RELEASE, "w") as fh:
            fh.write('ID=ubuntu\nVERSION_ID="22.04"\nPRETTY_NAME="Ubuntu 22.04.5 LTS"\n')
        write_exe(self.bin, "apt-get", '#!/bin/bash\nexit 0\n')
        write_exe(self.bin, "do-release-upgrade", '#!/bin/bash\necho "$0 $*" >> "$FAKE_CALLS"\n'
                                                  'echo "Checking for a new Ubuntu release"\necho "New release \'24.04.1 LTS\' available."\n'
                                                  'echo "Run \'do-release-upgrade\' to upgrade to it."\nexit 0\n')
        res, job = self.run_job(PJ.cmd_os_check, {"job_id": "140"})
        self.assertEqual(job["state"], "done", job)
        self.assertEqual(job["result"]["target"], "Ubuntu 24.04.1 LTS")
        PJ.STATE["reboot_pending"] = lambda: (True, "reboot-required")
        res, job = self.run_job(PJ.cmd_os_check, {"job_id": "141"})
        self.assertEqual(job["state"], "failed")
        self.assertIn("reboot pending", job["error"])


# ═══════════════════════════════ pre-checks / reboot ══════════════════════════
class PrechecksAndReboot(Base):
    def test_reboot_commands(self):
        self.assertTrue(PJ.decide_reboot("always", False))
        self.assertFalse(PJ.decide_reboot("never", True))
        self.assertTrue(PJ.decide_reboot("if_required", True))
        self.assertFalse(PJ.decide_reboot("if_required", None))
        self.assertEqual(PJ.reboot_command("win32", 90, 'Say "hi"\nnow é'), ["shutdown", "/r", "/t", "90", "/c", "Say 'hi' now ?", "/d", "p:2:17"])
        self.assertEqual(PJ.reboot_command("linux", 61, "m"), ["shutdown", "-r", "+2", "m"])
        write_exe(self.bin, "systemctl", "#!/bin/bash\nexit 0\n")
        self.assertEqual(PJ.reboot_command("linux", 0, ""), ["systemctl", "reboot"])
        self.assertEqual(PJ.reboot_command("win32", 10 ** 12, "")[3], "315360000")

    def test_power_from_sysfs(self):
        os.makedirs(os.path.join(PJ.POWER_SUPPLY_DIR, "AC"))
        os.makedirs(os.path.join(PJ.POWER_SUPPLY_DIR, "BAT0"))
        w = lambda d, f, v: open(os.path.join(PJ.POWER_SUPPLY_DIR, d, f), "w").write(v)
        w("AC", "type", "Mains\n"); w("AC", "online", "0\n")
        w("BAT0", "type", "Battery\n"); w("BAT0", "capacity", "41\n"); w("BAT0", "status", "Discharging\n")
        self.assertEqual(PJ.linux_power(PJ.POWER_SUPPLY_DIR), {"ac": False, "battery": True, "percent": 41})
        PJ.STATE["power"] = None
        PJ.PLATFORM = "linux"
        pc = PJ.prechecks("install")
        pw = [c for c in pc["checks"] if c["id"] == "power"][0]
        self.assertEqual(pw["status"], "fail")
        self.assertIn("on battery (41%)", pw["detail"])
        self.assertIn("power", pc["blocking"])
        w("AC", "online", "1\n")
        self.assertEqual(PJ.linux_power(PJ.POWER_SUPPLY_DIR)["ac"], True)

    def test_checks_privileges_disk_reboot(self):
        PJ.PLATFORM = "linux"
        write_exe(self.bin, "dnf", "#!/bin/bash\nexit 0\n")
        PJ.STATE.update({"admin": lambda: (False, "sentinel"), "free_mb": lambda p: 300, "reboot_pending": lambda: (True, "kernel")})
        pc = PJ.prechecks("install")
        by = {c["id"]: c for c in pc["checks"]}
        self.assertEqual(by["privileges"]["status"], "fail")
        self.assertIn("running as sentinel", by["privileges"]["detail"])
        self.assertEqual(by["disk"]["status"], "fail")
        self.assertEqual(by["reboot"]["status"], "warn")
        self.assertEqual(by["package_manager"]["status"], "ok")
        self.assertEqual(set(pc["blocking"]), {"privileges", "disk"})
        pc = PJ.prechecks("os_upgrade_check")
        self.assertEqual({c["id"]: c for c in pc["checks"]}["reboot"]["status"], "fail")
        for c in pc["checks"]:
            c["detail"].encode("ascii")

    def test_lock_message(self):
        self.assertIn("pid 4242", PJ.lock_message("Waiting for process with pid 4242 to finish."))
        self.assertIn("pid 777", PJ.lock_message("E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 777 (apt)"))
        self.assertIsNone(PJ.lock_message("Complete!"))

    def test_commands_registered(self):
        REG.load()
        for c in ("patch_precheck", "patch_install", "patch_rollback", "patch_history", "os_upgrade_check", "os_upgrade", "patch_job_status"):
            self.assertIn(c, REG.REGISTRY)
        self.assertIn("collectors.patch_jobs", REG.EXTRA_COMMAND_MODULES)

    def test_module_source_is_ascii_outside_comments(self):
        src = open(PJ.__file__, encoding="utf-8").read()
        for i, line in enumerate(src.splitlines(), 1):
            code = line.split("#", 1)[0]
            if code.strip().startswith(('"""', "'''")) or not code.strip():
                continue
            try:
                code.encode("ascii")
            except UnicodeEncodeError:
                self.fail(f"non-ASCII runtime string on line {i}: {line!r}")


if __name__ == "__main__":
    unittest.main()
