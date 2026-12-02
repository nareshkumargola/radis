"""Agent release catalogue (v9.1).

* `register_bundled()` runs at API start: the Linux binary shipped with the server
  (src/binaries/linux_agent) becomes a release row — its version read by running
  `linux_agent --version` once (when it is executable here), else from
  agent/version.py of the same tree — and is marked current when it is newer than
  the current Linux release.
* Windows (and, if wanted, Linux) builds are uploaded by an admin and stored under
  src/binaries/releases/<os>/<version>/<file>; sha256 is computed server-side.
* Agents download a release with a one-time token minted per job (the binary is
  never world-readable); tokens are stored hashed and expire.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
import secrets
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import select, update

from models.agent_update_model import AgentReleases, AgentDownloadTokens

SRC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BINARIES_DIR = os.path.join(SRC_DIR, "binaries")
# v9.3.1: ONE place for agent builds - src/binaries on the server (/home/<user>/sentinel-agent-main/src/binaries):
#   src/binaries/window_agent.exe, src/binaries/linux_agent  = the CURRENT release of each OS (what installs download)
#   src/binaries/releases/<os>/<version>/<file>               = every uploaded release (history, rollback)
# docker-compose mounts ./src/binaries read-write for that; update.sh / setup give the container user (uid 10001)
# write access. Before 9.3.1 uploads went to the docker volume agent-releases (/app/data/agent-releases): those
# files are moved here at start (migrate_store). AGENT_RELEASES_DIR still overrides the history folder.
RELEASES_DIR = os.environ.get("AGENT_RELEASES_DIR") or os.path.join(BINARIES_DIR, "releases")
LEGACY_DIRS = ("/app/data/agent-releases",)
HOST_HINT = "src/binaries"   # how the folder is called on the server (docker maps /app/src/binaries to it)


def host_path(path: Optional[str]) -> Optional[str]:
    """The path as the admin sees it on the server (relative to the RADIS folder) when it is inside the
    bind-mounted src/binaries; else the container path."""
    if not path:
        return path
    if path.startswith(BINARIES_DIR + os.sep) or path == BINARIES_DIR:
        return HOST_HINT + path[len(BINARIES_DIR):].replace(os.sep, "/")
    return path


def _writable(d: str) -> Optional[str]:
    try:
        os.makedirs(d, exist_ok=True)
        probe = os.path.join(d, ".write-test")
        with open(probe, "w") as fh:
            fh.write("ok")
        os.remove(probe)
        return None
    except OSError as e:
        return str(e.strerror or e)


PERMS_FIX = ("On the server (Linux - bash, in the RADIS folder): bash tools/fix-binaries-perms.sh  "
             "- it gives the container user (uid 10001) write access to src/binaries; update.sh runs it too. "
             "docker-compose.yml must mount ./src/binaries without :ro (9.3.1).")


def store_writable() -> Optional[str]:
    """None when the agent STORE can be written, else the reason (shown by the upload API).

    v9.37.0: only the store (RELEASES_DIR = the host AGENT_STORE_DIR, e.g. /u01/agent, mounted at
    /app/data/agent-releases) must be writable - that is where every uploaded build is saved and served from.
    src/binaries is just a convenience mirror for new installs; publish_current writes it best-effort and warns
    if it cannot, it never blocks an upload. So a read-only src/binaries no longer stops agent uploads."""
    err = _writable(RELEASES_DIR)
    if err:
        return (f"the agent store {RELEASES_DIR} is not writable by the RADIS server ({err}). It is the host "
                f"folder AGENT_STORE_DIR (e.g. /u01/agent) mounted at /app/data/agent-releases. Create it and "
                f"give the container user (uid 10001) write access:  sudo mkdir -p /u01/agent && "
                f"sudo chown -R 10001:10001 /u01/agent  (then restart: docker compose up -d).")
    return None


def publish_current(path: str, file_name: str) -> Optional[str]:
    """Copy the current release to src/binaries/<file_name> (atomically) so the folder on the server always
    holds the build that installs and upgrades use. Returns None or the reason it could not."""
    dest = os.path.join(BINARIES_DIR, file_name)
    try:
        if os.path.abspath(path) == os.path.abspath(dest):
            return None
        if os.path.isfile(dest) and os.path.getsize(dest) == os.path.getsize(path) and sha256_file(dest) == sha256_file(path):
            return None
        tmp = dest + ".new"
        shutil.copyfile(path, tmp)
        os.chmod(tmp, 0o755)
        os.replace(tmp, dest)
        return None
    except OSError as e:
        return f"could not update {host_path(dest)}: {e.strerror or e}. {PERMS_FIX}"


async def publish_row(db, row) -> Optional[str]:
    """Make src/binaries/<file> the build of `row` (the new current release). A release whose file IS that path
    (the linux_agent shipped with the server) is first given its own copy under releases/ so its row keeps
    pointing at the bytes its sha256 describes. Returns None or the reason (caller commits)."""
    dest = os.path.join(BINARIES_DIR, row.file_name)
    if os.path.abspath(row.path or "") == os.path.abspath(dest):
        return None
    others = (await db.execute(select(AgentReleases).where(AgentReleases.os == row.os, AgentReleases.id != row.id))).scalars().all()
    for o in others:
        if os.path.abspath(o.path or "") == os.path.abspath(dest) and os.path.isfile(dest):
            keep = store_path(o.os, o.version, o.file_name)
            try:
                os.makedirs(os.path.dirname(keep), exist_ok=True)
                if not os.path.isfile(keep) or sha256_file(keep) != o.sha256:
                    shutil.copyfile(dest, keep + ".new")
                    os.replace(keep + ".new", keep)
                o.path = keep
            except OSError as e:
                return f"could not keep a copy of {o.os} {o.version} before replacing {host_path(dest)}: {e}. {PERMS_FIX}"
    return publish_current(row.path, row.file_name)


async def migrate_store(db) -> dict:
    """At start: move releases still in the pre-9.3.1 docker volume into src/binaries/releases and update their
    rows; then make sure src/binaries/<file> is the current release of each OS. Never deletes a release file that
    could not be copied. Returns a summary for the startup log."""
    out = {"moved": 0, "published": [], "errors": []}
    if store_writable():
        out["errors"].append(store_writable())
        return out
    rows = (await db.execute(select(AgentReleases))).scalars().all()
    for r in rows:
        if r.path and any(r.path.startswith(d + "/") for d in LEGACY_DIRS) and os.path.isfile(r.path):
            dest = store_path(r.os, r.version, r.file_name)
            try:
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                if not os.path.isfile(dest) or sha256_file(dest) != r.sha256:
                    shutil.copyfile(r.path, dest + ".new")
                    os.replace(dest + ".new", dest)
                if sha256_file(dest) == r.sha256:
                    try:
                        os.remove(r.path)
                    except OSError:
                        pass
                    r.path = dest
                    out["moved"] += 1
            except OSError as e:
                out["errors"].append(f"{r.os} {r.version}: {e}")
    await db.commit()
    for r in rows:
        if r.is_current and r.path and os.path.isfile(r.path):
            err = await publish_row(db, r)
            (out["errors"].append(err) if err else out["published"].append(f"{r.os} {r.version}"))
    await db.commit()
    return out


BUNDLED = {"linux": "linux_agent"}
FILE_NAME = {"linux": "linux_agent", "windows": "window_agent.exe"}
MAGIC = {"linux": b"\x7fELF", "windows": b"MZ"}
OSES = ("linux", "windows")
MAX_UPLOAD = 200 * 1024 * 1024
TOKEN_TTL_MINUTES = 30
VERSION_RE = re.compile(r"^\d{1,4}\.\d{1,4}(\.\d{1,4})?([-.][0-9A-Za-z]{1,16})?$")
STATS = {"bundled": None, "bundled_error": None}


def version_tuple(v) -> tuple:
    out = []
    for part in str(v or "").strip().split("."):
        digits = ""
        for ch in part:
            if not ch.isdigit():
                break
            digits += ch
        out.append(int(digits) if digits else 0)
    while len(out) < 3:
        out.append(0)
    return tuple(out)


def newer(a: Optional[str], b: Optional[str]) -> bool:
    """True when version a is newer than b (b may be None)."""
    if not a:
        return False
    if not b:
        return True
    return version_tuple(a) > version_tuple(b)


def valid_version(v: str) -> bool:
    return bool(v) and bool(VERSION_RE.match(str(v).strip()))


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _source_version() -> Optional[str]:
    """The agent version this tree ships = the project release version (root VERSION file — one source of
    truth for server + agent + release). Falls back to parsing agent/version.py for older checkouts."""
    root = os.path.dirname(SRC_DIR)
    try:
        with open(os.path.join(root, "VERSION"), encoding="utf-8") as fh:
            v = fh.read().strip()
        if v:
            return v
    except OSError:
        pass
    try:
        with open(os.path.join(root, "agent", "version.py"), encoding="utf-8") as fh:
            m = re.search(r'AGENT_VERSION\s*=\s*"([^"]+)"', fh.read())
            return m.group(1) if m else None
    except OSError:
        return None


def binary_version(path: str, timeout: float = 25.0) -> Optional[str]:
    """`linux_agent --version` → "9.1.0" (None when it cannot run here)."""
    if not os.access(path, os.X_OK):
        return None
    try:
        out = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", (out.stdout or "") + (out.stderr or ""))
    return m.group(1) if m and out.returncode == 0 else None


def _detect_bundled_linux(path: str) -> tuple[Optional[str], str]:
    v = binary_version(path)
    if v:
        return v, "linux_agent --version"
    v = _source_version()
    return v, "agent/version.py"


async def register_bundled(db) -> Optional[dict]:
    """Register src/binaries/linux_agent as a release (idempotent: same sha256 → no change).
    Returns a summary or None when there is no bundled binary."""
    path = os.path.join(BINARIES_DIR, BUNDLED["linux"])
    if not os.path.isfile(path):
        STATS["bundled_error"] = f"{path} not found"
        return None
    loop = asyncio.get_running_loop()
    version, how = await loop.run_in_executor(None, _detect_bundled_linux, path)
    if not version:
        STATS["bundled_error"] = "could not read the bundled linux_agent version (--version failed and agent/version.py not found)"
        return None
    digest = await loop.run_in_executor(None, sha256_file, path)
    size = os.path.getsize(path)
    rows = (await db.execute(select(AgentReleases).where(AgentReleases.os == "linux"))).scalars().all()
    row = next((r for r in rows if r.version == version), None)
    current = next((r for r in rows if r.is_current), None)
    changed = False
    if row is None:
        row = AgentReleases(os="linux", version=version, file_name=BUNDLED["linux"], path=path, sha256=digest, size=size,
                            source="bundled", uploaded_by="server", notes=f"shipped with the server (version from {how})")
        db.add(row)
        changed = True
    elif row.source == "upload":
        # v9.3.1: src/binaries/linux_agent is a published copy of this uploaded release - keep its own file.
        # v9.6.6: also when the bytes differ. An update copies the shipped linux_agent over src/binaries/linux_agent;
        # when you had uploaded your OWN build with the same version number, this branch used to rewrite your
        # release row to the shipped file - the upload was gone after every update. An upload is never replaced:
        # its row and its file under releases/ stay, and migrate_store() (next at start) publishes the current
        # release to src/binaries/linux_agent again.
        pass
    elif row.sha256 != digest or row.path != path or row.size != size:
        row.sha256, row.path, row.size, row.source = digest, path, size, "bundled"
        changed = True
    if current is None or (current.id != row.id and newer(version, current.version)):
        for r in rows:
            r.is_current = False
        row.is_current = True
        changed = True
    if changed:
        await db.commit()
    STATS["bundled"] = {"version": version, "sha256": digest, "size": size, "how": how, "current": bool(row.is_current),
                        "kept_upload": bool(row.source == "upload" and row.sha256 != digest)}
    STATS["bundled_error"] = None
    return STATS["bundled"]


async def current_by_os(db) -> dict:
    rows = (await db.execute(select(AgentReleases).where(AgentReleases.is_current.is_(True)))).scalars().all()
    return {r.os: r for r in rows}


def store_path(os_name: str, version: str, file_name: str) -> str:
    return os.path.join(RELEASES_DIR, os_name, version, file_name)


def check_magic(path: str, os_name: str) -> Optional[str]:
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError as e:
        return f"cannot read the upload: {e}"
    if not head.startswith(MAGIC[os_name]):
        return ("not a Windows executable (missing the MZ header)" if os_name == "windows"
                else "not a Linux ELF binary")
    return None


# ── one-time download tokens ────────────────────────────────────────────────
def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def mint_token(db, release_id: int, job_id: Optional[int], agent_name: Optional[str],
                     ttl_minutes: int = TOKEN_TTL_MINUTES) -> str:
    token = secrets.token_urlsafe(32)
    db.add(AgentDownloadTokens(token_hash=_hash(token), release_id=release_id, job_id=job_id, agent_name=agent_name,
                               expires_at=datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)))
    await db.flush()
    return token


async def consume_token(db, token: str, release_id: int) -> tuple[bool, str]:
    """Marks the token used; (ok, reason). A token is valid once, for one release, until it expires."""
    if not token:
        return False, "missing token"
    now = datetime.now(timezone.utc)
    res = await db.execute(
        update(AgentDownloadTokens)
        .where(AgentDownloadTokens.token_hash == _hash(token), AgentDownloadTokens.release_id == release_id,
               AgentDownloadTokens.used_at.is_(None), AgentDownloadTokens.expires_at > now)
        .values(used_at=now).returning(AgentDownloadTokens.id, AgentDownloadTokens.job_id))
    row = res.first()
    if row is not None and row[1]:
        # the job's log: the agent reached the server and took the binary (v9.2.1)
        from models.agent_update_model import AgentUpdateJobs
        job = await db.get(AgentUpdateJobs, int(row[1]))
        if job is not None and job.state not in ("done", "failed", "rolled_back", "cancelled", "skipped", "offline"):
            steps = list(job.steps or [])
            steps.append({"t": now.isoformat(), "step": "downloading", "detail": "server: the agent fetched the binary with its token"})
            job.steps = steps[-80:]
            job.last_event_at = now
    await db.commit()
    if row is None:
        return False, "invalid, expired or already used token"
    return True, "ok"


async def purge_tokens(db) -> None:
    from sqlalchemy import delete
    await db.execute(delete(AgentDownloadTokens).where(AgentDownloadTokens.expires_at < datetime.now(timezone.utc) - timedelta(days=1)))
    await db.commit()
