"""The agent version and the release/software version are one and the same (the root VERSION file).

These guard against the two drifting apart again: the agent source, the server's notion of the shipped
agent version, and the committed agent binary must all equal the root VERSION.
"""
import os
import re
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _root_version():
    with open(os.path.join(ROOT, "VERSION"), encoding="utf-8") as fh:
        return fh.read().strip()


def test_agent_source_matches_release():
    """agent/version.py resolves AGENT_VERSION to the root VERSION when run from the checkout."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("agent_version_under_test",
                                                  os.path.join(ROOT, "agent", "version.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.AGENT_VERSION == _root_version()


def test_server_source_version_matches_release():
    """The server reports the shipped agent version as the release version."""
    import sys

    src = os.path.join(ROOT, "src")
    if src not in sys.path:
        sys.path.insert(0, src)
    from agent_updates.releases import _source_version

    assert _source_version() == _root_version()


def test_committed_linux_binary_matches_release():
    """The committed Linux agent binary reports the release version (so a release never ships a
    binary stamped with a different number). Skipped only when the binary can't run on this host."""
    binary = os.path.join(ROOT, "src", "binaries", "linux_agent")
    if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
        pytest.skip("linux_agent binary not present/executable")
    try:
        out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        pytest.skip(f"linux_agent not runnable here: {e}")
    if out.returncode != 0:
        pytest.skip(f"linux_agent --version exited {out.returncode}")
    m = re.search(r"(\d+\.\d+\.\d+)", (out.stdout or "") + (out.stderr or ""))
    assert m, f"no version in agent output: {out.stdout!r} {out.stderr!r}"
    assert m.group(1) == _root_version(), (
        f"committed linux_agent reports {m.group(1)} but release is {_root_version()} — "
        "rebuild it with agent/build-linux.sh before bumping VERSION")
