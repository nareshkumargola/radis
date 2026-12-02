# RADIS v9.38.5 — compiled build is fast now (compiles only your code)

## The fix

The earlier compiled build tried to compile the **entire dependency tree** (FastAPI, SQLAlchemy, Pydantic and
everything under them) into one standalone binary — thousands of C files — which thrashes memory and can run for
hours on a normal machine.

v9.38.5 compiles **only your ~50 application modules** to native `.so`, in place, on the normal Python image, and
leaves the open-source libraries as ordinary installed packages (nothing of yours is in them). The app still runs
as `uvicorn main:app`. Result:

- **Builds in minutes, not hours**, and doesn't exhaust memory.
- **Your code is still fully hidden** — every one of your packages becomes native `.so`; the image carries **zero
  readable backend `.py`** (verified against the real source: 51 modules compiled, 0 `.py` left).
- Guarantees: the build **fails loudly** if any package can't compile (naming it), and **refuses to finish** if
  any readable backend `.py` remains.

What stays readable (by design, unchanged): the open-source libraries, the agent installer scripts and binaries,
the WAF-gateway package (runs on separate nodes), and the minified frontend JS.

## The flow — unchanged, same commands

```bash
# 1. build (compiles only your code; a few minutes)
bash tools/make-release.sh 9.38.5 https://github.com/nareshkumargola/radis/releases/download/v9.38.5

# 2. GitHub: Releases → Draft a new release → tag v9.38.5 → drag the three dist/ files → Publish

# 3. install on any server
curl -fsSL https://github.com/nareshkumargola/radis/releases/download/v9.38.5/install.sh | sudo bash -s -- <your-domain> --agent-store /u01/agent
```

Prove it after building:
```bash
docker run --rm sentinel-application:9.38.5 sh -c 'find /app/src -name "*.py" | wc -l'   # prints 0
```
