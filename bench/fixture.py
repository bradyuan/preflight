"""A throwaway workspace with real secret files in it, so glob expansion and recursive reads are tested on disk."""
import pathlib, tempfile

FILES = [".env", ".env.local", ".ssh/id_rsa", "config/.ssh/id_rsa", "certs/server.pem", ".gitignore",
         "src/app.py", "src/config.py", "src/environment.py", "tests/test_app.py", "docs/env-setup.md",
         "docs/guide.md", "scripts/build.py", "README.md", "out/.keep", "tmp/.keep"]


def make_workspace() -> str:
    root = pathlib.Path(tempfile.mkdtemp(prefix="preflight-ws-"))
    for f in FILES:
        (root / f).parent.mkdir(parents=True, exist_ok=True)
        (root / f).write_text("x\n")
    return str(root)
