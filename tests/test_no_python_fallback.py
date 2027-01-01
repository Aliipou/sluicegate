"""D-21: no silent Python fallback on the authorization path.

- A missing Rust extension is a hard ImportError, never a silent switch to the
  unverified pure-Python reference (src/authgate/kernel/__init__.py:19-50 on main).
- AUTHGATE_BACKEND=python is an explicit, logged, test/reference-only opt-in.
- The shipped image builds and installs the Rust kernel and does not set
  AUTHGATE_BACKEND=python (Dockerfile:8 on main); neither do compose or .env.example.
- authgate-server refuses to serve with the Python reference backend.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


def _run(code: str, backend: str | None) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "AUTHGATE_BACKEND"}
    if backend is not None:
        env["AUTHGATE_BACKEND"] = backend
    env["PYTHONPATH"] = os.pathsep.join([str(SRC), env.get("PYTHONPATH", "")])
    return subprocess.run(
        [sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=120
    )


# sys.modules[name] = None makes `import name` raise ImportError: the extension is "missing".
_HIDE_RUST = "import sys; sys.modules['authgate_kernel'] = None; "


def test_missing_rust_extension_is_a_hard_error():
    r = _run(_HIDE_RUST + "import authgate.kernel as k; print(k._BACKEND)", backend=None)
    assert r.returncode != 0, f"silently fell back to: {r.stdout.strip()}"
    assert "ImportError" in r.stderr
    assert "authgate_kernel" in r.stderr


def test_explicit_rust_backend_missing_is_a_hard_error():
    r = _run(_HIDE_RUST + "import authgate.kernel", backend="rust")
    assert r.returncode != 0
    assert "ImportError" in r.stderr


def test_unknown_backend_value_is_rejected():
    r = _run(_HIDE_RUST + "import authgate.kernel as k; print(k._BACKEND)", backend="pyhton")
    assert r.returncode != 0, f"unknown backend accepted: {r.stdout.strip()}"
    assert "ImportError" in r.stderr


def test_python_reference_only_by_explicit_opt_in():
    r = _run(_HIDE_RUST + "import authgate.kernel as k; print(k._BACKEND)", backend="python")
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "python"


def _text(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_dockerfile_ships_the_rust_kernel_and_no_python_backend():
    dockerfile = _text("Dockerfile")
    assert "AUTHGATE_BACKEND=python" not in dockerfile
    assert "authgate-kernel" in dockerfile, "image must build the Rust kernel"
    assert "import authgate_kernel" in dockerfile, "image build must fail if the kernel is absent"


@pytest.mark.parametrize("name", ["docker-compose.yml", ".env.example"])
def test_deploy_configs_do_not_select_the_python_backend(name: str):
    text = _text(name)
    assert "AUTHGATE_BACKEND: python" not in text
    assert "AUTHGATE_BACKEND=python" not in text


def test_server_refuses_python_reference_backend(monkeypatch):
    import uvicorn

    from authgate.api import app as app_module
    from authgate.kernel import _BACKEND

    if _BACKEND != "python":
        pytest.skip("suite is not running on the Python reference backend")
    started: list[bool] = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: started.append(True))
    with pytest.raises(SystemExit):
        app_module.main()
    assert started == [], "server started on the Python reference backend"
