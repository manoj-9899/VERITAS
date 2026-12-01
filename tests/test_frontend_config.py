"""Checks for frontend package manifest, env example, and Axios API client setup."""

from __future__ import annotations

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
FRONTEND_DIR = REPO_ROOT / "frontend"


def test_frontend_package_and_env_configuration() -> None:
    pkg_path = FRONTEND_DIR / "package.json"
    env_example_path = FRONTEND_DIR / ".env.example"

    assert pkg_path.exists()
    assert env_example_path.exists()

    pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
    deps = pkg.get("dependencies", {})
    dev_deps = pkg.get("devDependencies", {})

    for required_dep in ("react", "react-dom", "react-router", "axios", "lucide-react"):
        assert required_dep in deps, f"Missing dependency: {required_dep}"

    for required_dev in ("vite", "@vitejs/plugin-react", "tailwindcss", "@tailwindcss/vite"):
        assert required_dev in dev_deps, f"Missing devDependency: {required_dev}"

    env_text = env_example_path.read_text(encoding="utf-8")
    assert "VITE_API_BASE_URL=http://127.0.0.1:8000" in env_text


def test_frontend_api_client_uses_env_and_health_endpoint() -> None:
    env_js = (FRONTEND_DIR / "src" / "config" / "env.js").read_text(encoding="utf-8")
    client_js = (FRONTEND_DIR / "src" / "api" / "client.js").read_text(encoding="utf-8")
    system_api_js = (FRONTEND_DIR / "src" / "api" / "systemApi.js").read_text(
        encoding="utf-8"
    )

    assert "import.meta.env.VITE_API_BASE_URL" in env_js
    assert "axios.create" in client_js
    assert "ENV.API_BASE_URL" in client_js
    assert "/api/system/health" in system_api_js
    assert "/api/system/info" in system_api_js
