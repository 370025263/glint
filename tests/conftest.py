import json
import os
import stat
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"


def run_glint(args, *, env=None):
    process_env = os.environ.copy()
    pythonpath = [str(SRC_ROOT)]
    if process_env.get("PYTHONPATH"):
        pythonpath.append(process_env["PYTHONPATH"])
    process_env["PYTHONPATH"] = os.pathsep.join(pythonpath)
    if env:
        process_env.update(env)

    return subprocess.run(
        [sys.executable, "-m", "glint.cli", *args],
        cwd=PROJECT_ROOT,
        env=process_env,
        capture_output=True,
        text=True,
        check=False,
    )


def write_fake_semgrep(tmp_path, results):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    semgrep = bin_dir / "semgrep"
    payload = json.dumps({"results": results, "errors": []})
    semgrep.write_text(
        "#!/usr/bin/env python3\n"
        "import json\n"
        f"print({payload!r})\n",
        encoding="utf-8",
    )
    semgrep.chmod(semgrep.stat().st_mode | stat.S_IEXEC)
    return bin_dir


def fake_semgrep_result(
    *,
    rule_id,
    path,
    line,
    kind,
    severity="WARNING",
    message="Unsafe pattern found",
    suggestion="Replace this with a safer pattern.",
):
    return {
        "check_id": rule_id,
        "path": str(path),
        "start": {"line": line, "col": 1},
        "end": {"line": line, "col": 1},
        "extra": {
            "message": message,
            "severity": severity,
            "metadata": {
                "glint": {
                    "kind": kind,
                    "suggestion": suggestion,
                }
            },
        },
    }


def fake_semgrep_env(bin_dir):
    return {"PATH": os.pathsep.join([str(bin_dir), os.environ.get("PATH", "")])}


def load_findings(stdout):
    document = json.loads(stdout)
    if isinstance(document, list):
        return document
    return document["findings"]


def load_rules(stdout):
    document = json.loads(stdout)
    if isinstance(document, list):
        return document
    return document["rules"]
