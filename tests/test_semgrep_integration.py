from conftest import load_findings, run_glint


def test_scan_uses_packaged_semgrep_rules_on_sample_file(tmp_path):
    sample = tmp_path / "app.py"
    sample.write_text(
        "import pickle\n"
        "\n"
        "def load_payload(data):\n"
        "    return pickle.loads(data)\n",
        encoding="utf-8",
    )

    result = run_glint(["scan", str(sample), "--json", "--no-suspicious"])

    assert result.returncode == 0, result.stderr
    findings = load_findings(result.stdout)
    assert any(finding["rule"] == "glint.python.pickle-loads" for finding in findings)
