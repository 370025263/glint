from pathlib import Path

from conftest import (
    fake_semgrep_env,
    fake_semgrep_result,
    load_findings,
    run_glint,
    write_fake_semgrep,
)


def write_sample_file(tmp_path):
    sample = tmp_path / "app.py"
    sample.write_text(
        "import pickle\n"
        "\n"
        "def load_user_data(data):\n"
        "    return pickle.loads(data)\n"
        "\n"
        "def run_user_expression(expr):\n"
        "    return eval(expr)\n",
        encoding="utf-8",
    )
    return sample


def test_scan_json_emits_normalized_findings_from_semgrep_metadata(tmp_path):
    sample = write_sample_file(tmp_path)
    fake_semgrep = write_fake_semgrep(
        tmp_path,
        [
            fake_semgrep_result(
                rule_id="glint.python.pickle-loads",
                path=sample,
                line=4,
                kind="issue",
                severity="ERROR",
                message="pickle.loads can execute attacker-controlled code.",
                suggestion="Use json.loads for untrusted data.",
            ),
            fake_semgrep_result(
                rule_id="glint.python.eval",
                path=sample,
                line=7,
                kind="suspicious",
                severity="WARNING",
                message="eval executes dynamic Python code.",
                suggestion="Use a constrained parser instead of eval.",
            ),
        ],
    )

    result = run_glint(["scan", str(sample), "--json"], env=fake_semgrep_env(fake_semgrep))

    assert result.returncode == 0, result.stderr
    findings = load_findings(result.stdout)
    assert len(findings) == 2

    by_rule = {finding["rule"]: finding for finding in findings}
    issue = by_rule["glint.python.pickle-loads"]
    assert Path(issue["file"]) == sample
    assert issue["line"] == 4
    assert issue["kind"] == "issue"
    assert issue["severity"] == "ERROR"
    assert issue["message"] == "pickle.loads can execute attacker-controlled code."
    assert issue["suggestion"] == "Use json.loads for untrusted data."

    suspicious = by_rule["glint.python.eval"]
    assert Path(suspicious["file"]) == sample
    assert suspicious["line"] == 7
    assert suspicious["kind"] == "suspicious"
    assert suspicious["severity"] == "WARNING"
    assert suspicious["message"] == "eval executes dynamic Python code."
    assert suspicious["suggestion"] == "Use a constrained parser instead of eval."


def test_scan_human_output_labels_issue_and_suspicious_with_suggestions(tmp_path):
    sample = write_sample_file(tmp_path)
    fake_semgrep = write_fake_semgrep(
        tmp_path,
        [
            fake_semgrep_result(
                rule_id="glint.python.pickle-loads",
                path=sample,
                line=4,
                kind="issue",
                severity="ERROR",
                message="pickle.loads can execute attacker-controlled code.",
                suggestion="Use json.loads for untrusted data.",
            ),
            fake_semgrep_result(
                rule_id="glint.python.eval",
                path=sample,
                line=7,
                kind="suspicious",
                message="eval executes dynamic Python code.",
                suggestion="Use a constrained parser instead of eval.",
            ),
        ],
    )

    result = run_glint(["scan", str(sample)], env=fake_semgrep_env(fake_semgrep))

    assert result.returncode == 0, result.stderr
    assert "ISSUE" in result.stdout
    assert "SUSPICIOUS" in result.stdout
    assert "glint.python.pickle-loads" in result.stdout
    assert "glint.python.eval" in result.stdout
    assert "Use json.loads for untrusted data." in result.stdout
    assert "Use a constrained parser instead of eval." in result.stdout


def test_scan_no_suspicious_suppresses_suspicious_findings(tmp_path):
    sample = write_sample_file(tmp_path)
    fake_semgrep = write_fake_semgrep(
        tmp_path,
        [
            fake_semgrep_result(
                rule_id="glint.python.pickle-loads",
                path=sample,
                line=4,
                kind="issue",
                message="pickle.loads can execute attacker-controlled code.",
                suggestion="Use json.loads for untrusted data.",
            ),
            fake_semgrep_result(
                rule_id="glint.python.eval",
                path=sample,
                line=7,
                kind="suspicious",
                message="eval executes dynamic Python code.",
                suggestion="Use a constrained parser instead of eval.",
            ),
        ],
    )

    result = run_glint(
        ["scan", str(sample), "--json", "--no-suspicious"],
        env=fake_semgrep_env(fake_semgrep),
    )

    assert result.returncode == 0, result.stderr
    findings = load_findings(result.stdout)
    assert [finding["rule"] for finding in findings] == ["glint.python.pickle-loads"]
    assert findings[0]["kind"] == "issue"
