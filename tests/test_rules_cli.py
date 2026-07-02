from conftest import load_rules, run_glint


def test_rules_json_lists_builtin_rule_ids_with_kind_and_suggestion():
    result = run_glint(["rules", "--json"])

    assert result.returncode == 0, result.stderr
    rules = load_rules(result.stdout)
    assert rules

    for rule in rules:
        assert rule["id"]
        assert rule["kind"] in {"issue", "suspicious"}
        assert rule["suggestion"]


def test_rules_human_output_includes_rule_kind_and_suggestion():
    json_result = run_glint(["rules", "--json"])
    assert json_result.returncode == 0, json_result.stderr
    first_rule = load_rules(json_result.stdout)[0]

    human_result = run_glint(["rules"])

    assert human_result.returncode == 0, human_result.stderr
    assert first_rule["id"] in human_result.stdout
    assert first_rule["kind"].upper() in human_result.stdout
    assert first_rule["suggestion"] in human_result.stdout
