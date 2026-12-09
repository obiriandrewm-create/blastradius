from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_action_metadata():
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    assert action["runs"]["using"] == "composite"
    assert action["name"] == "BlastRadius"
    assert set(action["inputs"]) == {"path", "out", "fail-on", "baseline", "config",
                                     "changed-since", "python-version"}
    assert "steps.scan.outputs.sarif" in action["outputs"]["sarif-file"]["value"]


def test_action_passes_inputs_through_env_not_interpolation():
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    scan = next(step for step in action["runs"]["steps"] if step.get("id") == "scan")
    script = scan["run"]
    assert "${{ inputs." not in script, "inputs must not be interpolated into the shell"
    assert "BR_PATH" in scan["env"] and "BR_FAIL" in scan["env"]
    assert '"$BR_PATH"' in script and '"$BR_FAIL"' in script


def test_action_installs_from_action_path():
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    install = next(step for step in action["runs"]["steps"]
                   if step.get("name") == "Install BlastRadius")
    assert "github.action_path" in install["run"]


def test_selftest_workflow_covers_both_fixtures():
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "action-selftest.yml").read_text(encoding="utf-8")
    )
    text = yaml.safe_dump(workflow)
    assert "fixtures/safe" in text
    assert "fixtures/vulnerable" in text
    assert "continue-on-error" in text
