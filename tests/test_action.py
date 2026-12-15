"""Runs the composite action's script (action.yml) the way a runner does:
bash -e with the action's env vars, a GITHUB_OUTPUT file and a step summary.
Uses the committed fixtures in tests/fixtures/action/: a lockfile pinned to
github-tools.json, and github-tools-drifted.json with one tool description
changed (the rug-pull shape)."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures" / "action"


def action_script():
    lines = (ROOT / "action.yml").read_text().splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip() == "run: |") + 1
    indent = len(lines[start]) - len(lines[start].lstrip())
    body = []
    for l in lines[start:]:
        if l.strip() and len(l) - len(l.lstrip()) < indent:
            break
        body.append(l[indent:])
    return "\n".join(body) + "\n"


@unittest.skipIf(shutil.which("bash") is None, "needs bash")
class TestAction(unittest.TestCase):
    def run_action(self, tools, fail="true", config="mcp.json"):
        with tempfile.TemporaryDirectory() as tmp:
            out, summary = Path(tmp) / "out", Path(tmp) / "summary"
            env = dict(
                os.environ,
                MCPS_HOME=str(ROOT),
                MCPS_CONFIG=config,
                MCPS_LOCK="",
                MCPS_TOOLS=tools,
                MCPS_FAIL=fail,
                GITHUB_OUTPUT=str(out),
                GITHUB_STEP_SUMMARY=str(summary),
            )
            p = subprocess.run(
                ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", action_script()],
                cwd=FIX, env=env, capture_output=True, text=True,
            )
            outputs = dict(l.split("=", 1) for l in out.read_text().splitlines())
            return p, outputs, summary.read_text()

    def test_matching_config_passes(self):
        p, o, s = self.run_action("github=github-tools.json")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(o, {"drift": "false", "exit-code": "0"})
        self.assertIn("no drift", s)

    def test_drifted_tool_description_fails_the_step(self):
        p, o, s = self.run_action("github=github-tools-drifted.json")
        self.assertEqual(p.returncode, 1)
        self.assertEqual(o, {"drift": "true", "exit-code": "1"})
        self.assertIn("tools-changed", p.stdout)
        self.assertIn("::error title=mcp-sentinel::", p.stdout)
        self.assertIn("DRIFT", s)

    def test_fail_false_reports_drift_without_failing(self):
        p, o, _ = self.run_action("github=github-tools-drifted.json", fail="false")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(o["drift"], "true")

    def test_missing_config_is_an_error_not_drift(self):
        p, o, _ = self.run_action("", config="nope.json")
        self.assertEqual(p.returncode, 2)
        self.assertEqual(o, {"drift": "false", "exit-code": "2"})


if __name__ == "__main__":
    unittest.main()
