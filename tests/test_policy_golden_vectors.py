"""Python <-> CmEngine golden policy-vector parity tests (Phase 5).

Runs the shared fixture through Python policy/app-consent helpers and through
`CmEngine.exe selftest-policy --vectors <path>` and asserts byte-for-byte
semantic parity across every vector.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from cm_mcp._cli import app_consent, policy, policy_profile  # noqa: E402

ENGINE_EXE = (
    ROOT_DIR / "engine" / "CmEngine" / "bin" / "Release" / "net9.0-windows" / "CmEngine.exe"
)
VECTORS_PATH = ROOT_DIR / "tests" / "fixtures" / "policy_golden_vectors.json"


def _engine_env() -> dict:
    env = dict(os.environ)
    for key in (
        "CM_POLICY_PROFILE",
        "CU_POLICY_PROFILE",
        "CM_DEFAULT_APP_ACCESS",
        "CU_DEFAULT_APP_ACCESS",
    ):
        env.pop(key, None)
    return env


class TestPolicyGoldenVectorParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if policy_profile.get_system_profile_path().exists():
            raise unittest.SkipTest(
                "ProgramData policy_profile.json lock present; strict-default golden vectors are environment-dependent"
            )
        if not ENGINE_EXE.exists():
            raise unittest.SkipTest(f"CmEngine.exe not built at {ENGINE_EXE}")
        cls.fixture = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
        proc = subprocess.run(  # noqa: S603 - fixed local repo binary and fixture path
            [str(ENGINE_EXE), "selftest-policy", "--vectors", str(VECTORS_PATH)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=_engine_env(),
            timeout=60,
        )
        if proc.returncode != 0:
            raise AssertionError(
                f"CmEngine selftest-policy --vectors failed rc={proc.returncode}: "
                f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
            )
        cls.engine_report = json.loads(proc.stdout)
        cls.engine_results = cls.engine_report["results"]

    def test_engine_vector_selftest_clean_and_complete(self) -> None:
        report = self.engine_report
        self.assertIs(report.get("ok"), True, report.get("mismatches"))
        self.assertEqual(report.get("mismatches"), [])
        expected_counts = {
            "text": len(self.fixture["text"]),
            "pathNormalization": len(self.fixture["pathNormalization"]),
            "actions": len(self.fixture["actions"]),
            "appRules": len(self.fixture["appRules"]),
        }
        self.assertEqual(report.get("counts"), expected_counts)
        self.assertEqual(report.get("total"), sum(expected_counts.values()))
        self.assertEqual(report.get("passed"), report.get("total"))
        self.assertGreater(len(self.fixture["pathNormalization"]), 5)
        self.assertGreater(len(self.fixture["actions"]), 5)
        self.assertGreater(len(self.fixture["appRules"]), 5)

    def test_text_vectors_python_matches_expected_and_engine(self) -> None:
        for v in self.fixture["text"]:
            with self.subTest(vector=v["id"]):
                norm = policy.normalize_for_policy(v["input"])
                folded = policy.fold_confusables(v["input"])
                l3 = policy.is_l3_sensitive_text(v["input"])
                guard = policy.is_guard_target(v["input"])
                passed = (
                    norm == v["normalize"]
                    and folded == v["fold"]
                    and l3 == v["isL3Sensitive"]
                    and guard == v["isGuardTarget"]
                )
                py_result = {
                    "normalize": norm,
                    "fold": folded,
                    "isL3Sensitive": l3,
                    "isGuardTarget": guard,
                    "passed": passed,
                }
                self.assertTrue(passed, py_result)
                self.assertEqual(py_result, self.engine_results["text"][v["id"]])

    def test_path_normalization_vectors_python_matches_expected_and_engine(self) -> None:
        for v in self.fixture["pathNormalization"]:
            with self.subTest(vector=v["id"]):
                actual = app_consent.normalize_exe_path(v["input"])
                py_result = {
                    "normalized": actual,
                    "passed": actual == v["normalized"],
                }
                self.assertTrue(py_result["passed"], py_result)
                self.assertEqual(py_result, self.engine_results["pathNormalization"][v["id"]])

    def test_action_vectors_python_matches_expected_and_engine(self) -> None:
        for v in self.fixture["actions"]:
            with self.subTest(vector=v["id"]):
                window_info = {
                    "processName": v.get("processName", ""),
                    "title": v.get("windowTitle", ""),
                }
                element_info = {
                    "name": v.get("elementName", ""),
                    "automationId": v.get("automationId", ""),
                    "controlType": v.get("controlType", ""),
                    "valuePreview": v.get("valuePreview", ""),
                }
                level, reason = policy.classify_action(
                    window_info,
                    element_info,
                    v.get("action", ""),
                    v.get("value", ""),
                    force_strict=True,
                )
                passed = level == v["level"] and reason == v["reason"]
                py_result = {"level": level, "reason": reason, "passed": passed}
                self.assertTrue(passed, py_result)
                self.assertEqual(py_result, self.engine_results["actions"][v["id"]])

    def test_app_rules_precedence_vectors_python_matches_expected_and_engine(self) -> None:
        for v in self.fixture["appRules"]:
            with self.subTest(vector=v["id"]):
                decision, rule_id, reason = app_consent.evaluate_app_rules(
                    v["settings"], v["identity"], is_launch=bool(v.get("isLaunch", False))
                )
                passed = (
                    decision == v["decision"]
                    and rule_id == v["ruleId"]
                    and reason == v["reason"]
                )
                py_result = {
                    "decision": decision,
                    "ruleId": rule_id,
                    "reason": reason,
                    "passed": passed,
                }
                self.assertTrue(passed, py_result)
                self.assertEqual(py_result, self.engine_results["appRules"][v["id"]])


if __name__ == "__main__":
    unittest.main()
