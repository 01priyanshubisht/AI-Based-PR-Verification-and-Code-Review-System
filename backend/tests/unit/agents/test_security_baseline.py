"""
The diff-only security baseline (evals/security/baseline.py) and its wiring into the evaluation script.
No database, no network, no API call.
"""
import unittest
import uuid

from app.agents.core.contracts import AgentRunContext, RunStatus
from app.agents.llm.fake import ScriptedProvider, scripted_turn
from app.agents.llm.pricing import PriceBook, _p
from app.agents.security.prompts import SYSTEM_PROMPT
from app.agents.usage.guard import UsageGuard
from app.agents.usage.metered import MemoryRecorder, MeteredProvider
from evals.logic import baseline as logic_baseline
from evals.security import baseline as sec_baseline
from evals.security.baseline import SecurityDiffOnlyAgent
from scripts import eval_logic_agent as script
from tests.unit.agents.test_logic_agent import unlimited
from tests.unit.agents.test_security_agent import BASE_SEARCH, PR_SEARCH, sec_finding

DIFF = ('--- a/app/search.py\n+++ b/app/search.py\n@@ -1,3 +1,3 @@\n'
        ' def search(request, db):\n     name = request.args.get("name")\n'
        '-    return db.execute("SELECT * FROM users WHERE name = %s", (name,))\n'
        '+    return db.execute(f"SELECT * FROM users WHERE name = \'{name}\'")\n')
BLOCKS = [("base", "app/search.py", 1, BASE_SEARCH), ("pr", "app/search.py", 1, PR_SEARCH)]


def section(text, heading):
    return heading + text.split(heading, 1)[1].split("\n## ", 1)[0]


class TestPrompt(unittest.TestCase):
    def test_same_criteria_evidence_rules_and_trust_boundary_as_the_security_agent(self):
        for heading in ("## Report", "## Do not report", "## Evidence rules", "## Trust boundary"):
            with self.subTest(heading=heading):
                self.assertIn(section(SYSTEM_PROMPT, heading), sec_baseline.SYSTEM)

    def test_it_is_told_it_has_only_the_diff_and_no_tools(self):
        how = section(sec_baseline.SYSTEM, "## How to work")
        self.assertIn("only the unified diff", how)
        self.assertNotIn("get_relationships", sec_baseline.SYSTEM)
        self.assertNotIn("Security focus", sec_baseline.SYSTEM)
        self.assertNotIn("PatchProof's Security Agent", sec_baseline.SYSTEM)

    def test_names_fit_the_database_columns(self):
        self.assertLessEqual(len(SecurityDiffOnlyAgent.name), 24)              # agent_runs.agent varchar(24)
        self.assertLessEqual(len(SecurityDiffOnlyAgent.prompt_version), 24)    # agent_runs.prompt_version varchar(24)

    def test_the_logic_baseline_is_unchanged(self):
        agent = logic_baseline.DiffOnlyAgent("d", [])
        self.assertEqual((agent.name, agent.prompt_version), ("DIFF_BASELINE", "diff-baseline-v1"))
        self.assertIs(agent.system, logic_baseline.SYSTEM)
        self.assertIs(agent.submit, logic_baseline.SUBMIT)
        self.assertEqual(agent.task, "Review this diff for logic bugs, then call submit_review.")


class TestAgent(unittest.TestCase):
    def run_agent(self, script_turns):
        self.provider = ScriptedProvider(script_turns, model="m", max_tokens=1000)
        guard = UsageGuard(unlimited())
        llm = MeteredProvider(self.provider, guard, MemoryRecorder(), PriceBook({"m": _p(1, 2)}))
        ctx = AgentRunContext(review_id=uuid.uuid4(), run_id=uuid.uuid4(), pinned=None, initial_context=None, llm=llm,
                              usage=guard, prior={})
        return SecurityDiffOnlyAgent(DIFF, BLOCKS).run(ctx)

    def test_a_vulnerability_quoted_from_the_diff_is_accepted_with_its_attack_path(self):
        out = self.run_agent([scripted_turn(tool_calls=[("submit_review", {"summary": "Traced name.", "findings": [sec_finding()]})])])
        self.assertEqual(out.status, RunStatus.COMPLETED, out.error)
        self.assertEqual(out.summary, "1 suspected security issue")
        f = out.result["findings"][0]
        self.assertEqual(f["category"], "injection")
        self.assertIn("attack_path", f)
        self.assertEqual(out.result["investigation"]["tool_calls"], 0)
        req = self.provider.requests[0]
        self.assertEqual([t.name for t in req.tools], ["submit_review"])
        self.assertIn("attack_path", req.tools[0].input_schema["properties"]["findings"]["items"]["required"])
        self.assertIn('kind="unified_diff"', req.message)
        self.assertIn("security vulnerabilities", req.message)

    def test_a_finding_without_attack_path_is_rejected_without_a_second_try(self):
        # As in the logic baseline: a finding that fails its checks is recorded as rejected, and the one call ends the run.
        # The agents themselves get the rejection back and may resubmit (docs/32 §2.5); RESULTS.md names this difference.
        no_path = sec_finding()
        del no_path["attack_path"]
        out = self.run_agent([scripted_turn(tool_calls=[("submit_review", {"summary": "s", "findings": [no_path]})])])
        self.assertEqual(out.status, RunStatus.COMPLETED, out.error)
        self.assertEqual(out.result["findings"], [])
        self.assertTrue(any("attack_path is missing" in r for r in out.result["rejected_findings"][0]["reasons"]))
        self.assertEqual(len(self.provider.requests), 1)

    def test_no_findings_is_a_valid_result(self):
        out = self.run_agent([scripted_turn(tool_calls=[("submit_review", {"summary": "Parameterised.", "findings": []})])])
        self.assertEqual((out.status, out.summary, out.result["findings"]), (RunStatus.COMPLETED, "0 suspected security issues", []))


class TestEvalScript(unittest.TestCase):
    def test_system_is_available_and_builds_the_baseline(self):
        self.assertIn("security_baseline", script.ALL_SYSTEMS)
        self.assertEqual(script.SYSTEMS, ("logic", "baseline"))                # the default is unchanged

    def test_prompt_versions_recorded_in_the_results(self):
        v = script._prompt_version
        self.assertEqual(v(None, ("security", "security_baseline")), "security-v1, sec-diff-baseline-v1")
        self.assertEqual(v(None, ("security",)), "security-v1")
        self.assertEqual(v(None, ("security_baseline",)), "sec-diff-baseline-v1")
        self.assertNotIn("security", v(None, ("logic", "baseline")))


if __name__ == "__main__":
    unittest.main()
