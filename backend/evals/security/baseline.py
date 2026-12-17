"""
The diff-only baseline of the Security Agent evaluation (docs/35 §7): the same model, given only the unified diff, with no
investigation tools and no review context. It answers whether the Security Agent's knowledge-base context and tools are worth
their cost, as evals/logic/baseline.py does for the Logic Agent.

Fair comparison, kept equal on purpose:
- the same review criteria: the Security Agent's "Report" and "Do not report" sections, word for word;
- the same evidence and attack-path rules and the same trust boundary (both sections kept word for word; unlike the logic
  baseline, which keeps only the criteria, because the attack path is a required part of a security finding);
- the same `submit_review` schema and the same checks (category, evidence, attack path, sink in the PR), against what it
  was shown: the diff hunks;
- afterwards the same L3 validation at the pins, through the same orchestrator and usage limits.

What it does not get, by design: the gate (it reviews every PR, including documentation-only ones), the "Security focus"
pattern hints and the earlier agents' findings, the review context (callers, impact, file list) and the tools.
"""
from __future__ import annotations

from app.agents.logic.evidence import review_submission
from app.agents.security.prompts import SYSTEM_PROMPT
from app.agents.security.schemas import SUBMIT_SPEC, build_security_finding, check_security_finding
from evals.logic.baseline import DiffOnlyAgent

PROMPT_VERSION = "sec-diff-baseline-v1"           # agent_runs.prompt_version is varchar(24)

_HEAD, _REST = SYSTEM_PROMPT.split("## How to work", 1)
_EVIDENCE_AND_TRUST = "## Evidence rules" + _REST.split("## Evidence rules", 1)[1]
_HOW = ("## How to work\n"
        "You are given only the unified diff of the pull request. You cannot read any other code and have no tool except "
        "submit_review. For each risky change in the diff, trace where attacker-controlled data or an attacker's request "
        "enters and where it does harm, and check for validation or escaping on the way. Call `submit_review` exactly once "
        "with your findings (possibly none) and a short summary. Quotes (evidence, attack_path.source and attack_path.sink) "
        "must be copied from the diff lines (without the leading +, - or space), with the line numbers of that side of the "
        "diff.\n\n")
SYSTEM = (_HEAD.replace("You are PatchProof's Security Agent.", "You are an automated pull request security reviewer.")
          + _HOW + _EVIDENCE_AND_TRUST)


class SecurityDiffOnlyAgent(DiffOnlyAgent):
    name = "SECURITY_DIFF_BASELINE"                # agent_runs.agent is varchar(24)
    prompt_version = PROMPT_VERSION
    system = SYSTEM
    submit = SUBMIT_SPEC
    task = "Review this diff for security vulnerabilities, then call submit_review."
    finding_noun = "security issue"

    def _review(self, args, seen):
        return review_submission(args, seen, check=check_security_finding, build=build_security_finding)
