"""The optional AI review (--llm): the riskiest files go to the model, its answers become `AI` findings."""

import os
import re
from collections.abc import Container
from concurrent.futures import ThreadPoolExecutor

from breakpoint.core.files import CODE_EXT
from breakpoint.core.model import Rule
from breakpoint.engines.ai import ai_review
from breakpoint.rules.base import ScanBase

RULES_AI_REVIEW = {
    "AI": Rule(
        "CRITICAL",
        None,
        "A finding from the optional AI review (--llm); the model sets its severity.",
        "Follows the finding's own fix text; verify it by hand.",
    ),
}

# Files that say these words go to the model first.
RISK = re.compile(
    r"(?i)\b(auth|password|token|session|payment|charge|order|transaction|query|execute|upload|admin|"
    r"permission|lock|thread|async|cache|migrate|delete|webhook|balance)\b"
)


class AiReviewChecks(ScanBase):
    def llm_pass(self, max_files: int, model: str, only: Container[str] | None = None) -> None:
        key = os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            self.add(
                "MEDIUM",
                "BREAKPOINT-CHECK-FAILED",
                None,
                0,
                "--llm given but ANTHROPIC_API_KEY is not set; AI review did NOT run",
            )
            return
        pool = [
            (p, s)
            for p, s in self.text.budgeted()
            if p.suffix in CODE_EXT and not self.is_test(p) and len(s) > 80 and (only is None or self.rel(p) in only)
        ]  # with --diff, review only what the change touched
        cands = sorted(pool, key=lambda x: -len(RISK.findall(x[1])))[:max_files]
        self.phase(f"AI review of {len(cands)} files ({model})")
        with ThreadPoolExecutor(4) as ex:
            for p, items, err in ex.map(
                lambda c: ai_review(c[0], self.rel(c[0]), c[1], model, key, self.settings.http), cands
            ):
                if err:
                    self.add("MEDIUM", "BREAKPOINT-CHECK-FAILED", p, 0, f"AI review incomplete: {err}")
                for sev, line, msg, fix in items:
                    self.add(sev, "AI", p, line, msg, fix)
