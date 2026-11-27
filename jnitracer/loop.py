"""O loop generate -> run -> classify -> repair (orquestrador)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from .spec import Objective, Context, Attempt, FailureCategory
from .generator import Generator
from .runner import Runner
from .classifier import Classifier, Repair

# Categorias nao reparaveis mexendo na spec -> aborta cedo.
_NON_REPAIRABLE = {
    FailureCategory.TOOL_ERROR,
    FailureCategory.NAMESPACE,
    FailureCategory.UNSUPPORTED,
}


@dataclass
class LoopResult:
    success: bool
    objective: Optional[Objective] = None
    attempts: List[Attempt] = field(default_factory=list)

    @property
    def iterations(self) -> int:
        return len(self.attempts)

    @property
    def leaked_value(self):
        return self.attempts[-1].outcome.leaked_value if self.attempts else None


class RepairLoop:
    def __init__(
        self,
        generator: Generator,
        runner: Runner,
        classifier: Optional[Classifier] = None,
        repair: Optional[Repair] = None,
        max_iters: int = 3,
    ):
        self._gen = generator
        self._runner = runner
        self._clf = classifier or Classifier()
        self._repair = repair or Repair()
        self._max = max_iters

    def run(self, objective: Objective, context: Optional[Context] = None) -> LoopResult:
        context = context or Context()
        attempts: List[Attempt] = []

        spec = self._gen.generate(objective, context, attempts)
        for i in range(1, self._max + 1):
            result = self._runner.run(objective, spec)
            outcome = self._clf.classify(result, objective)
            attempts.append(Attempt(i, spec, result, outcome))

            label = "SUCCESS" if outcome.success else (
                outcome.category.value if outcome.category else "?")
            print(f"[iter {i}] targets={len(spec.targets)} -> {label} :: {outcome.note}")

            if outcome.success:
                return LoopResult(True, objective, attempts)
            if outcome.category in _NON_REPAIRABLE:
                break

            spec = self._repair.next_spec(spec, outcome, attempts)

        return LoopResult(False, objective, attempts)
