"""Generator: objetivo + contexto + historico -> HookSpec (minima).

Interface plugavel. Fase atual: TemplateGenerator repassa os alvos explicitos do
objetivo (o usuario/CLI diz o que tracar). DESCOBRIR alvos a partir do contexto
refletido e papel das proximas camadas (sonda de reflexao / LocalLLMGenerator),
que entram com a MESMA assinatura, sem tocar no loop.
"""
from __future__ import annotations

from typing import Protocol, Sequence

from .spec import Objective, Context, HookSpec, Attempt


class Generator(Protocol):
    def generate(
        self,
        objective: Objective,
        context: Context,
        history: Sequence[Attempt],
    ) -> HookSpec:
        ...


class TemplateGenerator:
    """Repassa os alvos declarados no objetivo. Sem alvos, spec vazia."""

    def generate(
        self,
        objective: Objective,
        context: Context,
        history: Sequence[Attempt],
    ) -> HookSpec:
        return HookSpec(targets=tuple(objective.targets))
