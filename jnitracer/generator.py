"""Generator: objetivo + contexto + historico -> HookSpec (minima).

Interface plugavel. Fase atual: TemplateGenerator repassa os alvos explicitos do
objetivo (o usuario/CLI diz o que tracar). DESCOBRIR alvos a partir do contexto
refletido e papel das proximas camadas (sonda de reflexao / LocalLLMGenerator),
que entram com a MESMA assinatura, sem tocar no loop.
"""
from __future__ import annotations

from typing import Protocol, Sequence

from .spec import Objective, Context, HookSpec, HookTarget, Attempt


class Generator(Protocol):
    def generate(
        self,
        objective: Objective,
        context: Context,
        history: Sequence[Attempt],
    ) -> HookSpec:
        ...


class TemplateGenerator:
    """Alvos explicitos do objetivo; senao, os metodos native que a sonda de
    reflexao descobriu (context.native_methods) viram hooks java_method."""

    def generate(
        self,
        objective: Objective,
        context: Context,
        history: Sequence[Attempt],
    ) -> HookSpec:
        if objective.targets:
            return HookSpec(targets=tuple(objective.targets))
        if context and context.native_methods:
            targets = tuple(
                HookTarget.java(clazz, method)
                for (clazz, method, *_rest) in context.native_methods
            )
            return HookSpec(targets=targets)
        return HookSpec(targets=())
