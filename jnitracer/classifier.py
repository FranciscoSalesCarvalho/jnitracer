"""Classifier + Repair, sem LLM — regras puras sobre os eventos do trace.

Sucesso GENERALIZADO: capturamos hit(s) para os alvos pedidos, sem crash.
O valor "vazado" (segredo) e so um DESTAQUE opcional, aplicado via predicado do
objetivo — nao e mais o criterio de sucesso.
"""
from __future__ import annotations

from typing import Optional, Sequence

from .spec import HookSpec, RunResult, Outcome, Attempt, FailureCategory, Objective


class Classifier:
    def classify(self, result: RunResult, objective: Optional[Objective] = None) -> Outcome:
        # 1) Erro de infra (frida/device/agente/spec vazia).
        if result.error:
            return Outcome(False, category=FailureCategory.TOOL_ERROR, note=result.error)

        events = [e for e in result.events if isinstance(e, dict)]
        hits = [e for e in events if e.get("type") == "hit"]
        errs = [e for e in events if e.get("type") in ("error", "script_error")]
        ready = [e for e in events if e.get("type") == "ready"]

        # 2) Sucesso: trace capturado. Destaques via predicado (opcional).
        if hits:
            highlights = self._highlights(hits, objective)
            return Outcome(True, hits=len(hits), highlights=highlights,
                           note=f"{len(hits)} hit(s) capturado(s)")

        # 3) Sem hits: distingue unsupported / namespace / no-hit / nao-carregado.
        if errs:
            msgs = " | ".join(str(e.get("message", "")) for e in errs)
            low = msgs.lower()
            if "nao suportado" in low or "unsupported" in low:
                cat = FailureCategory.UNSUPPORTED
            else:
                cat = FailureCategory.NAMESPACE
            return Outcome(False, category=cat, note=msgs[:200])
        if ready:
            return Outcome(False, category=FailureCategory.NO_HIT,
                           note="hooks instalados, nenhum hit (gatilho/escopo)")
        return Outcome(False, category=FailureCategory.TARGET_NOT_LOADED,
                       note="nenhum evento (alvo ainda nao carregado?)")

    _STRING_TYPES = ("char*", "jstring", "Ljava/lang/String;", "java")

    @staticmethod
    def _highlights(hits, objective) -> list:
        pred = getattr(objective, "highlight", None) if objective else None
        if not pred:
            return []
        out = []
        for h in hits:
            try:
                if not pred(h):
                    continue
            except Exception:
                continue
            # retorno string (java_method / native_export decodificado)
            r = (h.get("ret") or {}).get("value")
            if r not in (None, "", "null"):
                out.append(r)
            # args string (ex.: char* de entrada do NewStringUTF)
            for a in h.get("args") or []:
                v = a.get("value")
                if v not in (None, "", "null") and a.get("type") in Classifier._STRING_TYPES:
                    out.append(str(v))
        return out


class Repair:
    """Muta a spec conforme a categoria. Fase atual: estrategias minimas.

    Com alvos explicitos ha pouco a reparar sem reflexao/contexto — e por isso
    que a sonda de reflexao + LocalLLMGenerator (que geram/priorizam candidatos)
    e que vao dar musculo ao reparo. Por ora mantem a spec (o loop re-dispara).
    """

    def next_spec(self, spec: HookSpec, outcome: Outcome,
                  history: Sequence[Attempt]) -> HookSpec:
        return spec
