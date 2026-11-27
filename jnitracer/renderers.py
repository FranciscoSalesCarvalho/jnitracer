"""Renderers: DADO (eventos ricos) separado da APRESENTACAO.

- render_event(e): formata UM evento (usado no streaming ao vivo e pelo trace).
- concise (default): responde o objetivo (sucesso, hits, destaques).
- json: eventos crus do trace, para pipeline/agente/LLM (diferencial da ferramenta).
- trace: render humano estilo jnitrace, sobre o MESMO esquema de evento.
"""
from __future__ import annotations

import json


def _events(loop_result) -> list:
    evs = []
    for att in loop_result.attempts:
        for e in att.result.events:
            if isinstance(e, dict):
                evs.append(e)
    return evs


def render_event(e: dict) -> str:
    """Formata um unico evento em texto (hit / register_natives / erro)."""
    if not isinstance(e, dict):
        return ""
    t = e.get("type")
    if t == "register_natives":
        return (f"[{e.get('ts')}] REGISTER  {e.get('name')}  {e.get('signature')}"
                f"  -> {e.get('fnPtr')}")
    if t in ("error", "script_error"):
        return f"[erro] {e.get('message', '')}"
    if t != "hit":
        return ""
    lines = [f"[{e.get('ts')}] TID {e.get('tid')}  {e.get('target')}  ({e.get('kind')})"]
    for a in e.get("args") or []:
        val = a.get("value", a.get("ptr"))
        note = f"  ({a['note']})" if a.get("note") else ""
        lines.append(f"   |- arg {a.get('type')}: {val}{note}")
    ret = e.get("ret") or {}
    lines.append(f"   |= ret {ret.get('type')}: {ret.get('value', ret.get('ptr'))}")
    for b in e.get("backtrace") or []:
        lines.append(f"   |    {b}")
    return "\n".join(lines)


def render_concise(loop_result) -> str:
    obj = loop_result.objective
    lines = []
    if obj is not None:
        lines.append(f"objetivo:  {obj.description}")
    lines.append(f"sucesso:   {loop_result.success}")
    lines.append(f"iteracoes: {loop_result.iterations}")
    regs = sum(1 for e in _events(loop_result) if e.get("type") == "register_natives")
    if regs:
        lines.append(f"registros nativos: {regs}")
    last = loop_result.attempts[-1].outcome if loop_result.attempts else None
    if last is not None:
        lines.append(f"hits:      {last.hits}")
        if last.highlights:
            lines.append("destaques: " + ", ".join(repr(h) for h in last.highlights))
        if not loop_result.success and last.category is not None:
            lines.append(f"falha:     {last.category.value} :: {last.note}")
    return "\n".join(lines)


def render_json(loop_result) -> str:
    return json.dumps(
        {
            "success": loop_result.success,
            "iterations": loop_result.iterations,
            "events": _events(loop_result),
        },
        indent=2,
        ensure_ascii=False,
    )


def render_trace(loop_result) -> str:
    blocks = []
    for e in _events(loop_result):
        s = render_event(e)
        if s:
            blocks.append(s)
    return "\n\n".join(blocks) if blocks else "(nenhum hit capturado)"


RENDERERS = {
    "concise": render_concise,
    "json": render_json,
    "trace": render_trace,
}
