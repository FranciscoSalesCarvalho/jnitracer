"""jnitracer — tracer nativo + JNI dirigido por objetivo, targeted e auto-reparavel.

Hooka SO os alvos pedidos (java_method / native_export / register_natives / jni_fn)
via frida — nunca a tabela inteira. O agente usa frida-java-bridge (compilado com
frida-compile). Saida JSON-first; renderers conciso/json/trace por cima.
O "segredo" e apenas um objetivo (trace + predicado de destaque), nao o escopo.
"""
from .spec import (
    HookKind, HookTarget, HookSpec, Objective, Context,
    Outcome, FailureCategory, Attempt, RunResult, Predicate,
)
from .generator import Generator, TemplateGenerator
from .runner import Runner, Trigger, ManualTrigger, AdbTrigger, NullTrigger
from .classifier import Classifier, Repair
from .loop import RepairLoop, LoopResult
from .renderers import render_event, render_concise, render_json, render_trace, RENDERERS

__all__ = [
    "HookKind", "HookTarget", "HookSpec", "Objective", "Context",
    "Outcome", "FailureCategory", "Attempt", "RunResult", "Predicate",
    "Generator", "TemplateGenerator",
    "Runner", "Trigger", "ManualTrigger", "AdbTrigger", "NullTrigger",
    "Classifier", "Repair",
    "RepairLoop", "LoopResult",
    "render_event", "render_concise", "render_json", "render_trace", "RENDERERS",
]
