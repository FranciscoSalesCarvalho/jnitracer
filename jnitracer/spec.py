"""Tipos centrais — tracer nativo+JNI dirigido por objetivo.

A ferramenta traca funcoes Java/nativas/JNI. "Descobrir um segredo" e apenas UM
objetivo (um trace com um predicado de destaque), nao o escopo. Call Me e um
alvo de exemplo, nao o limite.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, List, Optional


class HookKind(str, Enum):
    JAVA_METHOD = "java_method"            # classe.metodo via Java.use (inclui metodos native)
    NATIVE_EXPORT = "native_export"        # lib!simbolo (funcao nativa exportada)
    REGISTER_NATIVES = "register_natives"  # metodo nativo registrado via RegisterNatives
    JNI_FN = "jni_fn"                      # funcao da API JNI (NewStringUTF, ...)


@dataclass(frozen=True)
class HookTarget:
    kind: HookKind
    clazz: Optional[str] = None      # java_method/register_natives: classe
    method: Optional[str] = None     # java_method/register_natives: nome do metodo
    lib: Optional[str] = None        # native_export (obrig.) / jni_fn (escopo opcional)
    symbol: Optional[str] = None     # native_export: export; jni_fn: funcao JNI
    argc: int = 4                    # native_export: quantos args capturar (sem assinatura)
    decode_ret: Optional[str] = None  # "jstring" -> decodifica o retorno como texto
    signature: Optional[str] = None   # assinatura JNI "(...)..." -> argc+tipos por parametro
    from_lib: Optional[str] = None    # jni_fn: so emite se a pilha passar por esta lib

    # fabricas ergonomicas
    @classmethod
    def java(cls, clazz: str, method: str) -> "HookTarget":
        return cls(HookKind.JAVA_METHOD, clazz=clazz, method=method)

    @classmethod
    def native(cls, lib: str, symbol: str, argc: int = 4) -> "HookTarget":
        return cls(HookKind.NATIVE_EXPORT, lib=lib, symbol=symbol, argc=argc)

    @classmethod
    def jni(cls, symbol: str, lib: Optional[str] = None) -> "HookTarget":
        return cls(HookKind.JNI_FN, symbol=symbol, lib=lib)

    @classmethod
    def register_natives(cls, method: str, clazz: Optional[str] = None,
                         argc: int = 4) -> "HookTarget":
        return cls(HookKind.REGISTER_NATIVES, clazz=clazz, method=method, argc=argc)

    def ident(self) -> str:
        if self.kind == HookKind.JAVA_METHOD:
            return f"{self.clazz}.{self.method}"
        if self.kind == HookKind.NATIVE_EXPORT:
            return f"{self.lib}!{self.symbol}"
        if self.kind == HookKind.REGISTER_NATIVES:
            return f"{self.clazz}.{self.method}" if self.clazz else (self.method or "?")
        return self.symbol or "?"

    def to_dict(self) -> dict:
        return {
            "kind": self.kind.value,
            "clazz": self.clazz, "method": self.method,
            "lib": self.lib, "symbol": self.symbol, "argc": self.argc,
            "decode_ret": self.decode_ret, "signature": self.signature,
            "from_lib": self.from_lib,
            "ident": self.ident(),
        }


@dataclass(frozen=True)
class HookSpec:
    """Selecao MINIMA de hooks — nunca a tabela inteira."""
    targets: tuple[HookTarget, ...] = ()


# Predicado de destaque: dado um evento 'hit', diz se e um destaque (ex.: segredo).
# Fica em Python (Classifier), nao vai para o agente.
Predicate = Callable[[dict], bool]


@dataclass(frozen=True)
class Objective:
    """O que tracar, em alto nivel. `targets` diz o que; `highlight` e opcional."""
    description: str
    package: str
    targets: tuple[HookTarget, ...] = ()
    highlight: Optional[Predicate] = None


@dataclass
class Context:
    """Superficie refletida em runtime (preenchida pela sonda de reflexao)."""
    loaded_classes: tuple = ()
    native_methods: tuple = ()  # tuplas (clazz, method, signature) descobertas


class FailureCategory(str, Enum):
    NO_HIT = "no_hit"                        # hooks instalaram, nada disparou
    TARGET_NOT_LOADED = "target_not_loaded"  # alvo ainda nao carregado (timing)
    NAMESPACE = "namespace"                  # classe/export nao encontrado
    UNSUPPORTED = "unsupported"              # kind ainda nao suportado
    TOOL_ERROR = "tool_error"                # frida/device/agente ausente


@dataclass
class RunResult:
    events: List[dict] = field(default_factory=list)
    error: Optional[str] = None


@dataclass
class Outcome:
    success: bool
    hits: int = 0
    highlights: List[str] = field(default_factory=list)
    category: Optional[FailureCategory] = None
    note: str = ""

    @property
    def leaked_value(self) -> Optional[str]:
        return self.highlights[0] if self.highlights else None


@dataclass
class Attempt:
    iteration: int
    spec: HookSpec
    result: RunResult
    outcome: Outcome
