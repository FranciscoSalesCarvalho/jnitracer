"""Entrypoint — tracer nativo+JNI dirigido por objetivo.

Exemplos:
    # AO VIVO, API JNI do app escopada na lib (Ctrl-C para sair):
    jnitracer com.eightksec.callme -l libcallme.so

    # exemplo Call Me (getPin via Java, destaca o segredo):
    jnitracer --demo

    # metodo Java (inclui native-declared) por reflexao:
    jnitracer com.eightksec.callme --java com.eightksec.callme.MainActivity getPin

    # funcao nativa exportada com assinatura + retorno decodificado:
    jnitracer com.eightksec.callme \\
      --native libcallme.so Java_com_eightksec_callme_MainActivity_getPin \\
      --sig "()Ljava/lang/String;" --decode-ret jstring -o trace

Pre-requisitos:
    pip install -e .
    npm install && npm run build        # compila agent/index.js -> jnitracer/agent.js
    frida-server no device (versao casada com o frida do host)
"""
from __future__ import annotations

import argparse
from dataclasses import replace

from .spec import Objective, HookTarget, Context
from .generator import TemplateGenerator
from .runner import Runner, ManualTrigger, AdbTrigger, NullTrigger
from .loop import RepairLoop
from .renderers import RENDERERS, render_event


_STRING_TYPES = ("char*", "jstring", "Ljava/lang/String;", "java")


def _nonempty_return(ev: dict) -> bool:
    """Destaque: ha alguma string (retorno OU arg char*/jstring) nao-vazia.

    Cobre java_method/native_export (segredo no retorno) e jni_fn como
    NewStringUTF (segredo no char* de entrada).
    """
    r = (ev.get("ret") or {}).get("value")
    if r is not None and str(r) not in ("null", "None", ""):
        return True
    for a in ev.get("args") or []:
        v = a.get("value")
        if v is not None and str(v) not in ("null", "None", "") and a.get("type") in _STRING_TYPES:
            return True
    return False


# Funcoes JNI tracadas por padrao quando nenhum alvo e dado (precisa de -l).
DEFAULT_JNI_FUNCS = ("NewStringUTF", "GetStringUTFChars", "FindClass",
                     "GetMethodID", "GetStaticMethodID")


def _build_targets(args) -> list:
    targets = []
    for clazz, method in (args.java or []):
        targets.append(HookTarget.java(clazz, method))
    for lib, sym in (args.native or []):
        targets.append(HookTarget.native(lib, sym))
    for sym in (args.jni or []):
        targets.append(HookTarget.jni(sym))
    for method in (args.rn or []):
        targets.append(HookTarget.register_natives(method))
    return targets


def main() -> int:
    p = argparse.ArgumentParser(prog="jnitracer",
                                description="tracer nativo+JNI dirigido por objetivo")
    p.add_argument("package", nargs="?", default=None,
                   help="pacote do app (ex.: com.eightksec.callme)")
    p.add_argument("--java", nargs=2, action="append", metavar=("CLASS", "METHOD"),
                   help="hook em metodo Java via reflexao (repetivel)")
    p.add_argument("--native", nargs=2, action="append", metavar=("LIB", "SYMBOL"),
                   help="hook em export nativo (repetivel)")
    p.add_argument("--jni", action="append", metavar="FN",
                   help="hook em funcao JNI, ex.: NewStringUTF")
    p.add_argument("--rn", action="append", metavar="METHOD",
                   help="metodo nativo registrado via RegisterNatives (ex.: getPin)")
    p.add_argument("--decode-ret", choices=["jstring"], default=None,
                   help="decodificar o retorno nativo como jstring (mostra o texto)")
    p.add_argument("--sig", default=None, metavar="JNISIG",
                   help="assinatura JNI do metodo nativo, ex.: '(Ljava/lang/String;I)Ljava/lang/String;'")
    p.add_argument("-l", "--from-lib", default=None, metavar="LIB",
                   help="jni_fn: so emite chamadas cuja pilha passa por esta lib (corta ruido de framework)")
    p.add_argument("--secret", action="store_true",
                   help="destacar retornos string nao-vazios (descoberta de segredo)")
    p.add_argument("--demo", action="store_true",
                   help="exemplo Call Me: hook MainActivity.getPin (Java) + --secret")
    p.add_argument("-o", "--output", choices=list(RENDERERS), default="concise")
    p.add_argument("--depth", type=int, default=2, metavar="N",
                   help="frames de backtrace por hit (default 2; 0 = nenhum; grande = completo)")
    p.add_argument("--tap", nargs=2, type=int, metavar=("X", "Y"))
    p.add_argument("--text", default="0000")
    p.add_argument("--manual", action="store_true", help="disparar o gatilho na mao")
    p.add_argument("--no-trigger", action="store_true",
                   help="nao dispara nada (funcao chamada no launch)")
    p.add_argument("--loop", action="store_true",
                   help="modo objetivo (generate->run->repair, buffered) em vez de streaming")
    p.add_argument("--serial", default=None, help="adb/frida -s <serial>")
    p.add_argument("--max-iters", type=int, default=3)
    args = p.parse_args()

    description = "trace de funcoes Java/nativas/JNI"
    highlight = _nonempty_return if args.secret else None

    if args.demo:
        package = args.package or "com.eightksec.callme"
        targets = [HookTarget.java("com.eightksec.callme.MainActivity", "getPin")]
        highlight = _nonempty_return
        description = "exemplo Call Me: MainActivity.getPin (Java)"
    else:
        package = args.package
        targets = _build_targets(args)
        if not targets:
            # Sem alvo explicito: default estilo jnitrace -> traca a API JNI
            # curada. Exige -l para nao virar firehose global.
            if not args.from_lib:
                p.error("sem alvos: use -l LIB para tracar a API JNI dessa lib, "
                        "ou especifique --java / --native / --jni / --rn")
            targets = [HookTarget.jni(fn) for fn in DEFAULT_JNI_FUNCS]
            description = f"trace da API JNI em {args.from_lib}"

    if args.decode_ret:
        targets = [replace(t, decode_ret=args.decode_ret) for t in targets]
    if args.sig:
        targets = [replace(t, signature=args.sig) for t in targets]
    if args.from_lib:
        targets = [replace(t, from_lib=args.from_lib) for t in targets]

    if not package:
        p.error("informe o pacote (posicional) ou use --demo")

    objective = Objective(
        description=description,
        package=package,
        targets=tuple(targets),
        highlight=highlight,
    )

    # --- modo STREAMING (default): ao vivo, sem Enter, ate Ctrl-C ---
    if not args.loop:
        spec = TemplateGenerator().generate(objective, Context(), [])
        print(f"Tracing {objective.package} — {len(spec.targets)} alvo(s). Ctrl-C para sair.\n",
              flush=True)
        counts = {"hits": 0, "regs": 0}
        hl = objective.highlight

        def on_event(ev):
            tp = ev.get("type")
            if tp == "hit":
                counts["hits"] += 1
            elif tp == "register_natives":
                counts["regs"] += 1
            line = render_event(ev)
            if not line:
                return
            mark = ""
            if hl and tp == "hit":
                try:
                    if hl(ev):
                        mark = ">>> "
                except Exception:
                    pass
            print(mark + line + ("\n" if tp == "hit" else ""), flush=True)

        res = Runner(trigger=NullTrigger(), serial=args.serial,
                     bt_depth=args.depth).run_stream(objective, spec, on_event)
        if res.error:
            print(f"\n[erro] {res.error}")
            return 1
        print(f"\n— encerrado: {counts['hits']} hits, {counts['regs']} registros —")
        return 0

    # --- modo OBJETIVO (--loop): generate -> run -> repair (buffered) ---
    if args.no_trigger:
        trigger = NullTrigger()
    elif args.manual:
        trigger = ManualTrigger()
    elif args.tap:
        trigger = AdbTrigger(tap_xy=tuple(args.tap), text=args.text, serial=args.serial)
    else:
        trigger = NullTrigger()

    runner = Runner(trigger=trigger, serial=args.serial, bt_depth=args.depth)
    loop = RepairLoop(TemplateGenerator(), runner, max_iters=args.max_iters)
    result = loop.run(objective)

    print("\n=== RESULTADO ===")
    print(RENDERERS[args.output](result))
    return 0 if result.success else 1


if __name__ == "__main__":
    raise SystemExit(main())
