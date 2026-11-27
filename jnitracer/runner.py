"""Runner: injeta o agente COMPILADO (jnitracer/agent.js, gerado pelo frida-compile
a partir de agent/index.js) e envia os alvos. O agente usa frida-java-bridge, que
pega o JNIEnv com seguranca (Java.vm.getEnv()) — por isso precisa do passo de build.

Dois modos:
  - run(objective, spec): buffered (spawn -> gatilho -> janela -> RunResult).
    Usado pelo loop generate->run->repair.
  - run_stream(objective, spec, on_event): AO VIVO. Spawn, injeta e chama
    on_event(ev) a cada evento, rodando ate Ctrl-C. Sem gatilho/Enter — voce
    interage com o app e ve os hits em tempo real (estilo jnitrace).
"""
from __future__ import annotations

import os
import time
from typing import Callable, Optional, Protocol

from .spec import Objective, Context, HookSpec, RunResult

AGENT_PATH = os.path.join(os.path.dirname(__file__), "agent.js")
# Fonte TS/JS do agente (compilada para AGENT_PATH via `npm run build`).
AGENT_SRC = os.path.join(os.path.dirname(os.path.dirname(__file__)), "agent", "index.js")


class Trigger(Protocol):
    def fire(self, objective: Objective) -> None: ...


class ManualTrigger:
    """Pede pro operador disparar na mao (so no modo buffered/loop)."""

    def __init__(self, prompt: str = "Dispare a acao no app (toque o botao) e tecle Enter..."):
        self._prompt = prompt

    def fire(self, objective: Objective) -> None:
        try:
            input(self._prompt)
        except EOFError:
            time.sleep(5)


class AdbTrigger:
    """Dispara via `adb input`. Ajuste as coordenadas ao device/layout."""

    def __init__(self, tap_xy, text: str = "0000",
                 adb: str = "adb", serial: Optional[str] = None):
        self._xy = tap_xy
        self._text = text
        self._adb = adb
        self._serial = serial

    def _base(self):
        return [self._adb] + (["-s", self._serial] if self._serial else [])

    def fire(self, objective: Objective) -> None:
        import subprocess
        x, y = self._xy
        if self._text:
            subprocess.run(self._base() + ["shell", "input", "text", self._text], check=False)
        subprocess.run(self._base() + ["shell", "input", "tap", str(x), str(y)], check=False)


class NullTrigger:
    """Nao dispara nada."""

    def fire(self, objective: Objective) -> None:
        return None


class Runner:
    def __init__(
        self,
        trigger: Trigger,
        spawn_wait_s: float = 5.0,
        capture_after_s: float = 4.0,
        serial: Optional[str] = None,
        agent_path: str = AGENT_PATH,
        bt_depth: Optional[int] = None,
    ):
        self._trigger = trigger
        self._spawn_wait = spawn_wait_s
        self._capture_after = capture_after_s
        self._serial = serial
        self._agent = agent_path
        self._bt_depth = bt_depth

    # -- preparacao comum aos dois modos --------------------------------------
    def _load_agent(self):
        """Retorna (agent_src, error). Checa compilado + staleness + frida."""
        if not os.path.exists(self._agent):
            return None, (
                f"agente nao compilado: {self._agent} nao existe. "
                "Rode: npm install && npm run build"
            )
        try:
            if os.path.exists(AGENT_SRC) and \
               os.path.getmtime(AGENT_SRC) > os.path.getmtime(self._agent):
                print("[aviso] agent/index.js mudou desde o ultimo build. "
                      "Rode `npm run build` para aplicar.", flush=True)
        except OSError:
            pass
        try:
            import frida  # noqa: F401
        except Exception as exc:  # pragma: no cover
            return None, f"frida indisponivel: {exc}"
        with open(self._agent, "r", encoding="utf-8") as fh:
            return fh.read(), None

    def _setup(self, spec: HookSpec):
        """Retorna (agent_src, targets_dicts, error). error != None aborta."""
        if not spec.targets:
            return None, None, "spec sem targets (nada a tracar)"
        agent_src, err = self._load_agent()
        if err:
            return None, None, err
        targets = [t.to_dict() for t in spec.targets]
        return agent_src, targets, None

    def _device(self, frida):
        return frida.get_device(self._serial) if self._serial else frida.get_usb_device(timeout=10)

    # -- sonda de reflexao (descoberta de alvos) ------------------------------
    def probe(self, objective: Objective, packages=None,
              settle_s: float = 2.5, window_s: float = 4.0):
        """Spawna, roda a sonda de reflexao e retorna (Context, error).

        Descobre metodos native dos pacotes dados (default: o pacote do app)
        sem dica manual. O Generator transforma o Context em alvos java_method.
        """
        agent_src, err = self._load_agent()
        if err:
            return Context(), err

        import frida
        prefixes = list(packages) if packages else [objective.package]
        discovered: list = []
        done = {"flag": False}

        def on_message(message, data):
            if message.get("type") == "send":
                payload = message.get("payload")
                if isinstance(payload, dict):
                    if payload.get("type") == "discovered":
                        discovered.append(payload)
                    elif payload.get("type") == "probe_done":
                        done["flag"] = True

        session = None
        perr: Optional[str] = None
        try:
            device = self._device(frida)
            pid = device.spawn([objective.package])
            session = device.attach(pid)
            script = session.create_script(agent_src)
            script.on("message", on_message)
            script.load()
            device.resume(pid)
            time.sleep(settle_s)  # deixa as classes do app carregarem
            script.post({"type": "probe", "packages": prefixes})
            waited = 0.0
            while waited < window_s and not done["flag"]:
                time.sleep(0.1)
                waited += 0.1
        except Exception as exc:
            perr = f"{type(exc).__name__}: {exc}"
        finally:
            try:
                if session is not None:
                    session.detach()
            except Exception:
                pass

        native_methods = tuple(
            (d.get("clazz"), d.get("method"), d.get("signature"))
            for d in discovered
        )
        return Context(native_methods=native_methods), perr

    # -- modo buffered (loop) -------------------------------------------------
    def run(self, objective: Objective, spec: HookSpec) -> RunResult:
        agent_src, targets, error = self._setup(spec)
        if error:
            return RunResult(events=[], error=error)

        import frida
        events: list = []
        err: Optional[str] = None
        device = session = pid = None

        def on_message(message, data):
            if message.get("type") == "send":
                events.append(message.get("payload"))
            elif message.get("type") == "error":
                events.append({"type": "script_error", "message": message.get("description")})

        try:
            device = self._device(frida)
            pid = device.spawn([objective.package])
            session = device.attach(pid)
            script = session.create_script(agent_src)
            script.on("message", on_message)
            script.load()
            script.post({"type": "install", "targets": targets, "depth": self._bt_depth})
            device.resume(pid)

            time.sleep(self._spawn_wait)
            self._trigger.fire(objective)
            time.sleep(self._capture_after)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
        finally:
            try:
                if session is not None:
                    session.detach()
            except Exception:
                pass

        return RunResult(events=events, error=err)

    # -- modo ao vivo (stream) ------------------------------------------------
    def run_stream(self, objective: Objective, spec: HookSpec,
                   on_event: Callable[[dict], None]) -> RunResult:
        """Injeta e chama on_event(ev) a cada evento, ate KeyboardInterrupt."""
        agent_src, targets, error = self._setup(spec)
        if error:
            return RunResult(events=[], error=error)

        import frida
        err: Optional[str] = None
        session = None

        def on_message(message, data):
            if message.get("type") == "send":
                payload = message.get("payload")
                if isinstance(payload, dict):
                    on_event(payload)
            elif message.get("type") == "error":
                on_event({"type": "script_error", "message": message.get("description")})

        try:
            device = self._device(frida)
            pid = device.spawn([objective.package])
            session = device.attach(pid)
            script = session.create_script(agent_src)
            script.on("message", on_message)
            script.load()
            script.post({"type": "install", "targets": targets, "depth": self._bt_depth})
            device.resume(pid)
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
        finally:
            try:
                if session is not None:
                    session.detach()
            except Exception:
                pass

        return RunResult(events=[], error=err)
