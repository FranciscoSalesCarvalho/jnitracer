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

from .spec import Objective, HookSpec, RunResult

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
    def _setup(self, spec: HookSpec):
        """Retorna (agent_src, targets_dicts, error). error != None aborta."""
        if not spec.targets:
            return None, None, "spec sem targets (nada a tracar)"
        if not os.path.exists(self._agent):
            return None, None, (
                f"agente nao compilado: {self._agent} nao existe. "
                "Rode: npm install && npm run build"
            )
        # Aviso de staleness: fonte mais nova que o compilado -> faltou rebuildar.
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
            return None, None, f"frida indisponivel: {exc}"
        with open(self._agent, "r", encoding="utf-8") as fh:
            agent_src = fh.read()
        targets = [t.to_dict() for t in spec.targets]
        return agent_src, targets, None

    def _device(self, frida):
        return frida.get_device(self._serial) if self._serial else frida.get_usb_device(timeout=10)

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
