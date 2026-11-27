# jnitracer

A **native + JNI** tracer for Android, **objective-driven** and **targeted**:
it hooks only the functions you ask for (never the whole JNI table), streams
hits **live** (jnitrace-style), and emits **JSON-first** output for pipelines/AI.

**Two toolchains, for a good reason.** The *driver* is Python; the *agent* is
JavaScript compiled with `frida-compile` (Node) to bundle `frida-java-bridge`.
The bridge is what acquires the `JNIEnv` safely (`Java.vm.getEnv()`) and attaches
Frida's thread to the VM without tearing down the process — something the
pure-native path (`JNI_GetCreatedJavaVMs` + `GetEnv`/`Attach`) **cannot** do
without crashing the app.

> Thesis: global JNI tracing is noise — the value is in aiming at the right
> target. On Call Me (Android 14), jnitrace's full-table mode **crashes** the
> app; hooking one function per slot, the same secret comes out clean. And
> scoping `NewStringUTF` to the app's lib went from **327 framework hits to 4**
> (only what the app itself did).

Recovering a secret is *one* objective (a trace + a highlight predicate), not
the scope. The **Call Me** app (`com.eightksec.callme`) is just the example target.

---

## Installation

```bash
pip install -e .              # installs the `jnitracer` command (+ frida)
npm install && npm run build  # compiles agent/index.js -> jnitracer/agent.js
```

Prerequisites:
- **frida** on the host (comes with `pip install`) and **frida-server** on the device, **same version**, arm64.
- **Node** on the host (for `frida-compile`; build-time only, not runtime).
- A **debuggable** app.

The build generates `jnitracer/agent.js` (git-ignored) from `agent/index.js`.
**Whenever you change `agent/index.js`, run `npm run build` again** — the Runner
warns (`[aviso] agent/index.js mudou...`) if it detects the compiled agent is
stale. During development, `npm run watch` recompiles automatically.

---

## Quick start

```bash
# LIVE, jnitrace-style: trace the app's JNI API scoped to a lib, Ctrl-C to exit.
jnitracer com.eightksec.callme -l libcallme.so
```
Spawns the app, prints hits in real time as you interact, and `Ctrl-C` ends with
a summary. With no explicit target + `-l`, the default is the curated JNI API
(`NewStringUTF`, `FindClass`, `GetMethodID`, `GetStaticMethodID`,
`GetStringUTFChars`) scoped to that lib.

```bash
# leak getPin's secret at several levels:
jnitracer --demo                                              # getPin via Java (reflection)
jnitracer com.eightksec.callme \
  --native libcallme.so Java_com_eightksec_callme_MainActivity_getPin \
  --sig "()Ljava/lang/String;" --decode-ret jstring --secret  # native export, decoded
jnitracer com.eightksec.callme --rn getPin                   # via RegisterNatives
jnitracer com.eightksec.callme --jni NewStringUTF -l libcallme.so --secret
```

---

## Reflection probe (Phase 1) — automatic discovery

No hand-fed target: the probe enumerates the app's loaded classes, finds the
`native` methods by reflection and turns each one into a `java_method` hook.

```bash
jnitracer com.eightksec.callme --probe-only   # just list the native methods found
jnitracer com.eightksec.callme --auto         # discover + trace live
jnitracer com.eightksec.callme --auto --probe-pkg com.eightksec --probe-pkg okhttp3
```

On Call Me, `--auto` finds `MainActivity.getPin` on its own and, when you tap the
button, leaks the PIN — zero manual hints. Discovery fills the `Context`
(`native_methods`), which the `Generator` consumes; in `--loop` mode this gives
the generate→run→repair loop real candidates to work with.

---

## Execution modes

| Mode | When | How |
|---|---|---|
| **streaming** (default) | live exploration | spawn → real-time hits → `Ctrl-C`. No trigger/Enter. |
| **objective** (`--loop`) | solve an objective in K iterations | `generate → run → repair`, buffered, prints at the end. |

Objective mode hosts the self-repairing loop (the basis for the future
`LocalLLMGenerator`); streaming is the day-to-day interactive use.

---

## Target kinds

| Kind | Flag | What it captures |
|---|---|---|
| `java_method` | `--java CLASS METHOD` | Java method via `Java.use` (including native-declared); args and Java return value decoded by reflection |
| `native_export` | `--native LIB SYMBOL` | native export by name; args (ptrs/typed) + **backtrace** |
| `register_natives` | `--rn METHOD` | hooks `RegisterNatives`, maps `{name, signature, fnPtr}` and **auto-hooks** the method — for **dynamic-registration** apps |
| `jni_fn` | `--jni FUNCTION` | one JNI API function by **slot** in the JNIEnv table (not the whole table); sees the incoming `char*` |

Known `jni_fn`: `NewStringUTF`, `GetStringUTFChars`, `FindClass`, `GetMethodID`,
`GetStaticMethodID` (the `JNI_FUNCS` table in the agent, extensible).

> `java_method` is the highest level (Java return already decoded, no dealing
> with `jstring`); `native_export`/`register_natives`/`jni_fn` go down to the
> native layer. `java_method`, `register_natives` and `jni_fn` use the bridge
> (`Java.vm.getEnv()`), which is why the build step exists.

---

## Flag reference

| Flag | Effect |
|---|---|
| `package` (positional) | target app package |
| `--demo` | Call Me shortcut: `MainActivity.getPin` via Java + `--secret` |
| `--auto` | reflection probe: discover the app's `native` methods and trace them (no hints) |
| `--probe-only` | only discover and list the `native` methods (no trace) |
| `--probe-pkg PREFIX` | package prefix for the probe (repeatable; default = the app package) |
| `--java C M` / `--native L S` / `--jni F` / `--rn M` | targets (repeatable) |
| `-l, --from-lib LIB` | `jni_fn`: only emit when the **stack passes through LIB** (cuts framework noise) |
| `--sig "(...)..."` | JNI signature → `argc` and per-parameter types (native_export) |
| `--decode-ret jstring` | decode the native return value as text |
| `--secret` | highlight strings (return **or** `char*`/`jstring` arg); marked with `>>>` in the stream |
| `--depth N` | backtrace frames per hit (default **2**; `0` = none; large = full) |
| `-o, --output` | `concise` (default) · `json` · `trace` (`--loop` mode) |
| `--loop` | use the generate→run→repair loop instead of streaming |
| `--manual` / `--tap X Y` / `--no-trigger` | trigger in `--loop` mode |
| `--serial S` | `adb/frida -s <serial>` |

---

## Output and event schema

- **concise** (default, `--loop` mode): summary (success, hits, highlights).
- **json**: raw trace events — consumable by a pipeline/agent/LLM. This is the differentiator.
- **trace**: human render, jnitrace-style (also the live streaming format).

```json
{ "type": "hit", "ts": 24193, "tid": 2304, "kind": "jni_fn",
  "target": "NewStringUTF", "method": "NewStringUTF", "lib": null,
  "args": [ {"type":"JNIEnv*","ptr":"0x..."},
            {"type":"char*","value":"1337","ptr":"0x..."} ],
  "ret": { "type":"jstring", "ptr":"0x..." },
  "backtrace": [ "libcallme.so!...NewStringUTF+0x28",
                 "libcallme.so!Java_..._getPin+0xe4" ] }
```
Other types: `register_natives` (registration map), `ready`, `error`.

---

## Architecture

```
CLI ─► Objective(targets, highlight)
        │
        ▼
   Generator (Protocol)          TemplateGenerator: passes the targets through
        │                        (LocalLLMGenerator later: discovers targets)
        ▼
     HookSpec ──► Runner ──► Frida agent (agent/index.js -> compiled)
        │          │            ├─ java_method      (Java.use, via bridge)
        │          │            ├─ native_export    (Interceptor on lib!symbol)
        │          │            ├─ register_natives (hook RegisterNatives + auto-hook)
        │          │            └─ jni_fn           (JNIEnv table slot)
        │          │
        │          ├─ run()        buffered  ─► Classifier/Repair ─► loop
        │          └─ run_stream() live      ─► render_event per hit
        ▼
     Renderers: concise · json · trace · render_event
```

The agent acquires the `JNIEnv` via `frida-java-bridge` (`Java.vm.getEnv()`),
inside `Java.perform` — the bridge attaches Frida's thread to the VM safely.
That is why it is compiled with `frida-compile` (which bundles the bridge)
rather than injected as a raw string.

Files:
- `agent/index.js` — the Frida agent **source** (bridge); compiled by `npm run build`.
- `jnitracer/agent.js` — compiled agent (generated; **git-ignored**).
- `package.json` — build scripts (`frida-compile`) and the `frida-java-bridge` dep.
- `jnitracer/spec.py` — types: `Objective`, `HookTarget`, `HookSpec`, `RunResult`, `Outcome`.
- `jnitracer/generator.py` — `Generator` (Protocol) + `TemplateGenerator`.
- `jnitracer/runner.py` — `Runner` (`run` / `run_stream`) + triggers.
- `jnitracer/classifier.py` — `Classifier` + `Repair` (FridaForge taxonomy).
- `jnitracer/loop.py` — `RepairLoop`.
- `jnitracer/renderers.py` — `render_event` + concise/json/trace.
- `jnitracer/cli.py` — entrypoint.

Success = **a trace captured without a crash**; the highlighted value (the
secret) is an optional extra.

---

## Honest limitations

- **`float`/`double` params** go in FP registers (v0–v7), not in `args[]` — they
  come out marked `(fp nao lido)`. The signature-based mapping assumes no FP args
  shift the GP registers (holds for String/int/long).
- **`jni_fn` is a firehose without `-l`**: `NewStringUTF` fires for every string
  in the process. Always use `-l LIB` (the default requires it).
- **`RN_INDEX = 215`** is the standard `RegisterNatives` index; with CheckJNI
  enabled the table may differ.
- **Non-decoded native returns** show up as a pointer; use `--decode-ret jstring`.
- The **repair loop** exists but hasn't really been exercised yet (targets are
  explicit and correct) — it earns its keep with the reflection probe / LLM.
