# jnitracer

Tracer **nativo + JNI** para Android, **dirigido por objetivo** e **targeted**:
hooka só as funções que você pede (nunca a tabela JNI inteira), transmite os
hits **ao vivo** (estilo jnitrace) e tem saída **JSON-first** para pipelines/IA.

**Dois toolchains, por um bom motivo.** O *driver* é Python; o *agente* é
JavaScript compilado com `frida-compile` (Node) para empacotar o
`frida-java-bridge`. O bridge é quem obtém o `JNIEnv` com segurança
(`Java.vm.getEnv()`) e anexa a thread do Frida à VM sem derrubar o processo —
coisa que a aquisição puro-nativa (`JNI_GetCreatedJavaVMs` + `GetEnv`/`Attach`)
**não** faz sem crashar o app.

> Tese: tracing JNI global é ruído — o valor está em mirar o alvo certo. No
> Call Me (Android 14), o modo full-table do jnitrace **crasha** o app; hookando
> uma função por slot, o mesmo segredo sai limpo. E escopar `NewStringUTF` na
> lib do app levou de **327 hits de framework para 4** (só o que o app fez).

Descobrir um segredo é *um* objetivo (um trace + um predicado de destaque), não
o escopo. O app **Call Me** (`com.eightksec.callme`) é só o alvo de exemplo.

---

## Instalação

```bash
pip install -e .            # instala o comando `jnitracer` (+ frida)
npm install && npm run build  # compila agent/index.js -> jnitracer/agent.js
```

Pré-requisitos:
- **frida** no host (vem do `pip install`) e **frida-server** no device, **mesma versão**, arm64.
- **Node** no host (para o `frida-compile`; só no build, não em runtime).
- App **debuggable**.

O build gera `jnitracer/agent.js` (ignorado pelo git) a partir de `agent/index.js`.
**Sempre que mudar `agent/index.js`, rode `npm run build` de novo** — o Runner
avisa (`[aviso] agent/index.js mudou...`) se detectar o compilado desatualizado.
Durante o desenvolvimento, `npm run watch` recompila sozinho.

---

## Começo rápido

```bash
# AO VIVO, estilo jnitrace: traça a API JNI do app escopada na lib, Ctrl-C para sair.
jnitracer com.eightksec.callme -l libcallme.so
```
Sobe o app, imprime os hits em tempo real conforme você interage, e `Ctrl-C`
encerra com resumo. Sem alvo explícito + `-l`, o default é a API JNI curada
(`NewStringUTF`, `FindClass`, `GetMethodID`, `GetStaticMethodID`, `GetStringUTFChars`)
escopada nessa lib.

```bash
# vazar o segredo do getPin por vários níveis:
jnitracer --demo                                              # getPin via Java (reflexão)
jnitracer com.eightksec.callme \
  --native libcallme.so Java_com_eightksec_callme_MainActivity_getPin \
  --sig "()Ljava/lang/String;" --decode-ret jstring --secret  # export nativo decodificado
jnitracer com.eightksec.callme --rn getPin                   # via RegisterNatives
jnitracer com.eightksec.callme --jni NewStringUTF -l libcallme.so --secret
```

---

## Modos de execução

| Modo | Quando | Como |
|---|---|---|
| **streaming** (default) | explorar ao vivo | spawn → hits em tempo real → `Ctrl-C`. Sem gatilho/Enter. |
| **objetivo** (`--loop`) | resolver um objetivo em K iterações | `generate → run → repair`, buffered, imprime no fim. |

O modo objetivo hospeda o loop auto-reparável (base para o `LocalLLMGenerator`
futuro); o streaming é o uso interativo do dia a dia.

---

## Kinds de alvo

| Kind | Flag | O que captura |
|---|---|---|
| `java_method` | `--java CLASSE MÉTODO` | método Java via `Java.use` (inclui native-declared); args e retorno Java decodificados por reflexão |
| `native_export` | `--native LIB SÍMBOLO` | export nativo por nome; args (ptrs/tipados) + **backtrace** |
| `register_natives` | `--rn MÉTODO` | hooka `RegisterNatives`, mapeia `{nome, assinatura, fnPtr}` e **auto-hooka** o método — para apps de **registro dinâmico** |
| `jni_fn` | `--jni FUNÇÃO` | uma função da API JNI por **slot** da tabela do JNIEnv (não a tabela toda); vê o `char*` de entrada |

`jni_fn` conhecidas: `NewStringUTF`, `GetStringUTFChars`, `FindClass`,
`GetMethodID`, `GetStaticMethodID` (tabela `JNI_FUNCS` no agente, extensível).

> `java_method` é o nível mais alto (retorno Java já decodificado, sem lidar com
> `jstring`); `native_export`/`register_natives`/`jni_fn` descem a camada nativa.
> `java_method`, `register_natives` e `jni_fn` usam o bridge (`Java.vm.getEnv()`),
> por isso o passo de build.

---

## Referência de flags

| Flag | Efeito |
|---|---|
| `package` (posicional) | pacote do app alvo |
| `--demo` | atalho Call Me: `MainActivity.getPin` via Java + `--secret` |
| `--java C M` / `--native L S` / `--jni F` / `--rn M` | alvos (repetíveis) |
| `-l, --from-lib LIB` | `jni_fn`: só emite se a **pilha passar por LIB** (corta ruído de framework) |
| `--sig "(...)..."` | assinatura JNI → `argc` e tipos por parâmetro (native_export) |
| `--decode-ret jstring` | decodifica o retorno nativo como texto |
| `--secret` | destaca strings (retorno **ou** arg `char*`/`jstring`); no stream marca com `>>>` |
| `--depth N` | frames de backtrace por hit (default **2**; `0` = nenhum; grande = completo) |
| `-o, --output` | `concise` (default) · `json` · `trace` (modo `--loop`) |
| `--loop` | usa o loop generate→run→repair em vez de streaming |
| `--manual` / `--tap X Y` / `--no-trigger` | gatilho no modo `--loop` |
| `--serial S` | `adb/frida -s <serial>` |

---

## Saídas e esquema de evento

- **concise** (default, modo `--loop`): resumo (sucesso, hits, destaques).
- **json**: eventos crus do trace — consumível por pipeline/agente/LLM. É o diferencial.
- **trace**: render humano estilo jnitrace (também o formato do streaming ao vivo).

```json
{ "type": "hit", "ts": 24193, "tid": 2304, "kind": "jni_fn",
  "target": "NewStringUTF", "method": "NewStringUTF", "lib": null,
  "args": [ {"type":"JNIEnv*","ptr":"0x..."},
            {"type":"char*","value":"1337","ptr":"0x..."} ],
  "ret": { "type":"jstring", "ptr":"0x..." },
  "backtrace": [ "libcallme.so!...NewStringUTF+0x28",
                 "libcallme.so!Java_..._getPin+0xe4" ] }
```
Outros tipos: `register_natives` (mapa de registro), `ready`, `error`.

---

## Arquitetura

```
CLI ─► Objective(targets, highlight)
        │
        ▼
   Generator (Protocol)          TemplateGenerator: repassa os alvos
        │                        (LocalLLMGenerator depois: descobre alvos)
        ▼
     HookSpec ──► Runner ──► agente Frida (agent/index.js -> compilado)
        │          │            ├─ java_method      (Java.use, via bridge)
        │          │            ├─ native_export    (Interceptor em lib!symbol)
        │          │            ├─ register_natives (hook RegisterNatives + auto-hook)
        │          │            └─ jni_fn           (slot da tabela do JNIEnv)
        │          │
        │          ├─ run()        buffered  ─► Classifier/Repair ─► loop
        │          └─ run_stream() ao vivo   ─► render_event por hit
        ▼
     Renderers: concise · json · trace · render_event
```

O agente pega o `JNIEnv` via `frida-java-bridge` (`Java.vm.getEnv()`), dentro de
`Java.perform` — o bridge anexa a thread do Frida à VM com segurança. Por isso
ele é compilado com `frida-compile` (que empacota o bridge) em vez de injetado
como string crua.

Arquivos:
- `agent/index.js` — **fonte** do agente Frida (bridge); compilada por `npm run build`.
- `jnitracer/agent.js` — agente compilado (gerado; **git-ignored**).
- `package.json` — scripts de build (`frida-compile`) e dep `frida-java-bridge`.
- `jnitracer/spec.py` — tipos: `Objective`, `HookTarget`, `HookSpec`, `RunResult`, `Outcome`.
- `jnitracer/generator.py` — `Generator` (Protocol) + `TemplateGenerator`.
- `jnitracer/runner.py` — `Runner` (`run` / `run_stream`) + triggers.
- `jnitracer/classifier.py` — `Classifier` + `Repair` (taxonomia FridaForge).
- `jnitracer/loop.py` — `RepairLoop`.
- `jnitracer/renderers.py` — `render_event` + concise/json/trace.
- `jnitracer/cli.py` — entrypoint.

Sucesso = **trace capturado sem crash**; o valor destacado (segredo) é um extra opcional.

---

## Limitações honestas

- **Params `float`/`double`** vão em registradores FP (v0–v7), não em `args[]` —
  saem marcados `(fp nao lido)`. O mapeamento por assinatura assume que não há FP
  args deslocando os registradores GP (vale para String/int/long).
- **`jni_fn` é firehose sem `-l`**: `NewStringUTF` dispara para toda string do
  processo. Use sempre `-l LIB` (o default o exige).
- **`RN_INDEX = 215`** é o índice padrão de `RegisterNatives`; com CheckJNI ativo
  a tabela pode diferir.
- **Retorno nativo não-decodificado** aparece como ponteiro; use `--decode-ret jstring`.
- O **loop de reparo** existe mas ainda não foi exercitado de verdade (alvos são
  explícitos e certos) — ganha sentido com a sonda de reflexão / LLM.

---

## Roadmap (Fase 1+)

- **Sonda de reflexão** — o `Generator` descobre alvos (métodos nativos, mapa de
  RegisterNatives) em runtime, sem dica; é o que faz o loop de reparo trabalhar.
- **`LocalLLMGenerator`** — hooks gerados/reparados por LLM local (sucessor da
  FridaForge). Interface já pronta; entra sem tocar no loop.
- **Mais tipos decodificados** (jstring args, jclass → nome), mais entradas em
  `JNI_FUNCS`, leitura de FP args.
- **Baseline full-table** (`jnitrace-ex`) só para comparação no paper (327 → 4).
- **Wrapper MCP** para uso agêntico.
