// Agente jnitracer (Frida 17) — usa frida-java-bridge (empacotado com frida-compile).
//
// O JNIEnv vem do bridge (Java.vm.getEnv()), que gerencia o attach da thread com
// seguranca — por isso robusto, diferente da aquisicao pura-nativa que crashava.
// O preco e o passo de build (npm run build -> jnitracer/agent.js).
//
// Kinds: java_method | native_export | register_natives | jni_fn
// Build: npm install && npm run build

import Java from 'frida-java-bridge';

var PS = Process.pointerSize;
var BT_DEPTH = 64;  // frames de backtrace; definido pelo driver via 'install'.

function symbolizeBt(rawBt) {
  return rawBt.slice(0, BT_DEPTH).map(DebugSymbol.fromAddress).map(function (s) { return '' + s; });
}

function targetId(t) {
  if (t.kind === 'java_method') return t.clazz + '.' + t.method;
  if (t.kind === 'native_export') return (t.lib || '') + '!' + t.symbol;
  if (t.kind === 'register_natives') return (t.clazz ? t.clazz + '.' : '') + t.method;
  return t.symbol || '?';
}

// Frida 16 (estatico) e 17 (Module instance).
function resolveExport(lib, symbol) {
  try {
    if (lib) {
      var mod = (typeof Process.findModuleByName === 'function') ? Process.findModuleByName(lib) : null;
      if (mod && typeof mod.findExportByName === 'function') return mod.findExportByName(symbol);
    } else if (typeof Module.findGlobalExportByName === 'function') {
      return Module.findGlobalExportByName(symbol);
    }
  } catch (e) { /* fallback */ }
  if (typeof Module.findExportByName === 'function') return Module.findExportByName(lib || null, symbol);
  return null;
}

// Tabela JNINativeInterface via bridge (seguro; chamado dentro de Java.perform).
function jniFnTable() {
  try { return Java.vm.getEnv().handle.readPointer(); } catch (e) { return null; }
}

function whenJavaReady(cb) {
  if (Java.available) { cb(); return; }
  setTimeout(function () { whenJavaReady(cb); }, 50);
}

// jstring -> texto (GetStringUTFChars=169, ReleaseStringUTFChars=170).
var _getUtf = null, _relUtf = null;
function jstringToText(env, jstr) {
  if (env === null || jstr.isNull()) return null;
  try {
    if (_getUtf === null) {
      var table = env.readPointer();
      _getUtf = new NativeFunction(table.add(169 * PS).readPointer(), 'pointer', ['pointer', 'pointer', 'pointer']);
      _relUtf = new NativeFunction(table.add(170 * PS).readPointer(), 'void', ['pointer', 'pointer', 'pointer']);
    }
    var chars = _getUtf(env, jstr, NULL);
    if (chars.isNull()) return null;
    var text = chars.readCString();
    _relUtf(env, jstr, chars);
    return text;
  } catch (e) { return null; }
}

function parseJniParams(sig) {
  if (!sig) return null;
  var a = sig.indexOf('('), b = sig.indexOf(')');
  if (a < 0 || b < 0) return null;
  var inner = sig.substring(a + 1, b);
  var out = [], i = 0;
  while (i < inner.length) {
    var c = inner[i];
    if (c === 'L') {
      var e = inner.indexOf(';', i);
      if (e < 0) break;
      out.push(inner.substring(i, e + 1)); i = e + 1;
    } else if (c === '[') {
      var j = i + 1;
      while (inner[j] === '[') j++;
      if (inner[j] === 'L') { var e2 = inner.indexOf(';', j); out.push(inner.substring(i, e2 + 1)); i = e2 + 1; }
      else { out.push(inner.substring(i, j + 1)); i = j + 1; }
    } else { out.push(c); i++; }
  }
  return out;
}

function readArgByType(args, idx, jtype) {
  var raw = args[idx];
  var d = { type: jtype };
  if (jtype === 'Ljava/lang/String;') {
    var text = jstringToText(args[0], raw);
    if (text !== null) d.value = text;
    d.ptr = raw.toString();
  } else if (jtype[0] === 'L' || jtype[0] === '[') {
    d.ptr = raw.toString();
  } else if (jtype === 'J') {
    d.value = raw.toString();
  } else if (jtype === 'F' || jtype === 'D') {
    d.note = 'fp nao lido'; d.ptr = raw.toString();
  } else {
    try { d.value = raw.toInt32(); } catch (e) { d.ptr = raw.toString(); }
  }
  return d;
}

// Anexa a um endereco nativo e emite 'hit'. `sig` (runtime do RegisterNatives)
// tem prioridade sobre t.signature.
function attachAt(addr, t, label, lib, sig) {
  var theSig = sig || t.signature || null;
  var fixedArgc = t.argc || 4;
  var decodeRet = t.decode_ret || null;
  Interceptor.attach(addr, {
    onEnter: function (args) {
      this._ts = Date.now();
      this._tid = Process.getCurrentThreadId();
      this._env = args[0];
      this._args = [];
      var params = parseJniParams(theSig);
      if (params !== null) {
        this._args.push({ type: 'JNIEnv*', ptr: args[0].toString() });
        this._args.push({ type: 'jobject', ptr: args[1].toString() });
        for (var k = 0; k < params.length; k++) this._args.push(readArgByType(args, 2 + k, params[k]));
      } else {
        for (var i = 0; i < fixedArgc; i++) this._args.push({ type: 'ptr', ptr: args[i].toString() });
      }
      this._bt = symbolizeBt(Thread.backtrace(this.context, Backtracer.ACCURATE));
    },
    onLeave: function (retval) {
      var ret = { type: 'ptr', ptr: retval.toString() };
      if (decodeRet === 'jstring') {
        var text = jstringToText(this._env, retval);
        if (text !== null) { ret.type = 'jstring'; ret.value = text; }
      }
      var ev = {
        type: 'hit', ts: this._ts, tid: this._tid, kind: t.kind,
        target: label, method: label, lib: lib || null,
        args: this._args, ret: ret, backtrace: this._bt
      };
      if (theSig) ev.signature = theSig;
      send(ev);
    }
  });
}

// native_export: a lib pode so carregar depois do resume -> poll com timeout.
function installNative(t) {
  var tries = 0, maxTries = 120;  // ~6s @ 50ms
  function attempt() {
    var addr = null;
    try { addr = resolveExport(t.lib, t.symbol); } catch (e) { addr = null; }
    if (addr !== null) {
      try {
        attachAt(addr, t, targetId(t), t.lib, null);
        send({ type: 'ready', kind: 'native_export', target: targetId(t), addr: addr.toString() });
      } catch (e) {
        send({ type: 'error', stage: 'hook', kind: 'native_export', target: targetId(t), message: '' + e });
      }
      return;
    }
    if (++tries >= maxTries) {
      send({ type: 'error', stage: 'hook', kind: 'native_export', target: targetId(t),
             message: 'export nao encontrado apos espera (lib nao carregou ou e RegisterNatives): ' + targetId(t) });
      return;
    }
    setTimeout(attempt, 50);
  }
  attempt();
}

// java_method: Java.use(classe)[metodo] (inclui metodos native). Precisa do bridge.
function installJava(t) {
  try {
    var C = Java.use(t.clazz);
    var overloads = C[t.method].overloads;
    overloads.forEach(function (ov) {
      ov.implementation = function () {
        var args = [];
        for (var i = 0; i < arguments.length; i++) args.push({ type: 'java', value: '' + arguments[i] });
        var ret = ov.apply(this, arguments);
        send({
          type: 'hit', ts: Date.now(), tid: Process.getCurrentThreadId(),
          kind: 'java_method', target: targetId(t), method: t.method, lib: null,
          args: args, ret: { type: 'java', value: (ret === null ? null : '' + ret) }, backtrace: []
        });
        return ret;
      };
    });
    send({ type: 'ready', kind: 'java_method', target: targetId(t), overloads: overloads.length });
  } catch (e) {
    send({ type: 'error', stage: 'hook', kind: 'java_method', target: targetId(t), message: '' + e });
  }
}

// RegisterNatives (indice 215 na JNINativeInterface).
var RN_INDEX = 215;
function hookRegisterNatives(byName) {
  try {
    var fnTable = jniFnTable();
    if (fnTable === null) { send({ type: 'error', stage: 'hook', kind: 'register_natives', target: 'RegisterNatives', message: 'JNINativeInterface indisponivel' }); return; }
    var rnAddr = fnTable.add(RN_INDEX * PS).readPointer();
    Interceptor.attach(rnAddr, {
      onEnter: function (args) {
        var methods = args[2];
        var count = args[3].toInt32();
        var stride = PS * 3;  // JNINativeMethod = {name, sig, fnPtr}
        for (var i = 0; i < count; i++) {
          var entry = methods.add(i * stride);
          var name = entry.readPointer().readCString();
          var sig = entry.add(PS).readPointer().readCString();
          var fnPtr = entry.add(PS * 2).readPointer();
          send({ type: 'register_natives', ts: Date.now(), tid: Process.getCurrentThreadId(),
                 name: name, signature: sig, fnPtr: fnPtr.toString() });
          var t = byName[name];
          if (t) {
            attachAt(fnPtr, t, targetId(t), null, sig);
            send({ type: 'ready', kind: 'register_natives', target: targetId(t), fnPtr: fnPtr.toString() });
          }
        }
      }
    });
    send({ type: 'ready', kind: 'register_natives', target: 'RegisterNatives@' + RN_INDEX });
  } catch (e) {
    send({ type: 'error', stage: 'hook', kind: 'register_natives', target: 'RegisterNatives', message: '' + e });
  }
}

// API JNI por slot da tabela do JNIEnv.
var JNI_FUNCS = {
  'FindClass':         { index: 6,   args: ['env', 'cstr'], ret: 'jclass' },
  'GetMethodID':       { index: 33,  args: ['env', 'jclass', 'cstr', 'cstr'], ret: 'ptr' },
  'GetStaticMethodID': { index: 113, args: ['env', 'jclass', 'cstr', 'cstr'], ret: 'ptr' },
  'NewStringUTF':      { index: 167, args: ['env', 'cstr'], ret: 'jstring' },
  'GetStringUTFChars': { index: 169, args: ['env', 'jstring', 'ptr'], ret: 'cstr' }
};

function decodeJniArg(raw, kind) {
  if (kind === 'env') return { type: 'JNIEnv*', ptr: raw.toString() };
  if (kind === 'cstr') {
    var d = { type: 'char*', ptr: raw.toString() };
    try { if (!raw.isNull()) { var s = raw.readCString(); if (s !== null) d.value = s; } } catch (e) {}
    return d;
  }
  return { type: kind, ptr: raw.toString() };
}

function hookJniFn(t) {
  try {
    var desc = JNI_FUNCS[t.symbol];
    if (!desc) {
      send({ type: 'error', stage: 'hook', kind: 'jni_fn', target: t.symbol,
             message: 'funcao JNI nao mapeada: ' + t.symbol + ' (adicione em JNI_FUNCS)' });
      return;
    }
    var fnTable = jniFnTable();
    if (fnTable === null) { send({ type: 'error', stage: 'hook', kind: 'jni_fn', target: t.symbol, message: 'JNINativeInterface indisponivel' }); return; }
    var addr = fnTable.add(desc.index * PS).readPointer();
    var argspec = desc.args;

    var libRange = null;
    function ensureRange() {
      if (libRange || !t.from_lib) return;
      var m = Process.findModuleByName(t.from_lib);
      if (m) libRange = { base: m.base, end: m.base.add(m.size) };
    }

    Interceptor.attach(addr, {
      onEnter: function (args) {
        var rawBt = Thread.backtrace(this.context, Backtracer.ACCURATE);
        this._emit = true;
        if (t.from_lib) {
          ensureRange();
          this._emit = (libRange !== null) && rawBt.some(function (a) {
            return a.compare(libRange.base) >= 0 && a.compare(libRange.end) < 0;
          });
        }
        if (!this._emit) return;
        this._ts = Date.now();
        this._tid = Process.getCurrentThreadId();
        this._args = [];
        for (var i = 0; i < argspec.length; i++) this._args.push(decodeJniArg(args[i], argspec[i]));
        this._bt = symbolizeBt(rawBt);
      },
      onLeave: function (retval) {
        if (!this._emit) return;
        send({ type: 'hit', ts: this._ts, tid: this._tid, kind: 'jni_fn',
               target: t.symbol, method: t.symbol, lib: null,
               args: this._args, ret: { type: desc.ret || 'ptr', ptr: retval.toString() },
               backtrace: this._bt });
      }
    });
    send({ type: 'ready', kind: 'jni_fn', target: t.symbol, index: desc.index, filter: t.from_lib || null });
  } catch (e) {
    send({ type: 'error', stage: 'hook', kind: 'jni_fn', target: t.symbol, message: '' + e });
  }
}

function installHooks(targets) {
  var java = targets.filter(function (t) { return t.kind === 'java_method'; });
  var native = targets.filter(function (t) { return t.kind === 'native_export'; });
  var rn = targets.filter(function (t) { return t.kind === 'register_natives'; });
  var jni = targets.filter(function (t) { return t.kind === 'jni_fn'; });

  native.forEach(installNative);

  // java_method / register_natives / jni_fn precisam da VM Java. Java.perform
  // anexa a thread com seguranca (via bridge) — este e o ponto que a versao
  // pura-nativa nao conseguia fazer sem crashar.
  if (java.length || rn.length || jni.length) {
    whenJavaReady(function () {
      Java.perform(function () {
        java.forEach(installJava);
        jni.forEach(hookJniFn);
        if (rn.length) {
          var byName = {};
          rn.forEach(function (t) { byName[t.method] = t; });
          hookRegisterNatives(byName);
        }
      });
    });
  }
}

recv('install', function (msg) {
  if (typeof msg.depth === 'number' && msg.depth >= 0) BT_DEPTH = msg.depth;
  installHooks(msg.targets || []);
});

// ----- Fase 1: sonda de reflexao -------------------------------------------
// Descobre metodos native do(s) pacote(s) do app em runtime, sem dica manual:
// enumera classes carregadas, filtra por prefixo e reporta os metodos native
// (via reflexao Java). O driver transforma cada um em alvo java_method.

function jniType(cls) {
  var n = '' + cls.getName();
  var prim = { boolean: 'Z', byte: 'B', char: 'C', short: 'S',
               int: 'I', long: 'J', float: 'F', double: 'D', void: 'V' };
  if (prim[n]) return prim[n];
  if (n.charAt(0) === '[') return n.replace(/\./g, '/');   // arrays: [I, [Ljava.lang.String;
  return 'L' + n.replace(/\./g, '/') + ';';
}

function buildSig(method) {
  try {
    var params = method.getParameterTypes();
    var parts = '';
    for (var i = 0; i < params.length; i++) parts += jniType(params[i]);
    return '(' + parts + ')' + jniType(method.getReturnType());
  } catch (e) { return null; }
}

function runProbe(packages) {
  var prefixes = packages || [];
  function matches(n) {
    for (var i = 0; i < prefixes.length; i++) {
      if (n.indexOf(prefixes[i]) === 0) return true;
    }
    return false;
  }
  whenJavaReady(function () {
    Java.perform(function () {
      var Modifier = Java.use('java.lang.reflect.Modifier');
      var names = [];
      Java.enumerateLoadedClasses({
        onMatch: function (n) { if (matches(n)) names.push(n); },
        onComplete: function () {
          var found = 0;
          names.forEach(function (name) {
            try {
              var klass = Java.use(name);
              var methods = klass.class.getDeclaredMethods();
              for (var i = 0; i < methods.length; i++) {
                var m = methods[i];
                if (Modifier.isNative(m.getModifiers())) {
                  send({ type: 'discovered', clazz: name,
                         method: '' + m.getName(), signature: buildSig(m) });
                  found++;
                }
              }
            } catch (e) { /* classe nao inspecionavel */ }
          });
          send({ type: 'probe_done', classes: names.length, natives: found });
        }
      });
    });
  });
}

recv('probe', function (msg) {
  runProbe(msg.packages || []);
});
