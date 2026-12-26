// Zero-dependency isolated Node.js differential worker for TypeScript / JavaScript.
// Works natively with .js/.mjs and TypeScript (.ts) on Node >= 22.6 / Node 24 type-stripping.

import { pathToFileURL } from "node:url";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { createRequire, syncBuiltinESMExports } from "node:module";

class SandboxViolationError extends Error {
  constructor(msg) {
    super(msg);
    this.name = "SandboxViolationError";
  }
}

function installNetworkAuditWall() {
  const deny = (apiName) => {
    return function blockedNetworkApi() {
      throw new SandboxViolationError(`Blocked network side-effect: ${apiName}`);
    };
  };
  const denyAsync = (apiName) => {
    return async function blockedAsyncNetworkApi() {
      throw new SandboxViolationError(`Blocked network side-effect: ${apiName}`);
    };
  };

  // Block Web Fetch / WebSocket globals
  globalThis.fetch = denyAsync("fetch()");
  if ("WebSocket" in globalThis) {
    globalThis.WebSocket = function BlockedWebSocket() {
      throw new SandboxViolationError("Blocked network side-effect: WebSocket()");
    };
  }

  const cjsRequire = createRequire(import.meta.url);

  const patchTarget = (obj, prop, apiName, isAsync = false) => {
    if (!obj || !(prop in obj)) return;
    try {
      obj[prop] = isAsync ? denyAsync(apiName) : deny(apiName);
    } catch {
      try {
        Object.defineProperty(obj, prop, {
          value: isAsync ? denyAsync(apiName) : deny(apiName),
          configurable: true,
          writable: true,
        });
      } catch {
        // Ignore non-configurable properties
      }
    }
  };

  const net = cjsRequire("node:net");
  patchTarget(net, "connect", "net.connect()");
  patchTarget(net, "createConnection", "net.createConnection()");
  patchTarget(net, "createServer", "net.createServer()");
  if (net.Socket?.prototype) {
    patchTarget(net.Socket.prototype, "connect", "net.Socket.connect()");
  }
  if (net.Server?.prototype) {
    patchTarget(net.Server.prototype, "listen", "net.Server.listen()");
  }

  const tls = cjsRequire("node:tls");
  patchTarget(tls, "connect", "tls.connect()");
  patchTarget(tls, "createServer", "tls.createServer()");
  if (tls.TLSSocket?.prototype) {
    patchTarget(tls.TLSSocket.prototype, "connect", "tls.TLSSocket.connect()");
  }

  const http = cjsRequire("node:http");
  patchTarget(http, "request", "http.request()");
  patchTarget(http, "get", "http.get()");
  patchTarget(http, "createServer", "http.createServer()");
  if (http.Agent?.prototype) {
    patchTarget(http.Agent.prototype, "createConnection", "http.Agent.createConnection()");
  }
  if (http.ClientRequest?.prototype) {
    patchTarget(http.ClientRequest.prototype, "end", "http.ClientRequest.end()");
    patchTarget(http.ClientRequest.prototype, "write", "http.ClientRequest.write()");
  }

  const https = cjsRequire("node:https");
  patchTarget(https, "request", "https.request()");
  patchTarget(https, "get", "https.get()");
  patchTarget(https, "createServer", "https.createServer()");
  if (https.Agent?.prototype) {
    patchTarget(https.Agent.prototype, "createConnection", "https.Agent.createConnection()");
  }

  try {
    const http2 = cjsRequire("node:http2");
    patchTarget(http2, "connect", "http2.connect()");
    patchTarget(http2, "createServer", "http2.createServer()");
    patchTarget(http2, "createSecureServer", "http2.createSecureServer()");
  } catch {
    // Optional built-in
  }

  const dgram = cjsRequire("node:dgram");
  patchTarget(dgram, "createSocket", "dgram.createSocket()");
  if (dgram.Socket?.prototype) {
    patchTarget(dgram.Socket.prototype, "bind", "dgram.Socket.bind()");
    patchTarget(dgram.Socket.prototype, "connect", "dgram.Socket.connect()");
    patchTarget(dgram.Socket.prototype, "send", "dgram.Socket.send()");
  }

  const dns = cjsRequire("node:dns");
  for (const m of [
    "lookup",
    "lookupService",
    "resolve",
    "resolve4",
    "resolve6",
    "resolveAny",
    "resolveCaa",
    "resolveCname",
    "resolveMx",
    "resolveNaptr",
    "resolveNs",
    "resolvePtr",
    "resolveSoa",
    "resolveSrv",
    "resolveTxt",
    "reverse",
  ]) {
    patchTarget(dns, m, `dns.${m}()`);
    if (dns.Resolver?.prototype) {
      patchTarget(dns.Resolver.prototype, m, `dns.Resolver.${m}()`);
    }
  }
  if (dns.promises) {
    for (const m of Object.keys(dns.promises)) {
      if (typeof dns.promises[m] === "function" && m !== "Resolver" && m !== "getServers") {
        patchTarget(dns.promises, m, `dns.promises.${m}()`, true);
      }
    }
  }
  try {
    const dnsPromises = cjsRequire("node:dns/promises");
    for (const m of Object.keys(dnsPromises)) {
      if (typeof dnsPromises[m] === "function" && m !== "Resolver" && m !== "getServers") {
        patchTarget(dnsPromises, m, `dns.promises.${m}()`, true);
      }
    }
  } catch {
    // Optional
  }

  // Synchronize mutated CJS built-in exports into live ESM bindings (`import http from "node:http"`, `import { get } from "node:http"`).
  if (typeof syncBuiltinESMExports === "function") {
    syncBuiltinESMExports();
  }
}

function readStdin() {
  return new Promise((resolve, reject) => {
    let data = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk) => {
      data += chunk;
    });
    process.stdin.on("end", () => resolve(data));
    process.stdin.on("error", reject);
  });
}

function safeRepr(val) {
  if (val === undefined) return "undefined";
  if (val === null) return "null";
  if (typeof val === "number") {
    if (Number.isNaN(val)) return "NaN";
    if (!Number.isFinite(val)) return val > 0 ? "Infinity" : "-Infinity";
    return String(val);
  }
  if (typeof val === "string") return JSON.stringify(val);
  if (typeof val === "boolean") return String(val);
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}

function safeJson(val, depth = 0) {
  if (depth > 6) return String(val);
  if (val === undefined) return { __js__: "undefined" };
  if (val === null || typeof val === "boolean" || typeof val === "string") return val;
  if (typeof val === "number") {
    if (Number.isNaN(val)) return { __float__: "NaN" };
    if (!Number.isFinite(val)) return { __float__: val > 0 ? "Inf" : "-Inf" };
    return val;
  }
  if (Array.isArray(val)) return val.map((v) => safeJson(v, depth + 1));
  if (typeof val === "object") {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      out[String(k)] = safeJson(v, depth + 1);
    }
    return out;
  }
  return { __repr__: String(val) };
}

function typeOfValue(val) {
  if (val === null) return "null";
  if (val === undefined) return "undefined";
  if (Array.isArray(val)) return "Array";
  return typeof val;
}

function decodeSentinel(val) {
  if (val && typeof val === "object" && !Array.isArray(val) && val.__js__ === "undefined") {
    return undefined;
  }
  if (Array.isArray(val)) return val.map(decodeSentinel);
  if (val && typeof val === "object") {
    const out = {};
    for (const [k, v] of Object.entries(val)) out[k] = decodeSentinel(v);
    return out;
  }
  return val;
}

async function main() {
  try {
    const raw = await readStdin();
    if (!raw.trim()) return;
    const payload = JSON.parse(raw);
    const { root_dir, enable_audit_wall } = payload;

    const rawTargets = Array.isArray(payload.targets)
      ? payload.targets
      : [
          {
            module_relpath: payload.module_relpath,
            qualname: payload.qualname,
            cases: payload.cases || [],
          },
        ];

    if (enable_audit_wall) {
      installNetworkAuditWall();
    }

    const moduleCache = new Map();
    const outcomes = {};

    for (const target of rawTargets) {
      const { module_relpath, qualname, cases = [] } = target;
      let modEntry = moduleCache.get(module_relpath);
      if (!modEntry) {
        try {
          const fullPath = path.resolve(root_dir, module_relpath);
          const modUrl = pathToFileURL(fullPath).href;
          const mod = await import(modUrl);
          modEntry = { ok: true, mod };
        } catch (err) {
          modEntry = { ok: false, err };
        }
        moduleCache.set(module_relpath, modEntry);
      }

      if (!modEntry.ok) {
        const err = modEntry.err;
        const isSandbox = err instanceof SandboxViolationError || err?.code === "ERR_ACCESS_DENIED";
        for (const c of cases) {
          outcomes[c.case_id] = {
            status: isSandbox ? "sandbox_blocked" : "worker_error",
            return_repr: null,
            return_type: null,
            return_json: null,
            exception_type: err?.name || "WorkerError",
            exception_message: String(err?.message || err),
            post_args_repr: {},
            duration_ms: 0,
          };
        }
        continue;
      }

      let targetFn = null;
      let resolveErr = null;
      try {
        const mod = modEntry.mod;
        if (qualname.includes(".")) {
          const [clsName, methodName] = qualname.split(".", 2);
          const Cls = mod[clsName] ?? mod.default?.[clsName];
          if (!Cls) throw new Error(`Exported class '${clsName}' not found`);
          const inst = new Cls();
          targetFn = inst[methodName]?.bind(inst);
        } else {
          targetFn = mod[qualname] ?? (typeof mod.default === "function" ? mod.default : mod.default?.[qualname]);
        }
        if (typeof targetFn !== "function") {
          throw new Error(`Exported callable '${qualname}' not found in ${module_relpath}`);
        }
      } catch (err) {
        resolveErr = err;
      }

      if (resolveErr) {
        for (const c of cases) {
          outcomes[c.case_id] = {
            status: "worker_error",
            return_repr: null,
            return_type: null,
            return_json: null,
            exception_type: resolveErr?.name || "WorkerError",
            exception_message: String(resolveErr?.message || resolveErr),
            post_args_repr: {},
            duration_ms: 0,
          };
        }
        continue;
      }

      for (const c of cases) {
        const callArgs = Array.isArray(c.args) ? decodeSentinel(structuredClone(c.args)) : [];
        const t0 = performance.now();
        try {
          const res = await targetFn(...callArgs);
          const dt = performance.now() - t0;
          outcomes[c.case_id] = {
            status: "ok",
            return_repr: safeRepr(res),
            return_type: typeOfValue(res),
            return_json: safeJson(res),
            exception_type: null,
            exception_message: null,
            post_args_repr: Object.fromEntries(callArgs.map((a, i) => [`arg${i}`, safeRepr(a)])),
            duration_ms: Math.round(dt * 1000) / 1000,
          };
        } catch (err) {
          const dt = performance.now() - t0;
          const isSandbox = err instanceof SandboxViolationError || err?.code === "ERR_ACCESS_DENIED";
          outcomes[c.case_id] = {
            status: isSandbox ? "sandbox_blocked" : "exception",
            return_repr: null,
            return_type: null,
            return_json: null,
            exception_type: err?.name || "Error",
            exception_message: String(err?.message || err),
            post_args_repr: {},
            duration_ms: Math.round(dt * 1000) / 1000,
          };
        }
      }
    }

    process.stdout.write(JSON.stringify({ ok: true, outcomes }));
  } catch (err) {
    process.stdout.write(
      JSON.stringify({
        ok: false,
        error: `${err?.name || "Error"}: ${err?.message || err}`,
      })
    );
    process.exitCode = 35;
  }
}

main();
