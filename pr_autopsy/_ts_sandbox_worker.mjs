// Zero-dependency isolated Node.js differential worker for TypeScript / JavaScript (v3.0).
// Works natively with .js/.mjs/.cjs and TypeScript (.ts/.mts) on Node >= 22.6 / Node 24 type-stripping.
// Features:
// - Protocol stdout isolation (hijacks console.* and process.stdout.write before loading target modules)
// - P0 Network Audit Wall (blocks fetch, WebSocket, net, tls, http, https, http2, dgram, dns)
// - Node 24 synchronous registerHooks({ resolve, load }) for extensionless imports, .js->.ts remapping,
//   tsconfig.json paths / package.json imports, ?raw / `with { type: "text" }` assets, and auditable
//   third-party Proxy stubs (throwing StubDependencyError only on runtime invocation)
// - Optional node:inspector V8 precise line coverage telemetry (`executed_lines`)

import fs from "node:fs";
import path from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { performance } from "node:perf_hooks";
import * as nodeModule from "node:module";
import inspector from "node:inspector";

const { createRequire, isBuiltin, registerHooks, syncBuiltinESMExports } = nodeModule;

// Capture raw protocol output channel BEFORE any user code or hijacking runs.
const _rawStdoutWrite = process.stdout.write.bind(process.stdout);

const _MAX_JSON_NODES = 2000;
const _MAX_STR_LEN = 1024;
const _MAX_CAPTURED_LOGS = 64;

const _TEXT_ASSET_EXTS = new Set([
  ".md",
  ".txt",
  ".sql",
  ".html",
  ".htm",
  ".css",
  ".svg",
  ".graphql",
  ".gql",
  ".xml",
  ".yaml",
  ".yml",
  ".toml",
  ".csv",
]);

const _JS_RESERVED_EXPORTS = new Set([
  "default",
  "break",
  "case",
  "catch",
  "class",
  "const",
  "continue",
  "debugger",
  "delete",
  "do",
  "else",
  "enum",
  "export",
  "extends",
  "false",
  "finally",
  "for",
  "function",
  "if",
  "import",
  "in",
  "instanceof",
  "new",
  "null",
  "return",
  "super",
  "switch",
  "this",
  "throw",
  "true",
  "try",
  "typeof",
  "var",
  "void",
  "while",
  "with",
  "yield",
  "let",
  "static",
  "await",
  "implements",
  "interface",
  "package",
  "private",
  "protected",
  "public",
]);

const _SENSITIVE_KEY_RE =
  /(?:^|_|-)(?:token|secret|password|passwd|pwd|api_?key|access_?key|private_?key|authorization|auth_?header|bearer|credential|cookie|session_?id|dsn)(?:$|_|-)/i;
const _SECRET_PATTERNS = [
  [/\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_\-]{16,}\b/g, "[REDACTED_SECRET]"],
  [/\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "[REDACTED_SECRET]"],
  [/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]"],
  [/\b(Bearer\s+)([A-Za-z0-9\-_=]{12,}(?:\.[A-Za-z0-9\-_=]+){0,2})\b/gi, "$1[REDACTED_TOKEN]"],
  [/\beyJ[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{6,}\b/g, "[REDACTED_JWT]"],
];

function redactSecretString(text) {
  if (typeof text !== "string" || !text) return text;
  let out = text;
  for (const [pat, repl] of _SECRET_PATTERNS) {
    out = out.replace(pat, repl);
  }
  return out;
}

class SandboxViolationError extends Error {
  constructor(msg) {
    super(msg);
    this.name = "SandboxViolationError";
  }
}

function isStubDependencyError(err) {
  return Boolean(err && (err.name === "StubDependencyError" || err.isStubDependencyError === true));
}

function installStdoutIsolation(capturedLogs) {
  const pushLog = (chunk) => {
    if (capturedLogs.length >= _MAX_CAPTURED_LOGS) return;
    const text = typeof chunk === "string" ? chunk : Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
    capturedLogs.push(text.slice(0, 512));
  };

  process.stdout.write = function interceptedStdoutWrite(chunk, encoding, cb) {
    pushLog(chunk);
    if (typeof encoding === "function") {
      encoding();
    } else if (typeof cb === "function") {
      cb();
    }
    return true;
  };

  const formatArgs = (...args) =>
    args
      .map((a) => {
        if (typeof a === "string") return a;
        try {
          return JSON.stringify(a);
        } catch {
          return String(a);
        }
      })
      .join(" ");

  for (const method of ["log", "info", "warn", "debug", "dir", "table", "trace", "error"]) {
    if (typeof console[method] === "function") {
      console[method] = (...args) => {
        pushLog(`[${method}] ${formatArgs(...args)}`);
      };
    }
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

  try {
    const cp = cjsRequire("node:child_process");
    for (const m of ["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork"]) {
      patchTarget(cp, m, `child_process.${m}()`);
    }
  } catch {
    // Optional
  }

  // Synchronize mutated CJS built-in exports into live ESM bindings (`import http from "node:http"`, `import { get } from "node:http"`).
  if (typeof syncBuiltinESMExports === "function") {
    syncBuiltinESMExports();
  }
}

// --- Safe filesystem & JSONC helpers for --permission sandbox ---

function safeIsFile(filePath) {
  try {
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function safeReadText(filePath) {
  try {
    return fs.readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
}

function isInsideRoot(targetPath, resolvedRoot) {
  const rel = path.relative(resolvedRoot, path.resolve(targetPath));
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function stripJsonComments(input) {
  let out = "";
  let inStr = false;
  let escaped = false;
  let i = 0;
  while (i < input.length) {
    const ch = input[i];
    const next = input[i + 1];
    if (inStr) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inStr = false;
      }
      i += 1;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < input.length && input[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i + 1 < input.length && !(input[i] === "*" && input[i + 1] === "/")) i += 1;
      i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  // Remove trailing commas before } or ]
  return out.replace(/,\s*([}\]])/g, "$1");
}

function parseTsConfigFile(configPath, resolvedRoot, depth = 0) {
  if (depth > 4 || !isInsideRoot(configPath, resolvedRoot)) return null;
  const raw = safeReadText(configPath);
  if (!raw) return null;
  let parsed;
  try {
    parsed = JSON.parse(stripJsonComments(raw));
  } catch {
    return null;
  }
  const configDir = path.dirname(configPath);
  let mergedBaseUrl = null;
  let mergedPaths = {};
  if (typeof parsed.extends === "string" && parsed.extends.startsWith(".")) {
    let extPath = path.resolve(configDir, parsed.extends);
    if (!safeIsFile(extPath) && safeIsFile(extPath + ".json")) extPath = extPath + ".json";
    const parentCfg = parseTsConfigFile(extPath, resolvedRoot, depth + 1);
    if (parentCfg) {
      mergedBaseUrl = parentCfg.baseUrlDir;
      mergedPaths = { ...parentCfg.paths };
    }
  }
  const co = parsed.compilerOptions || {};
  if (typeof co.baseUrl === "string") {
    mergedBaseUrl = path.resolve(configDir, co.baseUrl);
  }
  if (co.paths && typeof co.paths === "object") {
    for (const [pat, targets] of Object.entries(co.paths)) {
      if (Array.isArray(targets)) {
        mergedPaths[pat] = {
          targets: targets.filter((t) => typeof t === "string"),
          baseDir: mergedBaseUrl || configDir,
        };
      }
    }
  }
  return { configDir, baseUrlDir: mergedBaseUrl || configDir, paths: mergedPaths };
}

function resolveLocalFile(basePath) {
  if (safeIsFile(basePath)) return basePath;

  // TypeScript NodeNext / Bundler `.js` -> `.ts` remapping
  const extRemap = [
    [".js", [".ts", ".tsx", ".mts"]],
    [".jsx", [".tsx", ".ts"]],
    [".mjs", [".mts", ".ts"]],
    [".cjs", [".cts", ".ts"]],
  ];
  for (const [fromExt, toExts] of extRemap) {
    if (basePath.endsWith(fromExt)) {
      const stem = basePath.slice(0, -fromExt.length);
      for (const altExt of toExts) {
        const cand = stem + altExt;
        if (safeIsFile(cand)) return cand;
      }
    }
  }

  // Extensionless file probing
  for (const ext of [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".json"]) {
    const cand = basePath + ext;
    if (safeIsFile(cand)) return cand;
  }

  // Directory index probing
  for (const idx of ["index.ts", "index.tsx", "index.mts", "index.js", "index.mjs", "index.cjs"]) {
    const cand = path.join(basePath, idx);
    if (safeIsFile(cand)) return cand;
  }
  return null;
}

function scanNamedImportsFromSource(source, targetSpecifier) {
  const names = new Set();
  if (!source) return names;
  const escaped = targetSpecifier.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

  // Match ESM named imports & re-exports: `import { a, b as c, type Ignored } from "spec"`
  const namedRe = new RegExp(
    `(?:import|export)\\s+(?!type\\b)(?:[A-Za-z_$][A-Za-z0-9_$]*\\s*,\\s*)?\\{([^}]*)\\}\\s*from\\s*['"]${escaped}['"]`,
    "g"
  );
  let m;
  while ((m = namedRe.exec(source)) !== null) {
    for (const part of m[1].split(",")) {
      const tok = part.trim();
      if (!tok || /^type\s+/.test(tok)) continue;
      const orig = tok.split(/\s+as\s+/)[0].trim();
      if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(orig) && !_JS_RESERVED_EXPORTS.has(orig)) {
        names.add(orig);
      }
    }
  }

  // Match namespace imports: `import * as ns from "spec"` -> collect `ns.<prop>` accesses
  const nsRe = new RegExp(
    `import\\s+(?!type\\b)\\*\\s+as\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s+from\\s*['"]${escaped}['"]`,
    "g"
  );
  while ((m = nsRe.exec(source)) !== null) {
    const alias = m[1];
    const propRe = new RegExp(`\\b${alias}\\.([A-Za-z_$][A-Za-z0-9_$]*)\\b`, "g");
    let pm;
    while ((pm = propRe.exec(source)) !== null) {
      if (!_JS_RESERVED_EXPORTS.has(pm[1])) names.add(pm[1]);
    }
  }
  return names;
}

function buildStubProxyFactoryCode() {
  return `
class StubDependencyError extends Error {
  constructor(stubPath, action) {
    super("Stubbed dependency invoked: " + stubPath + (action || ""));
    this.name = "StubDependencyError";
    this.isStubDependencyError = true;
    this.stubPath = stubPath;
  }
}
const __mkStub = (stubPath) => {
  const fn = function stubCallable() {
    throw new StubDependencyError(stubPath, "()");
  };
  return new Proxy(fn, {
    apply() {
      throw new StubDependencyError(stubPath, "()");
    },
    construct() {
      throw new StubDependencyError(stubPath, " (new)");
    },
    get(target, prop) {
      if (
        prop === Symbol.toPrimitive ||
        prop === Symbol.toStringTag ||
        prop === Symbol.iterator ||
        prop === Symbol.asyncIterator ||
        prop === "then" ||
        prop === "__esModule" ||
        prop === "$$typeof" ||
        prop === "toJSON"
      ) {
        return undefined;
      }
      if (prop === "prototype") return target.prototype;
      return __mkStub(stubPath + "." + String(prop));
    },
  });
};
`;
}

function installModuleResolverHooks(rootDir, { stubNamedExports = {}, allowStubDependencies = true, stubbedSpecifiers }) {
  if (typeof registerHooks !== "function") return;
  const resolvedRoot = path.resolve(rootDir);
  const tsConfigCache = new Map();
  const pkgImportsCache = new Map();
  const fileSourceCache = new Map();

  function getCachedSource(filePath) {
    if (fileSourceCache.has(filePath)) return fileSourceCache.get(filePath);
    const txt = safeReadText(filePath);
    fileSourceCache.set(filePath, txt);
    return txt;
  }

  function findTsConfig(startDir) {
    let dir = path.resolve(startDir);
    const visited = [];
    while (isInsideRoot(dir, resolvedRoot)) {
      if (tsConfigCache.has(dir)) {
        const hit = tsConfigCache.get(dir);
        for (const v of visited) tsConfigCache.set(v, hit);
        return hit;
      }
      visited.push(dir);
      const cand = path.join(dir, "tsconfig.json");
      if (safeIsFile(cand)) {
        const parsed = parseTsConfigFile(cand, resolvedRoot);
        for (const v of visited) tsConfigCache.set(v, parsed);
        return parsed;
      }
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
    for (const v of visited) tsConfigCache.set(v, null);
    return null;
  }

  function findPkgImports(startDir) {
    let dir = path.resolve(startDir);
    const visited = [];
    while (isInsideRoot(dir, resolvedRoot)) {
      if (pkgImportsCache.has(dir)) {
        const hit = pkgImportsCache.get(dir);
        for (const v of visited) pkgImportsCache.set(v, hit);
        return hit;
      }
      visited.push(dir);
      const cand = path.join(dir, "package.json");
      if (safeIsFile(cand)) {
        let result = null;
        const raw = safeReadText(cand);
        if (raw) {
          try {
            const pkg = JSON.parse(raw);
            if (pkg && pkg.imports && typeof pkg.imports === "object") {
              result = { pkgDir: dir, imports: pkg.imports };
            }
          } catch {
            result = null;
          }
        }
        for (const v of visited) pkgImportsCache.set(v, result);
        return result;
      }
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
    for (const v of visited) pkgImportsCache.set(v, null);
    return null;
  }

  function resolveAliasPath(specifier, parentDir) {
    // 1. package.json `#` imports
    if (specifier.startsWith("#")) {
      const pkgInfo = findPkgImports(parentDir);
      if (pkgInfo) {
        for (const [pat, targetVal] of Object.entries(pkgInfo.imports)) {
          const targetStr = typeof targetVal === "string" ? targetVal : targetVal?.default || targetVal?.import;
          if (typeof targetStr !== "string") continue;
          if (pat === specifier) {
            const hit = resolveLocalFile(path.resolve(pkgInfo.pkgDir, targetStr));
            if (hit) return hit;
          } else if (pat.includes("*")) {
            const [pre, suf] = pat.split("*", 2);
            if (specifier.startsWith(pre) && specifier.endsWith(suf)) {
              const star = specifier.slice(pre.length, specifier.length - suf.length);
              const mapped = targetStr.replace("*", star);
              const hit = resolveLocalFile(path.resolve(pkgInfo.pkgDir, mapped));
              if (hit) return hit;
            }
          }
        }
      }
    }

    // 2. tsconfig.json `paths` & `baseUrl`
    const cfg = findTsConfig(parentDir);
    if (!cfg) return null;
    for (const [pat, entry] of Object.entries(cfg.paths || {})) {
      if (pat === specifier) {
        for (const t of entry.targets) {
          const hit = resolveLocalFile(path.resolve(entry.baseDir, t));
          if (hit) return hit;
        }
      } else if (pat.includes("*")) {
        const [pre, suf] = pat.split("*", 2);
        if (specifier.startsWith(pre) && specifier.endsWith(suf)) {
          const star = specifier.slice(pre.length, specifier.length - suf.length);
          for (const t of entry.targets) {
            const mapped = t.replace("*", star);
            const hit = resolveLocalFile(path.resolve(entry.baseDir, mapped));
            if (hit) return hit;
          }
        }
      }
    }
    if (cfg.baseUrlDir && !specifier.startsWith(".")) {
      const hit = resolveLocalFile(path.resolve(cfg.baseUrlDir, specifier));
      if (hit && isInsideRoot(hit, resolvedRoot)) return hit;
    }
    return null;
  }

  function isTextAssetRequest(specifier, resolvedPath, context) {
    if (specifier.endsWith("?raw")) return true;
    if (context?.importAttributes?.type === "text") return true;
    if (resolvedPath) {
      const ext = path.extname(resolvedPath).toLowerCase();
      if (_TEXT_ASSET_EXTS.has(ext)) return true;
    }
    return false;
  }

  registerHooks({
    resolve(specifier, context, nextResolve) {
      // Never intercept or stub Node.js built-ins (preserves P0 network/fs security wall 100%)
      if (specifier.startsWith("node:") || isBuiltin(specifier)) {
        return nextResolve(specifier, context);
      }
      if (
        specifier.startsWith("asset-text://") ||
        specifier.startsWith("asset-json://") ||
        specifier.startsWith("stub-json://") ||
        specifier.startsWith("stub-esm://") ||
        specifier.startsWith("stub-cjs://")
      ) {
        return { url: specifier, shortCircuit: true };
      }

      const parentPath =
        context.parentURL && context.parentURL.startsWith("file:")
          ? fileURLToPath(context.parentURL)
          : path.join(resolvedRoot, "__entry__.mjs");
      const parentDir = path.dirname(parentPath);

      const isRawQuery = specifier.endsWith("?raw");
      const cleanSpec = isRawQuery ? specifier.slice(0, -4) : specifier;
      const isRelative = cleanSpec.startsWith("./") || cleanSpec.startsWith("../");

      // 1. Relative local imports (extensionless, .js->.ts, text assets, .json assets — strictly inside resolvedRoot!)
      if (isRelative) {
        const absBase = path.resolve(parentDir, cleanSpec);
        if (!isInsideRoot(absBase, resolvedRoot)) {
          throw new SandboxViolationError(`Blocked path traversal outside sandbox root: ${specifier}`);
        }
        if (isRawQuery || context.importAttributes?.type === "text") {
          const hit = safeIsFile(absBase) ? absBase : resolveLocalFile(absBase);
          if (hit && isInsideRoot(hit, resolvedRoot)) {
            return { url: `asset-text://${encodeURIComponent(hit)}`, shortCircuit: true, format: "module" };
          }
        }
        const hit = resolveLocalFile(absBase);
        if (hit) {
          if (!isInsideRoot(hit, resolvedRoot)) {
            throw new SandboxViolationError(`Blocked path traversal outside sandbox root: ${specifier}`);
          }
          if (isTextAssetRequest(specifier, hit, context)) {
            return { url: `asset-text://${encodeURIComponent(hit)}`, shortCircuit: true, format: "module" };
          }
          if (path.extname(hit).toLowerCase() === ".json") {
            return { url: `asset-json://${encodeURIComponent(hit)}`, shortCircuit: true, format: "module" };
          }
          return { url: pathToFileURL(hit).href, shortCircuit: true };
        }
        // Clean auditable degradation for missing/oversized in-sandbox relative .json asset
        if (allowStubDependencies && cleanSpec.toLowerCase().endsWith(".json")) {
          stubbedSpecifiers.add(cleanSpec);
          return { url: `stub-json://${encodeURIComponent(cleanSpec)}`, shortCircuit: true, format: "module" };
        }
        // Let native resolution emit accurate module-not-found error for missing local relative files
        return nextResolve(specifier, context);
      }

      // 2. tsconfig paths / package.json imports aliases (strictly confined inside resolvedRoot!)
      const aliasHit = resolveAliasPath(cleanSpec, parentDir);
      if (aliasHit) {
        if (!isInsideRoot(aliasHit, resolvedRoot)) {
          throw new SandboxViolationError(`Blocked alias traversal outside sandbox root: ${specifier}`);
        }
        if (isTextAssetRequest(specifier, aliasHit, context)) {
          return { url: `asset-text://${encodeURIComponent(aliasHit)}`, shortCircuit: true, format: "module" };
        }
        if (path.extname(aliasHit).toLowerCase() === ".json") {
          return { url: `asset-json://${encodeURIComponent(aliasHit)}`, shortCircuit: true, format: "module" };
        }
        return { url: pathToFileURL(aliasHit).href, shortCircuit: true };
      }

      // 3. Try native resolution (e.g., repo node_modules if permitted)
      try {
        return nextResolve(specifier, context);
      } catch (nativeErr) {
        const isBareOrVirtual =
          !cleanSpec.startsWith("/") &&
          !cleanSpec.startsWith("file:") &&
          !cleanSpec.startsWith("data:") &&
          !/^[A-Za-z]:[\\/]/.test(cleanSpec);

        if (!allowStubDependencies || !isBareOrVirtual) {
          throw nativeErr;
        }

        // 4. Auditable missing third-party dependency stub
        stubbedSpecifiers.add(cleanSpec);
        const isCjs = Array.isArray(context.conditions) && context.conditions.includes("require");
        if (isCjs) {
          return {
            url: `stub-cjs://${encodeURIComponent(cleanSpec)}`,
            shortCircuit: true,
            format: "commonjs",
          };
        }

        const mergedNames = new Set();
        const preExtracted = stubNamedExports[cleanSpec] || stubNamedExports[specifier];
        if (Array.isArray(preExtracted)) {
          for (const n of preExtracted) {
            if (typeof n === "string" && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(n) && !_JS_RESERVED_EXPORTS.has(n)) {
              mergedNames.add(n);
            }
          }
        }
        if (parentPath && safeIsFile(parentPath)) {
          const parentSrc = getCachedSource(parentPath);
          for (const n of scanNamedImportsFromSource(parentSrc, specifier)) {
            mergedNames.add(n);
          }
          if (cleanSpec !== specifier) {
            for (const n of scanNamedImportsFromSource(parentSrc, cleanSpec)) {
              mergedNames.add(n);
            }
          }
        }
        const sortedNames = [...mergedNames].sort();
        return {
          url: `stub-esm://${encodeURIComponent(cleanSpec)}?names=${encodeURIComponent(sortedNames.join(","))}`,
          shortCircuit: true,
          format: "module",
        };
      }
    },

    load(url, context, nextLoad) {
      if (url.startsWith("asset-text://")) {
        const filePath = decodeURIComponent(url.slice("asset-text://".length));
        if (!isInsideRoot(filePath, resolvedRoot)) {
          throw new SandboxViolationError(`Blocked asset load outside sandbox root: ${filePath}`);
        }
        const text = fs.readFileSync(filePath, "utf8");
        return {
          format: "module",
          source: `export default ${JSON.stringify(text)};`,
          shortCircuit: true,
        };
      }
      if (url.startsWith("asset-json://")) {
        const filePath = decodeURIComponent(url.slice("asset-json://".length));
        if (!isInsideRoot(filePath, resolvedRoot)) {
          throw new SandboxViolationError(`Blocked JSON asset load outside sandbox root: ${filePath}`);
        }
        const rawText = fs.readFileSync(filePath, "utf8");
        const parsed = JSON.parse(rawText);
        return {
          format: "module",
          source: `export default ${JSON.stringify(parsed)};`,
          shortCircuit: true,
        };
      }
      if (url.startsWith("stub-json://")) {
        return {
          format: "module",
          source: "export default {};\n",
          shortCircuit: true,
        };
      }
      if (url.startsWith("stub-cjs://")) {
        const spec = decodeURIComponent(url.slice("stub-cjs://".length));
        const source = `${buildStubProxyFactoryCode()}\nmodule.exports = __mkStub(${JSON.stringify(spec)});\n`;
        return {
          format: "commonjs",
          source,
          shortCircuit: true,
        };
      }
      if (url.startsWith("stub-esm://")) {
        const rawRest = url.slice("stub-esm://".length);
        const qIdx = rawRest.indexOf("?");
        const spec = decodeURIComponent(qIdx >= 0 ? rawRest.slice(0, qIdx) : rawRest);
        const query = qIdx >= 0 ? rawRest.slice(qIdx + 1) : "";
        const params = new URLSearchParams(query);
        const namesRaw = params.get("names") || "";
        const names = namesRaw
          .split(",")
          .map((s) => s.trim())
          .filter((s) => /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(s) && !_JS_RESERVED_EXPORTS.has(s));
        const namedExportsCode = names
          .map((n) => `export const ${n} = __mkStub(${JSON.stringify(`${spec}.${n}`)});`)
          .join("\n");
        const source = `${buildStubProxyFactoryCode()}\n${namedExportsCode}\nexport default __mkStub(${JSON.stringify(spec)});\n`;
        return {
          format: "module",
          source,
          shortCircuit: true,
        };
      }
      return nextLoad(url, context);
    },
  });
}

// --- Node.js built-in node:inspector precise line coverage tracker ---

function buildLineStarts(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

class InspectorCoverageTracker {
  constructor() {
    this.session = null;
    this.enabled = false;
    this.fileMetaCache = new Map();
  }

  async start() {
    try {
      const session = new inspector.Session();
      session.connect();
      this.session = session;
      await this._post("Profiler.enable");
      await this._post("Profiler.startPreciseCoverage", { callCount: true, detailed: true });
      this.enabled = true;
    } catch {
      // Gracefully degrades when --permission blocks inspector (without --allow-inspector)
      this.stop();
    }
  }

  _post(method, params = {}) {
    return new Promise((resolve, reject) => {
      if (!this.session) return reject(new Error("No inspector session"));
      this.session.post(method, params, (err, res) => (err ? reject(err) : resolve(res)));
    });
  }

  async reset() {
    if (!this.enabled) return;
    try {
      await this._post("Profiler.takePreciseCoverage");
    } catch {
      // Ignore transient inspector errors
    }
  }

  _getFileMeta(fullPath) {
    if (this.fileMetaCache.has(fullPath)) return this.fileMetaCache.get(fullPath);
    const src = safeReadText(fullPath);
    if (src === null) {
      this.fileMetaCache.set(fullPath, null);
      return null;
    }
    const resolved = path.resolve(fullPath);
    const meta = {
      src,
      lineStarts: buildLineStarts(src),
      urlLower: pathToFileURL(resolved).href.toLowerCase(),
      pathLower: resolved.toLowerCase(),
      posixPathLower: resolved.replace(/\\/g, "/").toLowerCase(),
    };
    this.fileMetaCache.set(fullPath, meta);
    return meta;
  }

  _scriptMatchesFile(scriptUrl, meta) {
    if (!scriptUrl) return false;
    const low = scriptUrl.toLowerCase();
    if (low === meta.urlLower || low === meta.pathLower || low.replace(/\\/g, "/") === meta.posixPathLower) {
      return true;
    }
    if (low.startsWith("file:")) {
      try {
        return path.resolve(fileURLToPath(scriptUrl)).toLowerCase() === meta.pathLower;
      } catch {
        return false;
      }
    }
    return false;
  }

  async collectLines(fullPath) {
    if (!this.enabled) return [];
    const meta = this._getFileMeta(fullPath);
    if (!meta) return [];
    let cov;
    try {
      cov = await this._post("Profiler.takePreciseCoverage");
    } catch {
      return [];
    }
    const { src, lineStarts } = meta;
    const executed = new Set();

    for (const script of cov?.result || []) {
      if (!this._scriptMatchesFile(script.url, meta)) continue;
      // CommonJS scripts in Node.js are wrapped with `(function (exports, require, module, __filename, __dirname) { ` (62 bytes on line 1)
      const isCjsRawPath = !script.url.startsWith("file:");
      const cjsOffsetBias = isCjsRawPath ? 62 : 0;
      for (const fn of script.functions || []) {
        const ranges = (fn.ranges || [])
          .slice()
          .sort((a, b) => a.startOffset - b.startOffset || b.endOffset - a.endOffset);
        if (!ranges.length || ranges[0].count === 0) continue;
        for (let lineIdx = 0; lineIdx < lineStarts.length; lineIdx++) {
          const lStart = lineStarts[lineIdx];
          const lEnd = lineIdx + 1 < lineStarts.length ? lineStarts[lineIdx + 1] - 1 : src.length;
          const lineText = src.slice(lStart, lEnd);
          const trimmed = lineText.trim();
          if (!trimmed || trimmed === "{" || trimmed === "}" || trimmed.startsWith("//") || trimmed.startsWith("/*")) {
            continue;
          }
          const probeOffset = lStart + lineText.indexOf(trimmed[0]) + cjsOffsetBias;
          let bestCount = 0;
          let bestSpan = Infinity;
          for (const r of ranges) {
            if (r.startOffset <= probeOffset && probeOffset < r.endOffset) {
              const span = r.endOffset - r.startOffset;
              if (span <= bestSpan) {
                bestSpan = span;
                bestCount = r.count;
              }
            }
          }
          if (bestCount > 0) executed.add(lineIdx + 1);
        }
      }
    }
    return [...executed].sort((a, b) => a - b);
  }

  stop() {
    this.enabled = false;
    if (this.session) {
      try {
        this.session.disconnect();
      } catch {
        // Ignore
      }
      this.session = null;
    }
  }
}

// --- Serialization & protocol helpers ---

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
  if (typeof val === "string") {
    const clean = redactSecretString(val);
    const truncated = clean.length > _MAX_STR_LEN ? clean.slice(0, _MAX_STR_LEN) + "...<truncated>" : clean;
    return JSON.stringify(truncated);
  }
  if (typeof val === "boolean") return String(val);
  try {
    const raw = JSON.stringify(val);
    if (typeof raw === "string") {
      const clean = redactSecretString(raw);
      return clean.length > _MAX_STR_LEN ? clean.slice(0, _MAX_STR_LEN) + "...<truncated>" : clean;
    }
    return redactSecretString(String(val));
  } catch {
    return redactSecretString(String(val)).slice(0, _MAX_STR_LEN);
  }
}

function safeJson(val, depth = 0, budget = { nodes: 0, truncated: false }) {
  if (budget.nodes >= _MAX_JSON_NODES) {
    budget.truncated = true;
    return "<truncated>";
  }
  budget.nodes += 1;
  if (depth > 6) return redactSecretString(String(val)).slice(0, _MAX_STR_LEN);
  if (val === undefined) return { __js__: "undefined" };
  if (val === null || typeof val === "boolean") return val;
  if (typeof val === "string") {
    const clean = redactSecretString(val);
    if (clean.length > _MAX_STR_LEN) {
      budget.truncated = true;
      return clean.slice(0, _MAX_STR_LEN) + "...<truncated>";
    }
    return clean;
  }
  if (typeof val === "number") {
    if (Number.isNaN(val)) return { __float__: "NaN" };
    if (!Number.isFinite(val)) return { __float__: val > 0 ? "Inf" : "-Inf" };
    return val;
  }
  if (Array.isArray(val)) return val.map((v) => safeJson(v, depth + 1, budget));
  if (typeof val === "object") {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      if (budget.nodes >= _MAX_JSON_NODES) {
        budget.truncated = true;
        break;
      }
      out[String(k)] = _SENSITIVE_KEY_RE.test(String(k)) ? "<REDACTED>" : safeJson(v, depth + 1, budget);
    }
    return out;
  }
  return { __repr__: redactSecretString(String(val)).slice(0, _MAX_STR_LEN) };
}

function snapshotInstanceState(inst) {
  if (!inst || typeof inst !== "object") return null;
  const state = {};
  for (const [k, v] of Object.entries(inst)) {
    if (typeof v === "function") continue;
    state[k] = _SENSITIVE_KEY_RE.test(k) ? "<REDACTED>" : safeJson(v, 0, { nodes: 0, truncated: false });
  }
  return state;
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

function resolveTarget(mod, qualname, initArgs = []) {
  if (qualname.includes(".")) {
    const [clsName, methodName] = qualname.split(".", 2);
    const Cls =
      mod[clsName] ??
      mod.default?.[clsName] ??
      (typeof mod.default === "function" && (clsName === "default" || mod.default.name === clsName)
        ? mod.default
        : null);
    if (!Cls) throw new Error(`Exported class '${clsName}' not found`);
    if (typeof Cls[methodName] === "function") {
      return { fn: Cls[methodName].bind(Cls), instance: null };
    }
    const inst = Array.isArray(initArgs) && initArgs.length > 0 ? new Cls(...initArgs) : new Cls();
    const bound = typeof inst[methodName] === "function" ? inst[methodName].bind(inst) : null;
    if (!bound) throw new Error(`Method '${methodName}' not found on class '${clsName}'`);
    return { fn: bound, instance: inst };
  }
  if (qualname === "default" && typeof mod.default === "function") {
    return { fn: mod.default, instance: null };
  }
  const fn = mod[qualname] ?? (typeof mod.default === "function" ? mod.default : mod.default?.[qualname]);
  if (typeof fn !== "function") {
    throw new Error(`Exported callable '${qualname}' not found`);
  }
  return { fn, instance: null };
}

async function main() {
  const capturedLogs = [];
  const stubbedSpecifiers = new Set();
  const coverage = new InspectorCoverageTracker();

  try {
    const raw = await readStdin();
    if (!raw.trim()) return;
    const payload = JSON.parse(raw);
    const {
      root_dir,
      enable_audit_wall,
      stub_named_exports = {},
      allow_stub_dependencies = true,
      enable_coverage = true,
    } = payload;

    // 1. Isolate stdout/console BEFORE loading any target modules (prevents console.log JSON corruption)
    installStdoutIsolation(capturedLogs);

    // 2. Install P0 Network Audit Wall BEFORE loading any target modules
    if (enable_audit_wall) {
      installNetworkAuditWall();
    }

    // 3. Install Node 24 synchronous module resolver hooks (extensionless, .js->.ts, tsconfig paths, ?raw, stubs)
    installModuleResolverHooks(root_dir, {
      stubNamedExports: stub_named_exports,
      allowStubDependencies: allow_stub_dependencies,
      stubbedSpecifiers,
    });

    // 4. Enable node:inspector line coverage if permitted
    if (enable_coverage) {
      await coverage.start();
    }

    const rawTargets = Array.isArray(payload.targets)
      ? payload.targets
      : [
          {
            module_relpath: payload.module_relpath,
            qualname: payload.qualname,
            cases: payload.cases || [],
          },
        ];

    const moduleCache = new Map();
    const outcomes = {};

    for (const target of rawTargets) {
      const { module_relpath, qualname, cases = [] } = target;
      const fullPath = path.resolve(root_dir, module_relpath);
      let modEntry = moduleCache.get(module_relpath);
      if (!modEntry) {
        try {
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
        const isStub = isStubDependencyError(err);
        for (const c of cases) {
          outcomes[c.case_id] = {
            status: isSandbox ? "sandbox_blocked" : "worker_error",
            return_repr: null,
            return_type: null,
            return_json: null,
            exception_type: err?.name || "WorkerError",
            exception_message: String(err?.message || err),
            pre_args_repr: {},
            post_args_repr: {},
            pre_self_state: null,
            post_self_state: null,
            self_state_changed: false,
            executed_lines: [],
            stub_dependency_hit: isStub,
            stub_dependency_path: isStub ? err.stubPath || null : null,
            error_kind: isStub ? "stub_dependency_invoked" : isSandbox ? "sandbox_blocked" : "import_error",
            duration_ms: 0,
          };
        }
        continue;
      }

      for (const c of cases) {
        const initArgs = Array.isArray(c.init_args) ? decodeSentinel(structuredClone(c.init_args)) : [];
        let resolved;
        try {
          resolved = resolveTarget(modEntry.mod, qualname, initArgs);
        } catch (resolveErr) {
          const isStub = isStubDependencyError(resolveErr);
          const isSandbox = resolveErr instanceof SandboxViolationError || resolveErr?.code === "ERR_ACCESS_DENIED";
          outcomes[c.case_id] = {
            status: isSandbox ? "sandbox_blocked" : "worker_error",
            return_repr: null,
            return_type: null,
            return_json: null,
            exception_type: resolveErr?.name || "WorkerError",
            exception_message: String(resolveErr?.message || resolveErr),
            pre_args_repr: {},
            post_args_repr: {},
            pre_self_state: null,
            post_self_state: null,
            self_state_changed: false,
            executed_lines: [],
            stub_dependency_hit: isStub,
            stub_dependency_path: isStub ? resolveErr.stubPath || null : null,
            error_kind: isStub ? "stub_dependency_invoked" : "resolve_error",
            duration_ms: 0,
          };
          continue;
        }

        const { fn: targetFn, instance } = resolved;
        const callArgs = Array.isArray(c.args) ? decodeSentinel(structuredClone(c.args)) : [];
        const preArgsRepr = Object.fromEntries(callArgs.map((a, i) => [`arg${i}`, safeRepr(a)]));
        const preSelfState = snapshotInstanceState(instance);
        await coverage.reset();
        const t0 = performance.now();
        try {
          const res = await targetFn(...callArgs);
          const dt = performance.now() - t0;
          const execLines = await coverage.collectLines(fullPath);
          const postSelfState = snapshotInstanceState(instance);
          const selfChanged =
            preSelfState !== null && JSON.stringify(preSelfState) !== JSON.stringify(postSelfState);
          outcomes[c.case_id] = {
            status: "ok",
            return_repr: safeRepr(res),
            return_type: typeOfValue(res),
            return_json: safeJson(res),
            exception_type: null,
            exception_message: null,
            pre_args_repr: preArgsRepr,
            post_args_repr: Object.fromEntries(callArgs.map((a, i) => [`arg${i}`, safeRepr(a)])),
            pre_self_state: preSelfState,
            post_self_state: postSelfState,
            self_state_changed: selfChanged,
            executed_lines: execLines,
            stub_dependency_hit: false,
            stub_dependency_path: null,
            error_kind: null,
            duration_ms: Math.round(dt * 1000) / 1000,
          };
        } catch (err) {
          const dt = performance.now() - t0;
          const execLines = await coverage.collectLines(fullPath);
          const isSandbox = err instanceof SandboxViolationError || err?.code === "ERR_ACCESS_DENIED";
          const isStub = isStubDependencyError(err);
          outcomes[c.case_id] = {
            status: isSandbox ? "sandbox_blocked" : isStub ? "worker_error" : "exception",
            return_repr: null,
            return_type: null,
            return_json: null,
            exception_type: err?.name || "Error",
            exception_message: String(err?.message || err),
            pre_args_repr: preArgsRepr,
            post_args_repr: {},
            pre_self_state: preSelfState,
            post_self_state: snapshotInstanceState(instance),
            self_state_changed: false,
            executed_lines: execLines,
            stub_dependency_hit: isStub,
            stub_dependency_path: isStub ? err.stubPath || null : null,
            error_kind: isStub ? "stub_dependency_invoked" : isSandbox ? "sandbox_blocked" : null,
            duration_ms: Math.round(dt * 1000) / 1000,
          };
        }
      }
    }

    const covEnabled = coverage.enabled;
    coverage.stop();
    _rawStdoutWrite(
      JSON.stringify({
        ok: true,
        outcomes,
        stubbed_dependencies: [...stubbedSpecifiers].sort(),
        coverage_enabled: covEnabled,
      })
    );
  } catch (err) {
    coverage.stop();
    _rawStdoutWrite(
      JSON.stringify({
        ok: false,
        error: `${err?.name || "Error"}: ${err?.message || err}`,
      })
    );
    process.exitCode = 35;
  }
}

main();
