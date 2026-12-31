/*
 * CanaryBox user-space Node.js telemetry hook.
 *
 * Injected via NODE_OPTIONS=--require into every detonated install/import.
 * Wraps the fs read APIs, child_process execution, net sockets, http/https
 * requests, and dns resolution, appending one JSONL record per event to
 * $CANARYBOX_HOOK_LOG.  It never alters return values and never throws:
 * a telemetry failure must never break a legitimate install.
 */
(function () {
  "use strict";

  const logPath = process.env.CANARYBOX_HOOK_LOG;
  if (!logPath) {
    return;
  }

  const fs = require("fs");

  function record(op, target) {
    try {
      if (target === undefined || target === null) return;
      const rec = JSON.stringify({
        ts: new Date().toISOString(),
        op: op,
        target: String(target),
      });
      fs.appendFileSync(logPath, rec + "\n");
    } catch (_err) {
      /* telemetry must never break the host program */
    }
  }

  function targetOf(value) {
    try {
      if (value === undefined || value === null) return undefined;
      if (typeof value === "string") return value;
      if (typeof value === "number") return "fd:" + value;
      if (typeof value === "object") {
        if (typeof value.href === "string") return value.href;
        // net.connect({ host, port }) and http.request({ host: "h:443" })
        // never set hostname — read host, not just hostname.
        const hostValue =
          (typeof value.hostname === "string" && value.hostname) ||
          (typeof value.host === "string" && value.host) ||
          undefined;
        if (hostValue) {
          const port =
            value.port && !hostValue.includes(":") ? ":" + value.port : "";
          const path = typeof value.path === "string" ? value.path : "";
          return hostValue + port + path;
        }
        if (typeof value.path === "string") return value.path;
        if (typeof value.pathname === "string") return value.pathname;
        if (value instanceof Buffer || Buffer.isBuffer(value)) return value.toString("utf8");
      }
      return String(value);
    } catch (_err) {
      return undefined;
    }
  }

  function wrapFsProperty(object, name, op) {
    const original = object[name];
    if (typeof original !== "function") return;
    object[name] = function () {
      record(op, targetOf(arguments[0]));
      return original.apply(this, arguments);
    };
  }

  wrapFsProperty(fs, "readFileSync", "fs.readFileSync");
  wrapFsProperty(fs, "readFile", "fs.readFile");
  wrapFsProperty(fs, "openSync", "fs.openSync");
  wrapFsProperty(fs, "open", "fs.open");

  try {
    const promises = fs.promises;
    wrapFsProperty(promises, "readFile", "fs.promises.readFile");
    wrapFsProperty(promises, "open", "fs.promises.open");
  } catch (_err) {
    /* fs.promises unavailable: keep running without it */
  }

  try {
    const cp = require("child_process");
    function commandLine(argv) {
      try {
        if (typeof argv === "string") return argv;
        if (Array.isArray(argv)) return argv.map((a) => (typeof a === "string" ? a : String(a))).join(" ");
        return String(argv);
      } catch (_err) {
        return undefined;
      }
    }
    function wrapCp(name, op, firstArgIsCommand) {
      const original = cp[name];
      if (typeof original !== "function") return;
      cp[name] = function (fileOrCommand) {
        if (firstArgIsCommand) {
          record(op, targetOf(fileOrCommand));
        } else {
          const args = arguments[1];
          const extra = Array.isArray(args) && args.length ? " " + args.join(" ") : "";
          record(op, targetOf(fileOrCommand) + extra);
        }
        return original.apply(this, arguments);
      };
    }
    wrapCp("exec", "child_process.exec", true);
    wrapCp("execSync", "child_process.execSync", true);
    wrapCp("spawn", "child_process.spawn", false);
    wrapCp("spawnSync", "child_process.spawnSync", false);
    wrapCp("execFile", "child_process.execFile", false);
    wrapCp("execFileSync", "child_process.execFileSync", false);
    wrapCp("fork", "child_process.fork", false);
  } catch (_err) {
    /* child_process unavailable: keep running without it */
  }

  try {
    const net = require("net");
    const originalConnect = net.Socket.prototype.connect;
    net.Socket.prototype.connect = function () {
      // Node's internal normalizeArgs passes a single ARRAY argument:
      //   [port, host] / [options, callback] / [path, callback]
      let a0 = arguments[0];
      let a1 = arguments[1];
      try {
        if (Array.isArray(a0)) {
          a1 = a0[1];
          a0 = a0[0];
        }
        if (a0 && typeof a0 === "object" && !Array.isArray(a0)) {
          record("net.connect", targetOf(a0));
        } else if (typeof a0 === "number" && typeof a1 === "string") {
          record("net.connect", a1 + ":" + a0);
        } else if (typeof a0 === "string") {
          record("net.connect", a0);
        } else if (typeof a0 === "number") {
          record("net.connect", "fd:" + a0);
        }
      } catch (_err) {
        /* ignore telemetry errors */
      }
      return originalConnect.apply(this, arguments);
    };
  } catch (_err) {
    /* net unavailable: keep running without it */
  }

  try {
    for (const moduleName of ["http", "https"]) {
      const mod = require(moduleName);
      function wrapRequest(name) {
        const original = mod[name];
        if (typeof original !== "function") return;
        mod[name] = function (urlOrOptions) {
          record(moduleName + "." + name, targetOf(urlOrOptions));
          return original.apply(this, arguments);
        };
      }
      wrapRequest("request");
      wrapRequest("get");
    }
  } catch (_err) {
    /* http(s) unavailable: keep running without it */
  }

  try {
    const dns = require("dns");
    function wrapLookup(owner, ownerName) {
      const original = owner.lookup;
      if (typeof original !== "function") return;
      owner.lookup = function (hostname) {
        try {
          const host =
            typeof hostname === "string"
              ? hostname
              : hostname && typeof hostname === "object" && typeof hostname.hostname === "string"
                ? hostname.hostname
                : String(hostname);
          record(ownerName + ".lookup", host);
        } catch (_err) {
          /* ignore telemetry errors */
        }
        return original.apply(this, arguments);
      };
    }
    wrapLookup(dns, "dns");
    if (dns.promises && typeof dns.promises.lookup === "function") {
      wrapLookup(dns.promises, "dns.promises");
    }
  } catch (_err) {
    /* dns unavailable: keep running without it */
  }
})();
