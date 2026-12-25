#!/usr/bin/env node
/**
 * Mimi (咪咪大王) v1.1.2-rc6 — Zero-dependency Node.js CLI launcher.
 * Forwards `scan`, `guard`, `self-check`, and `version` cleanly to ../mimi.py.
 */
"use strict";

const path = require("path");
const { spawnSync } = require("child_process");

function findPython() {
  const candidates = process.platform === "win32" ? ["py", "python3", "python"] : ["python3", "python"];
  for (const cmd of candidates) {
    const args = cmd === "py" ? ["-3", "--version"] : ["--version"];
    const r = spawnSync(cmd, args, { encoding: "utf8" });
    if (r.status === 0) {
      return { cmd, prefixArgs: cmd === "py" ? ["-3"] : [] };
    }
  }
  return null;
}

function main() {
  const py = findPython();
  if (!py) {
    console.error("Python 3.10+ is required to run Mimi (咪咪大王) static engine.");
    process.exit(1);
  }
  const scriptPath = path.join(__dirname, "..", "mimi.py");
  const forwardArgs = process.argv.slice(2);
  const pyArgs = [...py.prefixArgs, "-B", "-X", "utf8", scriptPath, ...(forwardArgs.length ? forwardArgs : ["--help"])];
  const res = spawnSync(py.cmd, pyArgs, { stdio: "inherit" });
  process.exit(res.status === null ? 1 : res.status);
}

main();
