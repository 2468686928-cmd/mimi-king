#!/usr/bin/env node
/**
 * Mimi (咪咪大王) v1.1.2-rc7 — Zero-dependency Node.js CLI launcher.
 * Forwards `scan`, `guard`, `self-check`, and `version` cleanly to ../mimi.py.
 *
 * The interpreter is located here, by absolute path, and never by a bare name. A bare name is
 * resolved by the operating system, and on Windows that search starts in the current directory:
 * a `py.exe` or `python.exe` placed in the directory being scanned would be run instead.
 */
"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const WIN = process.platform === "win32";
const EXIT_ERROR = 4; // the scan did not run; 1 and 2 mean ALERT elsewhere and must not be reused
// Kept equal to _default_skill_roots() in mimi.py (a test compares the two lists).
const DEFAULT_SKILL_ROOTS = [".claude/skills", ".agents/skills", ".cursor/skills", ".codex/skills"];

/** \\?\C:\x is C:\x, and \\?\UNC\server\share is \\server\share. */
function plainWinPath(p) {
  if (p.startsWith("\\\\?\\UNC\\")) return "\\\\" + p.slice(8);
  if (p.startsWith("\\\\?\\")) return p.slice(4);
  return p;
}

/** PATH entries. On Windows an entry may be wrapped in double quotes and may then contain the separator. */
function splitPathVar(value, sep, quoted) {
  if (!quoted) return value.split(sep);
  const out = [];
  let cur = "";
  let inQuotes = false;
  for (const ch of value) {
    if (ch === '"') inQuotes = !inQuotes;
    else if (ch === sep && !inQuotes) {
      out.push(cur);
      cur = "";
    } else cur += ch;
  }
  out.push(cur);
  return out.map((e) => e.trim());
}

function currentDir() {
  try {
    return process.cwd();
  } catch (_e) {
    return null; // the current directory was removed: nothing relative can be resolved
  }
}

/** The operating system's own answer: links are followed before ".." is applied, short names are expanded. */
function realPath(p) {
  try {
    return fs.realpathSync.native(p);
  } catch (_e) {
    return null;
  }
}

function comparable(p) {
  return WIN ? plainWinPath(p).toLowerCase() : p;
}

/** A location as written (made absolute, links not followed) and as it resolves. Both count. */
function spellings(p) {
  const out = [];
  if (path.isAbsolute(p) || currentDir() !== null) out.push(comparable(path.resolve(p)));
  const real = realPath(p);
  if (real !== null && !out.includes(comparable(real))) out.push(comparable(real));
  return out;
}

function samePlace(a, b) {
  if (a === b) return true;
  try {
    const sa = fs.statSync(a, { bigint: true });
    const sb = fs.statSync(b, { bigint: true });
    return sa.dev === sb.dev && sa.ino === sb.ino;
  } catch (_e) {
    return false;
  }
}

/** Is the location one of the roots, or inside one? Text first, then file identity on every ancestor. */
function isUnder(forms, roots) {
  for (const p of forms) {
    for (const r of roots) {
      if (p === r || p.startsWith(r.endsWith(path.sep) ? r : r + path.sep)) return true;
    }
  }
  for (const p of forms) {
    let cur = p;
    for (let i = 0; i < 64; i++) {
      if (roots.some((r) => samePlace(cur, r))) return true;
      const parent = path.dirname(cur);
      if (!parent || parent === cur) break;
      cur = parent;
    }
  }
  return false;
}

function isFile(p) {
  try {
    return fs.statSync(p).isFile();
  } catch (_e) {
    return false;
  }
}

function isDir(p) {
  try {
    return fs.statSync(p).isDirectory();
  } catch (_e) {
    return false;
  }
}

function looksLikeGitDir(p) {
  return isFile(path.join(p, "HEAD")) && isDir(path.join(p, "objects")) && isDir(path.join(p, "refs"));
}

/**
 * The places a git directory named from elsewhere stands for: itself, and going upward the first
 * repository it is part of (main/.git/worktrees/x -> main; store.git/worktrees/x -> store.git).
 */
function repositoryBehind(there) {
  const out = [there];
  let cur = there;
  for (let i = 0; i < 6; i++) {
    if (path.basename(cur) === ".git") {
      out.push(path.dirname(cur));
      break;
    }
    if (looksLikeGitDir(cur)) {
      out.push(cur);
      break;
    }
    const up = path.dirname(cur);
    if (!up || up === cur) break;
    cur = up;
  }
  return out;
}

/**
 * Every folder at or above `p` that holds a `.git` entry or is itself a bare repository. All of them
 * count, not only the nearest: git skips an empty `.git` folder and reads the repository above it.
 * A `.git` that is a file (a linked work tree) names the real repository; that one is added as well.
 */
function enclosingRepositories(p) {
  const out = [];
  let cur = p;
  for (let i = 0; i < 64; i++) {
    const marker = path.join(cur, ".git");
    try {
      let has = false;
      let isLink = false;
      try {
        isLink = fs.lstatSync(marker).isSymbolicLink();
        has = true;
      } catch (_e) {
        has = looksLikeGitDir(cur);
      }
      if (has && !out.includes(cur)) out.push(cur);
      const named = [];
      if (isLink) {
        const real = realPath(marker); // a `.git` that is a link: the repository it leads to is read
        if (real !== null) named.push(real);
      } else if (isFile(marker)) {
        const head = fs.readFileSync(marker, { encoding: "utf8" }).slice(0, 4096);
        const line = head.startsWith("gitdir:") ? (head.slice(7).split(/\r?\n/)[0] || "").trim() : "";
        if (line) named.push(path.normalize(path.resolve(cur, line)));
      }
      for (const there of named) {
        for (const place of repositoryBehind(comparable(there))) if (place && !out.includes(place)) out.push(place);
      }
    } catch (_e) {
      if (!out.includes(cur)) out.push(cur); // whatever a hostile `.git` entry provokes, the folder stays off limits
    }
    const parent = path.dirname(cur);
    if (!parent || parent === cur) break;
    cur = parent;
  }
  return out;
}

/** Where a link points, and where that points, and so on: every stop on the way, as written. */
function linkHops(p) {
  const out = [];
  const abs = path.resolve(p);
  const root = path.parse(abs).root;
  let pending = abs.slice(root.length).split(/[\\/]+/).filter((c) => c);
  let cur = root;
  let budget = 64;
  while (pending.length) {
    // the way the system walks a path: one component at a time, links expanded where met
    const part = pending.shift();
    if (part === ".") continue;
    if (part === "..") {
      cur = path.dirname(cur);
      continue;
    }
    const next = path.join(cur, part);
    let target;
    try {
      target = fs.readlinkSync(next);
    } catch (_e) {
      cur = next;
      continue;
    }
    if (--budget < 0) break;
    if (WIN) target = plainWinPath(target);
    let shown;
    let rest;
    if (path.isAbsolute(target)) {
      const tRoot = path.parse(target).root;
      shown = target;
      rest = target.slice(tRoot.length);
      cur = tRoot || root;
    } else {
      shown = path.join(cur, target);
      rest = target;
    }
    pending = rest.split(/[\\/]+/).filter((c) => c).concat(pending);
    out.push(comparable(path.normalize(shown)));
  }
  return out;
}

/**
 * Places no interpreter may be started from: every command-line argument that names an existing
 * path (whatever it starts with, before or after "--", and the value of --name=value), plus the
 * default skill folders that `scan` reads when it is given no target. Each of these brings along every
 * git repository around it.
 */
function forbiddenRoots(forwardArgs) {
  const roots = [];
  const add = (p) => {
    for (const f of spellings(p)) {
      for (const place of [f, ...enclosingRepositories(f)]) if (!roots.includes(place)) roots.push(place);
    }
  };
  const candidates = [];
  for (const a of forwardArgs) {
    if (!a) continue;
    candidates.push(a);
    const eq = a.indexOf("=");
    if (a.startsWith("-") && eq > 0 && eq < a.length - 1) candidates.push(a.slice(eq + 1));
  }
  for (const c of candidates) {
    if (!path.isAbsolute(c) && currentDir() === null) continue;
    try {
      fs.lstatSync(c);
    } catch (_e) {
      continue; // not an existing path
    }
    add(c);
  }
  let home = null;
  try {
    home = os.homedir();
  } catch (_e) {
    home = null;
  }
  if (home) {
    for (const rel of DEFAULT_SKILL_ROOTS) {
      const p = path.join(home, ...rel.split("/"));
      if (fs.existsSync(p)) add(p);
    }
  }
  return roots;
}

/** PATH entries a program may be started from. */
function trustedPathDirs(roots, cwdForms) {
  let value = process.env.PATH;
  if (value === undefined) value = WIN ? "" : "/usr/bin:/bin"; // no PATH at all: the POSIX default, as execvp uses
  const out = [];
  for (let entry of splitPathVar(String(value), path.delimiter, WIN)) {
    if (WIN) entry = plainWinPath(entry);
    if (!entry || entry === "." || !path.isAbsolute(entry)) continue;
    if (WIN && !/^[A-Za-z]:[\\/]/.test(entry) && !/^[\\/]{2}[^\\/]/.test(entry)) continue; // "\tools" is drive-relative
    const real = realPath(entry);
    if (real === null) continue; // cannot be resolved: not trusted
    const forms = spellings(entry).concat(linkHops(path.resolve(entry)));
    if (forms.some((f) => cwdForms.some((c) => samePlace(f, c)))) continue;
    if (isUnder(forms, roots)) continue;
    if (!out.includes(real)) out.push(real);
  }
  return out;
}

function childEnv() {
  return Object.assign({}, process.env, { NoDefaultCurrentDirectoryInExePath: "1" });
}

/** Runs the candidate and reads its version. A Store placeholder, a broken install or Python < 3.10 fails here. */
function probe(file, prefixArgs) {
  const code = "import sys; sys.stdout.write('%d.%d' % sys.version_info[:2])";
  const r = spawnSync(file, [...prefixArgs, "-I", "-c", code], {
    encoding: "utf8",
    timeout: 15000,
    windowsHide: true,
    env: childEnv(),
    cwd: path.dirname(file), // never the directory being scanned
    stdio: ["ignore", "pipe", "ignore"],
  });
  if (r.error || r.status !== 0) return false;
  const m = /^(\d+)\.(\d+)$/.exec(String(r.stdout || "").trim());
  return !!m && Number(m[1]) === 3 && Number(m[2]) >= 10;
}

function findPython(forwardArgs) {
  const roots = forbiddenRoots(forwardArgs);
  const cwd = currentDir();
  const cwdForms = cwd === null ? [] : spellings(cwd);
  const dirs = trustedPathDirs(roots, cwdForms);
  const candidates = WIN
    ? [["py.exe", ["-3"]], ["python.exe", []], ["python3.exe", []]]
    : [["python3", []], ["python", []]];
  for (const [name, prefixArgs] of candidates) {
    for (const dir of dirs) {
      const file = path.join(dir, name);
      try {
        fs.lstatSync(file); // lstat: a Windows app-execution alias cannot always be stat'ed
      } catch (_e) {
        continue;
      }
      if (isUnder(spellings(file).concat(linkHops(file)), roots)) continue;
      const real = realPath(file);
      if (real !== null && cwdForms.some((c) => samePlace(comparable(path.dirname(real)), c))) continue;
      if (probe(file, prefixArgs)) return { file, prefixArgs };
    }
  }
  return null;
}

function main() {
  const forwardArgs = process.argv.slice(2);
  const py = findPython(forwardArgs);
  if (!py) {
    console.error(
      "Mimi: no Python 3.10+ interpreter was found on a trusted PATH entry.\n" +
        "PATH entries that are empty, relative, the current directory, or inside a scan target are skipped on purpose."
    );
    process.exit(EXIT_ERROR);
  }
  const scriptPath = path.join(__dirname, "..", "mimi.py");
  // -I: neither the folder mimi.py is in, nor the current directory, nor PYTHON* variables can supply modules
  const pyArgs = [...py.prefixArgs, "-I", "-B", "-X", "utf8", scriptPath, ...(forwardArgs.length ? forwardArgs : ["--help"])];
  const res = spawnSync(py.file, pyArgs, { stdio: "inherit", env: childEnv(), windowsHide: true });
  process.exit(res.status === null ? EXIT_ERROR : res.status);
}

if (require.main === module) {
  try {
    main();
  } catch (_e) {
    console.error("Mimi: the launcher failed before the scan could start (" + (_e && _e.code ? _e.code : "error") + ").");
    process.exit(EXIT_ERROR);
  }
} else {
  module.exports = { splitPathVar, plainWinPath, DEFAULT_SKILL_ROOTS };
}
