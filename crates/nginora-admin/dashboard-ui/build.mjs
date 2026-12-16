// Builds the React dashboard into two self-contained files embedded by nginora-admin:
//   ../assets/dashboard/index.html  (pre-rendered markup + inlined CSS)
//   ../assets/dashboard/app.js      (single IIFE bundle, hydrates the markup)
// The admin API serves them with `default-src 'none'; script-src 'self'`, so nothing
// may reference an external origin.
import { build } from "vite";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";

const REGEX_PREFIX_KEYWORDS = new Set([
  "return",
  "throw",
  "case",
  "in",
  "instanceof",
  "typeof",
  "void",
  "delete",
  "await",
  "yield",
  "new",
  "else",
  "do",
  "of",
]);

/**
 * Lexer-aware JS string & template literal splitter: rewrites `http(s)://` inside
 * string/template literals while leaving comments and regex literals untouched.
 */
function splitUrlsInJsLiterals(code) {
  let out = "";
  let i = 0;
  const n = code.length;
  let canStartRegex = true;
  const templateStack = [];

  const isIdentStart = (ch) => /[A-Za-z_$]/.test(ch);
  const isIdentPart = (ch) => /[A-Za-z0-9_$]/.test(ch);

  const scanTemplateChunk = () => {
    let chunk = "";
    while (i < n) {
      const ch = code[i];
      if (ch === "\\") {
        chunk += code.slice(i, i + 2);
        i += 2;
        continue;
      }
      if (ch === "`") {
        out += chunk.replace(/(https?):\/\//g, '$1:/${"/"}') + "`";
        i += 1;
        canStartRegex = false;
        return;
      }
      if (ch === "$" && code[i + 1] === "{") {
        out += chunk.replace(/(https?):\/\//g, '$1:/${"/"}') + "${";
        i += 2;
        templateStack.push({ braceDepth: 1 });
        canStartRegex = true;
        return;
      }
      chunk += ch;
      i += 1;
    }
    out += chunk;
  };

  while (i < n) {
    const ch = code[i];

    // Comments (copied verbatim)
    if (ch === "/" && code[i + 1] === "/") {
      const start = i;
      i += 2;
      while (i < n && code[i] !== "\n" && code[i] !== "\r") i += 1;
      out += code.slice(start, i);
      continue;
    }
    if (ch === "/" && code[i + 1] === "*") {
      const start = i;
      i += 2;
      while (i < n && !(code[i] === "*" && code[i + 1] === "/")) i += 1;
      i = Math.min(n, i + 2);
      out += code.slice(start, i);
      continue;
    }

    // Regex literal (copied verbatim)
    if (ch === "/" && canStartRegex) {
      const start = i;
      i += 1;
      let inClass = false;
      while (i < n) {
        const rc = code[i];
        if (rc === "\\") {
          i += 2;
          continue;
        }
        if (rc === "[") inClass = true;
        else if (rc === "]" && inClass) inClass = false;
        else if (rc === "/" && !inClass) {
          i += 1;
          while (i < n && /[a-z]/i.test(code[i])) i += 1;
          break;
        }
        i += 1;
      }
      out += code.slice(start, i);
      canStartRegex = false;
      continue;
    }

    // Single or double quoted string literal
    if (ch === "'" || ch === '"') {
      const quote = ch;
      let body = "";
      i += 1;
      while (i < n) {
        const sc = code[i];
        if (sc === "\\") {
          body += code.slice(i, i + 2);
          i += 2;
          continue;
        }
        if (sc === quote) {
          i += 1;
          break;
        }
        body += sc;
        i += 1;
      }
      out += quote + body.replace(/(https?):\/\//g, `$1:/${quote}+${quote}/`) + quote;
      canStartRegex = false;
      continue;
    }

    // Template literal
    if (ch === "`") {
      out += "`";
      i += 1;
      scanTemplateChunk();
      continue;
    }

    // Brace tracking inside template expressions
    if (templateStack.length > 0) {
      if (ch === "{") {
        templateStack[templateStack.length - 1].braceDepth += 1;
        out += ch;
        i += 1;
        canStartRegex = true;
        continue;
      }
      if (ch === "}") {
        const top = templateStack[templateStack.length - 1];
        top.braceDepth -= 1;
        out += ch;
        i += 1;
        if (top.braceDepth === 0) {
          templateStack.pop();
          scanTemplateChunk();
        } else {
          canStartRegex = false;
        }
        continue;
      }
    }

    // Identifiers / keywords
    if (isIdentStart(ch)) {
      const start = i;
      i += 1;
      while (i < n && isIdentPart(code[i])) i += 1;
      const ident = code.slice(start, i);
      out += ident;
      canStartRegex = REGEX_PREFIX_KEYWORDS.has(ident);
      continue;
    }

    // Numbers
    if (/[0-9]/.test(ch)) {
      const start = i;
      i += 1;
      while (i < n && /[0-9a-fA-FxXoObBn._]/.test(code[i])) i += 1;
      out += code.slice(start, i);
      canStartRegex = false;
      continue;
    }

    // Whitespace preserves previous regex state
    if (/\s/.test(ch)) {
      out += ch;
      i += 1;
      continue;
    }

    // Increment / decrement keep canStartRegex false
    if ((ch === "+" && code[i + 1] === "+") || (ch === "-" && code[i + 1] === "-")) {
      out += code.slice(i, i + 2);
      i += 2;
      canStartRegex = false;
      continue;
    }

    out += ch;
    i += 1;
    canStartRegex = !(")]}".includes(ch));
  }

  return out;
}

const root = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.resolve(root, "../assets/dashboard");

await build({ root, logLevel: "warn" });
await build({
  root,
  logLevel: "warn",
  build: {
    ssr: "src/entry-server.tsx",
    outDir: "dist-ssr",
    emptyOutDir: true,
    rollupOptions: {
      input: "src/entry-server.tsx",
      output: { format: "es", entryFileNames: "entry-server.js" },
    },
  },
});

const { render } = await import(pathToFileURL(path.join(root, "dist-ssr/entry-server.js")).href);
const markup = render();
const css = (await readFile(path.join(root, "dist/app.css"), "utf8")).replace(/\/\*[\s\S]*?\*\//g, "");
if (/<\/style/i.test(css)) {
  throw new Error("app.css contains closing </style tag");
}

let js = await readFile(path.join(root, "dist/app.js"), "utf8");
js = splitUrlsInJsLiterals(js);
if (/https?:\/\//.test(js.replace(/http:\/\/www\.w3\.org\/2000\/svg/g, ""))) {
  throw new Error("app.js still contains an absolute URL");
}

const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Nginora Control Plane</title>
  <style>${css}</style>
</head>
<body>
  <div id="root">${markup}</div>
  <script src="/dashboard/app.js" defer></script>
</body>
</html>
`;
if (/https?:\/\//.test(html)) throw new Error("index.html contains an absolute URL");

await mkdir(outDir, { recursive: true });
await writeFile(path.join(outDir, "index.html"), html);
await writeFile(path.join(outDir, "app.js"), js);
await rm(path.join(root, "dist"), { recursive: true, force: true });
await rm(path.join(root, "dist-ssr"), { recursive: true, force: true });
console.log(`dashboard: index.html ${(html.length / 1024).toFixed(1)} KiB, app.js ${(js.length / 1024).toFixed(1)} KiB -> ${outDir}`);
