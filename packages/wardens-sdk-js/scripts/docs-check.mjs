#!/usr/bin/env node
// Type-checks the code in the documentation against the built package and checks its links:
//
// - every ```ts / ```typescript block of README.md and guides/*.md is compiled as its own
//   module; `@vocdoni/wardens-sdk` resolves to dist/index.d.ts (run `pnpm build` first);
// - every relative link must point to a file or directory that exists, and a `#fragment` to a
//   heading of the target Markdown file.
//
// A block without an import of the SDK gets one for the names it uses, and may use the free
// variables declared in GLOBALS below; a name it declares itself shadows them. A block whose
// info string holds `nocheck` (```ts nocheck) is skipped: use it only for shapes that are not code.
//
// Usage: node scripts/docs-check.mjs

import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const work = join(root, 'node_modules', '.cache', 'wardens-docs');
const DOCS = ['README.md', ...readdirSync(join(root, 'guides')).filter(f => f.endsWith('.md')).sort().map(f => `guides/${f}`)];

if (!existsSync(join(root, 'dist', 'index.d.ts'))) {
  console.error('dist/index.d.ts is missing: run `pnpm build` first');
  process.exit(1);
}

// Free variables a block may use without declaring them.
const GLOBALS = `import type {
  Receipt,
  WardensRuntime,
  WardensSDK,
  WardensSigner,
} from '@vocdoni/wardens-sdk';

declare global {
  const sdk: WardensSDK;
  const organizer: WardensSDK;
  const voter: WardensSDK;
  const hubUrl: string;
  const trustedWardens: string;
  const electionId: string;
  const pkgDigest: string;
  const receipt: Receipt;
  const signer: WardensSigner;
  const runtime: WardensRuntime;
}

export {};
`;

const compilerOptions = {
  target: ts.ScriptTarget.ES2022,
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  lib: ['lib.es2022.d.ts', 'lib.dom.d.ts', 'lib.dom.iterable.d.ts'],
  strict: true,
  noEmit: true,
  skipLibCheck: true,
  esModuleInterop: true,
  types: ['node'],
  typeRoots: [join(root, 'node_modules', '@types')],
  baseUrl: root,
  paths: { '@vocdoni/wardens-sdk': ['dist/index.d.ts'] },
};

// The names the package exports.
function sdkExports() {
  const entry = join(root, 'dist', 'index.d.ts');
  const program = ts.createProgram([entry], compilerOptions);
  const checker = program.getTypeChecker();
  return checker.getExportsOfModule(checker.getSymbolAtLocation(program.getSourceFile(entry))).map(s => s.name);
}

// The code lines of a Markdown file: fenced blocks with their language, and the prose lines.
function scan(file) {
  const lines = readFileSync(join(root, file), 'utf8').split('\n');
  const blocks = [];
  const prose = [];
  let open = null;
  lines.forEach((line, i) => {
    const fence = /^(\s*)```(.*)$/.exec(line);
    if (!fence) {
      if (open) open.body.push(line.slice(open.indent));
      else prose.push({ line: i + 1, text: line });
      return;
    }
    if (open) {
      if (open.check) blocks.push({ file, line: open.line, code: open.body.join('\n') });
      open = null;
      return;
    }
    const info = fence[2].trim().split(/\s+/);
    open = {
      indent: fence[1].length,
      line: i + 2,
      body: [],
      check: ['ts', 'typescript'].includes(info[0]) && !info.includes('nocheck'),
    };
  });
  if (open) throw new Error(`${file}:${open.line - 1}: unterminated code block`);
  return { blocks, prose };
}

const declared = (code, name) =>
  new RegExp(`\\b(const|let|var|function|class|interface|type|enum)\\s+${name}\\b`).test(code) ||
  new RegExp(`import[^;]*\\b${name}\\b[^;]*from`).test(code);

// The SDK names a block uses but does not import.
function prelude(code, names) {
  if (/from ['"]@vocdoni\/wardens-sdk['"]/.test(code)) return [];
  const used = names.filter(n => new RegExp(`\\b${n}\\b`).test(code) && !declared(code, n));
  return used.length ? [`import { ${used.join(', ')} } from '@vocdoni/wardens-sdk';`] : [];
}

function typeErrors(snippets) {
  const program = ts.createProgram([join(work, 'globals.d.ts'), ...snippets.keys()], compilerOptions);
  return ts.getPreEmitDiagnostics(program).map(d => {
    const text = ts.flattenDiagnosticMessageText(d.messageText, '\n');
    if (!d.file) return `TS${d.code}: ${text}`;
    const { line } = d.file.getLineAndCharacterOfPosition(d.start ?? 0);
    const s = snippets.get(d.file.fileName);
    return `${s ? `${s.file}:${s.line + line - s.offset}` : relative(root, d.file.fileName)}: TS${d.code}: ${text}`;
  });
}

// GitHub's anchor of a heading.
const slug = h =>
  h
    .trim()
    .toLowerCase()
    .replace(/`/g, '')
    .replace(/[^\p{L}\p{N}\s-]/gu, '')
    .replace(/\s/g, '-');

const anchors = new Map();
function anchorsOf(path) {
  if (!anchors.has(path)) {
    const set = new Set();
    let fenced = false;
    for (const line of readFileSync(path, 'utf8').split('\n')) {
      if (/^\s*```/.test(line)) fenced = !fenced;
      else if (!fenced) {
        const m = /^#{1,6}\s+(.*?)\s*#*$/.exec(line);
        if (m) set.add(slug(m[1].replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')));
      }
    }
    anchors.set(path, set);
  }
  return anchors.get(path);
}

function linkErrors(file, prose) {
  const errors = [];
  for (const { line, text } of prose) {
    const plain = text.replace(/`[^`]*`/g, '');
    for (const m of plain.matchAll(/\[[^\]]*\]\(([^)\s]+)\)/g)) {
      const target = m[1];
      if (/^[a-z][a-z0-9+.-]*:/i.test(target)) continue;
      const [path, fragment] = target.split('#');
      const abs = path === '' ? join(root, file) : resolve(dirname(join(root, file)), path);
      if (!existsSync(abs)) {
        errors.push(`${file}:${line}: broken link ${target}`);
        continue;
      }
      if (fragment !== undefined && abs.endsWith('.md') && statSync(abs).isFile() && !anchorsOf(abs).has(fragment)) {
        errors.push(`${file}:${line}: no heading for ${target}`);
      }
    }
  }
  return errors;
}

rmSync(work, { recursive: true, force: true });
mkdirSync(work, { recursive: true });
writeFileSync(join(work, 'globals.d.ts'), GLOBALS);

const names = sdkExports();
const snippets = new Map();
const errors = [];
for (const file of DOCS) {
  const { blocks, prose } = scan(file);
  errors.push(...linkErrors(file, prose));
  for (const b of blocks) {
    const head = prelude(b.code, names);
    const name = join(work, `${file.replace(/[/.]/g, '_')}_${b.line}.ts`);
    writeFileSync(name, [...head, b.code, 'export {};', ''].join('\n'));
    snippets.set(name, { ...b, offset: head.length });
  }
}
errors.push(...typeErrors(snippets));

if (errors.length) {
  console.error(errors.join('\n'));
  console.error(`\n${errors.length} problems in the documentation`);
  process.exit(1);
}
console.log(`${snippets.size} documentation blocks type-check and the links of ${DOCS.length} files resolve`);
