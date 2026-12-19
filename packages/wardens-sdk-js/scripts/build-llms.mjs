#!/usr/bin/env node
// Builds llms.txt, the index of README.md and guides/, as raw GitHub links. It fails when a
// guide is missing from the manifest below (or listed but gone), and `--check` fails when
// llms.txt is out of date.
//
// Usage: node scripts/build-llms.mjs [--check]

import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const RAW = 'https://raw.githubusercontent.com/vocdoni/vocdoni-wardens/main/packages/wardens-sdk-js';

const HEAD = `# Wardens SDK: documentation index

TypeScript SDK for vocdoni-wardens, the post-quantum threshold voting protocol where a committee
of wardens holds the ballots' secrets. Covers imports of \`@vocdoni/wardens-sdk\`: the
\`WardensSDK\` facade, the explorer API client (\`sdk.api\`), the organizer, voter and CSP
services, signers, the WASM runtime, and the whole-election and receipt verifier.
`;

// Every document, in reading order, with the line llms.txt gives it.
const SECTIONS = [
  {
    title: 'Entry point',
    docs: [
      [
        'README.md',
        'start here. What the SDK is, install, a quick start, configuration, reading the hub, the WASM runtime and the browser setup.',
      ],
    ],
  },
  {
    title: 'Guides',
    docs: [
      [
        'guides/trust.md',
        'the trusted-wardens list, which calls need it, what the SDK calls verified, self-consistency checks.',
      ],
      [
        'guides/organizer.md',
        'create, follow, close and read an election: the config, installing a verified election\'s policy, prepare and submit recovery.',
      ],
      [
        'guides/voting.md',
        'cast a ballot, recover with `onBuilt`, revotes, signers, CSP credentials, the private envelope and ballot statuses.',
      ],
      [
        'guides/groups.md',
        'election groups: fetch a group by its pinned manifest digest, route a voter to its shard and its reruns, verify a whole group.',
      ],
      [
        'guides/descriptions.md',
        'election descriptions (questions and options), ballots by question, results with their sum checks, verification codes and the gate client.',
      ],
      [
        'guides/verify.md',
        'verify an election, check a receipt, read a report, size limits and the native CLI.',
      ],
      [
        'guides/errors.md',
        'every error class, its fields and what to do about it.',
      ],
    ],
  },
];

const text = () => {
  const lines = [HEAD];
  for (const { title, docs } of SECTIONS) {
    lines.push(`## ${title}`, '');
    for (const [file, about] of docs) {
      const name = file.split('/').pop();
      lines.push(`- [${name}](${RAW}/${file}) - ${about}`);
    }
    lines.push('');
  }
  return lines.join('\n').replace(/\n+$/, '\n');
};

const listed = SECTIONS.flatMap(s => s.docs.map(([f]) => f));
const present = ['README.md', ...readdirSync(join(root, 'guides')).map(f => `guides/${f}`)].filter(f =>
  f.endsWith('.md')
);
const problems = [
  ...present.filter(f => !listed.includes(f)).map(f => `${f} is missing from the manifest`),
  ...listed.filter(f => !present.includes(f)).map(f => `${f} is listed but does not exist`),
];
if (problems.length) {
  console.error(problems.join('\n'));
  process.exit(1);
}

const out = join(root, 'llms.txt');
if (process.argv.includes('--check')) {
  let current = '';
  try {
    current = readFileSync(out, 'utf8');
  } catch {
    // missing
  }
  if (current !== text()) {
    console.error('llms.txt is out of date: run `pnpm docs:build`');
    process.exit(1);
  }
  console.log('llms.txt is up to date');
} else {
  writeFileSync(out, text());
  console.log('wrote llms.txt');
}
