import { readFileSync } from 'node:fs';
import path from 'node:path';
import { ADMISSION_ERROR_CODES, HUB_ERROR_CODES, PROTOCOL_VERSIONS } from '../../../src';

const crates = path.resolve(__dirname, '../../../../../crates');
const source = (file: string) => readFileSync(path.join(crates, file), 'utf8');

const constant = (text: string, name: string) => {
  const m = new RegExp(`pub const ${name}: [^=]+= ([^;]+);`).exec(text);
  if (!m) throw new Error(`no ${name}`);
  return m[1].trim();
};

/** The variant names of `pub enum <name>`, comments and fields stripped. */
const variants = (text: string, name: string) => {
  const start = text.indexOf(`pub enum ${name} {`);
  if (start < 0) throw new Error(`no enum ${name}`);
  let depth = 0;
  let body = '';
  for (const ch of text.slice(text.indexOf('{', start))) {
    if (ch === '{') depth++;
    if (ch === '}') depth--;
    if (depth === 1 && ch !== '{') body += ch;
    if (depth === 0) break;
  }
  return body
    .split('\n')
    .map(line => line.replace(/\/\/.*$/, '').trim())
    .filter(line => /^[A-Z]\w*/.test(line))
    .map(line => /^([A-Z]\w*)/.exec(line)?.[1]);
};

describe('protocol mirror', () => {
  it('pins the versions to the Rust constants', () => {
    const wire = source('wardens-protocol/src/wire.rs');
    const ballot = source('wardens-ballot/src/params.rs');
    expect(PROTOCOL_VERSIONS.protocol).toBe(Number(constant(wire, 'PROTOCOL_VERSION')));
    expect(PROTOCOL_VERSIONS.params).toBe(
      Number(constant(source('wardens-protocol/src/params.rs'), 'PARAMS_VERSION'))
    );
    const pkg = source('wardens-protocol/src/package.rs');
    expect(PROTOCOL_VERSIONS.package).toBe(Number(constant(pkg, 'PACKAGE_VERSION')));
    expect(PROTOCOL_VERSIONS.envelope).toBe(Number(constant(pkg, 'ENVELOPE_VERSION')));
    expect(PROTOCOL_VERSIONS.policy).toBe(Number(constant(ballot, 'POLICY_VERSION')));
    expect(
      `[${PROTOCOL_VERSIONS.proofSuite.map(n => `0x${n.toString(16).toUpperCase()}`).join(', ')}]`
    ).toBe(constant(ballot, 'PROOF_SUITE'));
  });

  it('lists every ErrorCode and AdmissionError variant, in order', () => {
    const wire = source('wardens-protocol/src/wire.rs');
    expect(HUB_ERROR_CODES).toEqual(variants(wire, 'ErrorCode'));
    expect(ADMISSION_ERROR_CODES).toEqual(variants(wire, 'AdmissionError'));
  });
});
