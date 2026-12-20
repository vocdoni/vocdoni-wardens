import { execFile } from 'node:child_process';
import type { Report } from '../../../src';

/** One `wardens-cli` run: its exit code (0 only on `verified`) and the Report JSON it prints. */
export const runCli = (cli: string, args: string[]) =>
  new Promise<{ code: number; report: Report }>((resolve, reject) => {
    execFile(cli, args, { maxBuffer: 16 << 20, timeout: 600_000 }, (err, stdout, stderr) => {
      const code = err ? (typeof err.code === 'number' ? err.code : -1) : 0;
      try {
        resolve({ code, report: JSON.parse(stdout) as Report });
      } catch {
        reject(new Error(`wardens-cli ${args.join(' ')} exited ${code}: ${stderr}`));
      }
    });
  });

/** The fields a native and a WASM run of the same check must agree on. */
export const comparable = (r: Report) => ({
  verdict: r.verdict,
  electionId: r.electionId,
  paramsDigest: r.paramsDigest,
  manifestHead: r.manifestHead,
  state: r.state,
  tally: r.tally,
  consistency: r.consistency,
  excludedCount: r.excludedCount,
  partials: r.partials,
  countedCount: r.countedCount,
  checkKind: r.checkKind,
  ballotProofsChecked: r.ballotProofsChecked,
  warnings: r.warnings,
  receipt: r.receipt,
  trustSource: r.trustSource,
  trustListSha256: r.trustListSha256,
});
