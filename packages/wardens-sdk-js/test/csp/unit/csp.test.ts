import { randomBytes } from 'node:crypto';
import { Worker } from 'node:worker_threads';
import { CspIssuer, type CspContext } from '../../../src/csp';
import { InvalidInputError, NotInitializedError, SignerError } from '../../../src/errors';
import { LocalSigner } from '../../../src/keys/localSigner';
import { checkSignRequest } from '../../../src/keys/signRequest';
import type { SignRequest, WardensSigner } from '../../../src/keys/types';
import { createRuntime } from '../../../src/runtime/create';
import type { Runtime } from '../../../src/runtime/runtime';
import { bytesToHex } from '../../../src/utils/hex';
import { REAL, REAL_WASM, REAL_WORKER } from '../../helpers/runtimeEnv';

const failure = (promise: Promise<unknown>) =>
  promise.then(
    () => null,
    (err: unknown) => err
  );

const id = () => bytesToHex(randomBytes(32));

describe.skipIf(!REAL)('CspIssuer on the real WASM', () => {
  let runtime: Runtime;
  let csp: LocalSigner;
  let other: LocalSigner;

  beforeAll(async () => {
    runtime = createRuntime({
      wasm: REAL_WASM,
      workerFactory: () => new Worker(REAL_WORKER),
    }) as Runtime;
    csp = await LocalSigner.generate({ runtime });
    other = await LocalSigner.generate({ runtime });
  });

  afterAll(async () => {
    await csp?.destroy();
    await other?.destroy();
    await runtime?.destroy();
  });

  /** No trusted list at all: a CSP trusts no warden (SDK spec §3). */
  const issuerWith = (
    signer?: WardensSigner,
    requireInit: CspContext['requireInit'] = () => {}
  ) => {
    const calls: string[] = [];
    const ctx: CspContext = {
      signer,
      call: (op, args) => {
        calls.push(op);
        return runtime.call(op, args);
      },
      requireInit,
    };
    return { issuer: new CspIssuer(ctx), calls };
  };

  /** An external signer double around a LocalSigner, or one answering another key's signature. */
  const external = (inner: LocalSigner, signWith: LocalSigner = inner) => {
    const requests: SignRequest[] = [];
    const signer: WardensSigner = {
      algorithm: 'ML-DSA-65',
      getPublicKey: () => inner.getPublicKey(),
      sign: request => {
        requests.push(request);
        return signWith.sign(request);
      },
    };
    return { signer, requests };
  };

  it('issues a credential the CSP key verifies, without any trusted list', async () => {
    const { issuer } = issuerWith(csp);
    const electionId = id();
    const voterId = id();
    const credential = await issuer.issueCredential({ electionId, voterId, weight: 5 });
    expect(credential).toHaveLength(3381);
    const cspPublicKey = await csp.getPublicKey();
    expect(await issuer.verifyCredential(credential, { cspPublicKey, electionId, voterId })).toBe(
      5n
    );
    expect(
      await issuer.verifyCredential(bytesToHex(credential), {
        cspPublicKey: bytesToHex(cspPublicKey),
        electionId,
        voterId,
      })
    ).toBe(5n);
    for (const expect_ of [
      { cspPublicKey, electionId, voterId: id() },
      { cspPublicKey, electionId: id(), voterId },
      { cspPublicKey: await other.getPublicKey(), electionId, voterId },
    ]) {
      expect(await failure(issuer.verifyCredential(credential, expect_))).toMatchObject({
        name: 'InvalidInputError',
        reason: 'credential',
      });
    }
  });

  it('accepts an external signer’s credential signature and refuses a wrong one', async () => {
    const good = external(csp);
    const electionId = id();
    const voterId = id();
    const credential = await issuerWith(good.signer).issuer.issueCredential({
      electionId,
      voterId,
    });
    expect(good.requests).toHaveLength(1);
    expect(await checkSignRequest(good.requests[0], { runtime })).toMatchObject({
      purpose: 'csp-credential',
      electionId,
      voterId,
      weight: 1n,
    });
    const verifier = issuerWith().issuer;
    expect(
      await verifier.verifyCredential(credential, {
        cspPublicKey: await csp.getPublicKey(),
        electionId,
        voterId,
      })
    ).toBe(1n);

    const wrong = external(csp, other);
    const err = await failure(
      issuerWith(wrong.signer).issuer.issueCredential({ electionId, voterId })
    );
    expect(err).toBeInstanceOf(SignerError);
    expect(err).toMatchObject({ reason: 'bad_signature' });
  });

  it('refuses the integer boundary before any WASM call or signature', async () => {
    for (const weight of [
      -1,
      2 ** 53,
      0.5,
      NaN,
      Infinity,
      -(2n ** 64n),
      2n ** 64n,
      2n ** 64n + 1n,
    ]) {
      const signer = external(csp);
      const { issuer, calls } = issuerWith(signer.signer);
      const err = await failure(
        issuer.issueCredential({ electionId: id(), voterId: id(), weight })
      );
      expect(err, String(weight)).toBeInstanceOf(InvalidInputError);
      expect(err).toMatchObject({ reason: 'integer' });
      expect(calls).toEqual([]);
      expect(signer.requests).toEqual([]);
    }
    const { issuer } = issuerWith(csp);
    expect(
      await failure(issuer.issueCredential({ electionId: id(), voterId: id(), weight: 0 }))
    ).toMatchObject({ name: 'InvalidInputError', reason: 'weight' });
  });

  it('needs init and a signer, and stops on an aborted signal before signing', async () => {
    expect(
      await failure(issuerWith().issuer.issueCredential({ electionId: id(), voterId: id() }))
    ).toMatchObject({ name: 'SignerError', reason: 'missing' });

    const early = issuerWith(csp, what => {
      throw new NotInitializedError(what);
    });
    expect(
      await failure(early.issuer.issueCredential({ electionId: id(), voterId: id() }))
    ).toBeInstanceOf(NotInitializedError);

    const controller = new AbortController();
    controller.abort();
    const signer = external(csp);
    expect(
      await failure(
        issuerWith(signer.signer).issuer.issueCredential(
          { electionId: id(), voterId: id() },
          { signal: controller.signal }
        )
      )
    ).toBe(controller.signal.reason);
    expect(signer.requests).toEqual([]);
  });
});
