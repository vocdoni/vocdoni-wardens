import { WasmError } from '../../../src';
import type { Runtime } from '../../../src/runtime/runtime';
import { fakeRuntime, gate, tick, type SpyWorker } from '../../helpers/fakeRuntime';

const failure = (promise: Promise<unknown>) =>
  promise.then(
    () => null,
    (err: unknown) => err
  );

let runtimes: Runtime[] = [];
const make = (...args: Parameters<typeof fakeRuntime>) => {
  const runtime = fakeRuntime(...args);
  runtimes.push(runtime);
  return runtime;
};

afterEach(async () => {
  await Promise.all(runtimes.map(r => r.destroy()));
  runtimes = [];
});

const LIST = 'aa warden-1\nbb warden-2';

describe('work operations', () => {
  it('serializes whole operations, each with its own handles freed at its end', async () => {
    const work = make().openWork();
    const order: string[] = [];
    const first = gate();
    const reached = gate();
    const a = work.operation(async lease => {
      order.push('a start');
      const set = await lease.call('trusted_parse', [LIST]);
      reached.open();
      await first.opened;
      order.push('a end');
      return set;
    });
    const b = work.operation(() => {
      order.push('b start');
      return Promise.resolve();
    });
    await reached.opened;
    // Gives b a chance to start early; it must not.
    await tick(30);
    expect(order).toEqual(['a start']);
    first.open();
    const set = await a;
    await b;
    expect(order).toEqual(['a start', 'a end', 'b start']);

    const stale = await failure(work.operation(lease => lease.call('TrustedSet.describe', [set])));
    expect((stale as Error).message).toMatch(/stale handle/);

    const freed = await work.operation(async lease => {
      const own = await lease.call('trusted_parse', [LIST]);
      await lease.free(own);
      return failure(lease.call('TrustedSet.describe', [own]));
    });
    expect((freed as Error).message).toMatch(/stale handle/);
  });

  it('keeps a paused operation and its handles when a queued one is cancelled', async () => {
    const runtime = make();
    const work = runtime.openWork();
    const signer = gate();
    const reached = gate();
    const a = work.operation(async lease => {
      const set = await lease.call('trusted_parse', [LIST]);
      reached.open();
      await signer.opened;
      return JSON.parse(await lease.call('TrustedSet.describe', [set])) as { count: number };
    });
    const controller = new AbortController();
    const ran = vi.fn();
    const b = work.operation(ran, { signal: controller.signal });
    await reached.opened;
    controller.abort(new Error('cancel b'));
    await expect(b).rejects.toThrow('cancel b');
    signer.open();
    await expect(a).resolves.toMatchObject({ count: 2 });
    expect(ran).not.toHaveBeenCalled();
  });

  it('cancelling the running operation rejects at once and ends only its work worker', async () => {
    const spawned: SpyWorker[] = [];
    const runtime = make({}, spawned);
    const key = await runtime.keysCall('key_generate', [false]);
    const work = runtime.openWork();
    const signer = gate();
    const reached = gate();
    const finished = gate();
    const controller = new AbortController();
    let leaseSignal: AbortSignal | undefined;
    let afterwards: unknown;
    const a = work.operation(
      async lease => {
        leaseSignal = lease.signal;
        await lease.call('trusted_parse', [LIST]);
        reached.open();
        await signer.opened;
        afterwards = await failure(lease.call('versions', []));
        finished.open();
      },
      { signal: controller.signal }
    );
    const b = work.operation(lease => lease.call('self_test', []));
    await reached.opened;
    controller.abort(new Error('cancel a'));
    await expect(a).rejects.toThrow('cancel a');
    expect(leaseSignal?.aborted).toBe(true);
    await expect(b).resolves.toBe('ok');

    const workers = spawned.filter(w => w.role === 'work');
    expect(workers).toHaveLength(2);
    expect(workers[0].log).toContain('terminate');
    // The signer's key lives in the keys worker, which a cancelled operation never touches.
    expect(await runtime.keysCall('SecretKey.public_key', [key])).toHaveLength(1952);
    signer.open();
    await finished.opened;
    expect(afterwards).toBe(controller.signal.reason);
  });

  it("leaves another SDK's operation alone when one SDK's operation is cancelled", async () => {
    const runtime = make();
    const mine = runtime.openWork();
    const theirs = runtime.openWork();
    const signer = gate();
    const reachedA = gate();
    const reachedB = gate();
    const a = mine.operation(async lease => {
      const set = await lease.call('trusted_parse', [LIST]);
      reachedA.open();
      await signer.opened;
      return lease.call('TrustedSet.describe', [set]);
    });
    const controller = new AbortController();
    const b = theirs.operation(
      async lease => {
        await lease.call('trusted_parse', [LIST]);
        reachedB.open();
        await new Promise(() => undefined);
      },
      { signal: controller.signal }
    );
    await Promise.all([reachedA.opened, reachedB.opened]);
    controller.abort(new Error('cancel b'));
    await expect(b).rejects.toThrow('cancel b');
    signer.open();
    expect(JSON.parse(await a)).toMatchObject({ count: 2 });
  });

  it('refuses to start an operation whose signal is aborted', async () => {
    const work = make().openWork();
    const run = vi.fn();
    await expect(
      work.operation(run, { signal: AbortSignal.abort(new Error('early')) })
    ).rejects.toThrow('early');
    expect(run).not.toHaveBeenCalled();
  });

  it('recycles the work worker after a recycling operation settles', async () => {
    const spawned: SpyWorker[] = [];
    const work = make({}, spawned).openWork();
    await work.operation(lease => lease.call('versions', []), { recycle: true });
    await work.operation(lease => lease.call('versions', []), { recycle: true });
    await expect(
      work.operation(async () => Promise.reject(new Error('failed')), { recycle: true })
    ).rejects.toThrow('failed');
    expect(spawned).toHaveLength(2);
    expect(spawned.every(w => w.log.includes('terminate'))).toBe(true);
  });

  it('close ends the running operation and refuses later ones', async () => {
    const work = make().openWork();
    const signer = gate();
    const reached = gate();
    let afterwards: unknown;
    const a = work.operation(async lease => {
      await lease.call('versions', []);
      reached.open();
      await signer.opened;
      afterwards = await failure(lease.call('versions', []));
    });
    await reached.opened;
    work.close();
    signer.open();
    await a;
    expect(afterwards).toBeInstanceOf(WasmError);
    await expect(work.operation(() => Promise.resolve(1))).rejects.toBeInstanceOf(WasmError);
  });
});

describe('work operations in inline mode', () => {
  it('rejects a cancelled operation only when its call in flight returns', async () => {
    const runtime = make({ inline: true });
    const work = runtime.openWork();
    const controller = new AbortController();
    const started = Date.now();
    let inFlight: unknown;
    const reached = gate();
    const finished = gate();
    const a = work.operation(
      async lease => {
        inFlight = await failure(
          lease.call(
            'verify_election',
            ['http://fake/?sleep=300', 'id', 'list', 'user', false, null, null],
            { onProgress: () => reached.open() }
          )
        );
        finished.open();
      },
      { signal: controller.signal }
    );
    await reached.opened;
    controller.abort(new Error('cancel'));
    await expect(a).rejects.toThrow('cancel');
    expect(Date.now() - started).toBeGreaterThanOrEqual(250);
    await finished.opened;
    // The call's answer arrived after the abort: the operation never sees it.
    expect((inFlight as Error).message).toBe('cancel');
    // Nothing was terminated: the runtime's one instance still serves.
    expect(await work.operation(lease => lease.call('self_test', []))).toBe('ok');
  });
});
