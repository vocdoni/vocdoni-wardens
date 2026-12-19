/**
 * Election groups without the WASM: routing by the checked view, the district rule, and a hub
 * that does not serve the group (S2, SPEC.md "Election groups").
 */
import { InvalidInputError, clientFor, fetchGroup, shardFor, type Group } from '../../../src';

const id = (b: string) => b.repeat(64);

const group = (rule: Group['rule']): Group => ({
  groupId: id('a'),
  manifestDigest: id('b'),
  organizerPk: id('c'),
  groupNonce: id('d'),
  start: 10,
  end: 20,
  rule,
  rollSize: 2000n,
  shards: [0, 1].map(index => ({
    index,
    electionId: id(String(index)),
    censusRoot: id('e'),
    size: 1000,
    paramsDigest: id('f'),
    urls: [`https://hub-${index}.example`],
  })),
  amendments: [],
  current: [{ index: 0, electionId: id('0'), urls: ['https://hub-0.example'], attempt: 0 }, null],
});

describe('group routing', () => {
  it('follows the checked view and refuses a forked shard', () => {
    const g = group('hash');
    expect(clientFor(g, 0)?.electionId).toBe(id('0'));
    expect(clientFor(g, 1)).toBeNull();
    expect(clientFor(g, 7)).toBeNull();
  });

  it('leaves the shard to the link under the district rule', async () => {
    expect(await shardFor(group('district'), id('1'))).toBeNull();
  });

  it('refuses a hub that does not serve the group', async () => {
    const fetch = (() =>
      Promise.resolve(new Response('no', { status: 404 }))) as typeof globalThis.fetch;
    await expect(fetchGroup('https://hub.example/', id('a'), id('b'), { fetch })).rejects.toThrow(
      InvalidInputError
    );
    await expect(fetchGroup('https://hub.example', 'xyz', id('b'), { fetch })).rejects.toThrow(
      InvalidInputError
    );
  });
});
