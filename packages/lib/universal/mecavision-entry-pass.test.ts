import { describe, expect, it } from 'vitest';

import { entryPassFromFragment, fragmentWithoutEntryPass } from './mecavision-entry-pass';

const PASS =
  'lp1.8d74bb22.envelope_abcdefghijklmnop.42.1795775400.AAECAwQFBgcICQoLDA0ODw.dSNvK7hu4ZtsYkFVN7Jah4bi7krw5XDdUCq7FbTWZcU';

describe('entryPassFromFragment', () => {
  it('reads the pass from the fragment, with or without the hash sign', () => {
    expect(entryPassFromFragment(`#lp=${PASS}`)).toBe(PASS);
    expect(entryPassFromFragment(`lp=${PASS}`)).toBe(PASS);
    expect(entryPassFromFragment(`#other=1&lp=${PASS}`)).toBe(PASS);
  });

  it('finds nothing in a fragment that carries no pass', () => {
    expect(entryPassFromFragment('')).toBeNull();
    expect(entryPassFromFragment('#')).toBeNull();
    expect(entryPassFromFragment('#field-12')).toBeNull();
    expect(entryPassFromFragment('#lp=')).toBeNull();
  });

  it('ignores a value that cannot be a pass', () => {
    expect(entryPassFromFragment('#lp=<script>')).toBeNull();
    expect(entryPassFromFragment('#lp=has%20space')).toBeNull();
    expect(entryPassFromFragment(`#lp=${'A'.repeat(600)}`)).toBeNull();
  });
});

describe('fragmentWithoutEntryPass', () => {
  it('removes the pass and keeps the rest', () => {
    expect(fragmentWithoutEntryPass(`#lp=${PASS}`)).toBe('');
    expect(fragmentWithoutEntryPass(`#other=1&lp=${PASS}`)).toBe('#other=1');
    expect(fragmentWithoutEntryPass('')).toBe('');
  });
});
