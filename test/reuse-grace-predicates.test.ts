import { isWithinReuseGrace } from '../src/core/reuse-grace-predicates';

describe('isWithinReuseGrace', () => {
  it.each([
    [100, 100, 0, false],
    [70, 100, 0, false],
    [100, 100, 30, true],
    [70, 100, 30, true],
    [69, 100, 30, false],
    [105, 100, 30, true],
    [100, 100, -1, false],
  ] as const)('isWithinReuseGrace(%j, %j, %j) is %s', (rotatedAt, nowSec, graceSeconds, expected) => {
    expect(isWithinReuseGrace(rotatedAt, nowSec, graceSeconds)).toBe(expected);
  });
});