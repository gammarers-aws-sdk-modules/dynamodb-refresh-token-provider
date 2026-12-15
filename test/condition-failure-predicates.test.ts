import {
  cancellationReasonItem,
  conditionFailureRevokedAt,
  conditionFailureRotatedAt,
} from '../src/core/condition-failure-predicates';

const canceled = (reasons: unknown): Error =>
  Object.assign(new Error('tx'), { CancellationReasons: reasons });

describe('cancellationReasonItem', () => {
  it('returns undefined when CancellationReasons is absent', () => {
    expect(cancellationReasonItem(new Error('tx'), 0)).toBeUndefined();
  });

  it.each([
    ['not an array', canceled('nope')],
    ['undefined reasons', canceled(undefined)],
    ['null reason', canceled([null])],
    ['string reason', canceled(['x'])],
    ['missing item', canceled([{ Code: 'ConditionalCheckFailed' }])],
    ['null item', canceled([{ Item: null }])],
    ['array item', canceled([{ Item: [] }])],
    ['string item', canceled([{ Item: 'x' }])],
    ['missing index', canceled([])],
  ] as const)('returns undefined for %s', (_label, error) => {
    expect(cancellationReasonItem(error, 0)).toBeUndefined();
  });

  it('returns the item object', () => {
    const item = { revokedAt: { N: '1' } };
    expect(cancellationReasonItem(canceled([{ Item: item }]), 0)).toBe(item);
  });
});

describe('conditionFailureRevokedAt', () => {
  it.each([
    [undefined, undefined],
    [{}, undefined],
    [{ rotatedAt: { N: '1' } }, undefined],
    [{ revokedAt: 1 }, 1],
    [{ revokedAt: 0 }, 0],
    [{ revokedAt: 1.5 }, 1.5],
    [{ revokedAt: Number.NaN }, undefined],
    [{ revokedAt: Number.POSITIVE_INFINITY }, undefined],
    [{ revokedAt: Number.NEGATIVE_INFINITY }, undefined],
    [{ revokedAt: { N: '15' } }, 15],
    [{ revokedAt: { N: '0' } }, 0],
    [{ revokedAt: { N: '-2' } }, -2],
    [{ revokedAt: { N: '1.5' } }, 1.5],
    [{ revokedAt: { N: '1e2' } }, 100],
    [{ revokedAt: { N: '1e309' } }, undefined],
    [{ revokedAt: { N: 'NaN' } }, undefined],
    [{ revokedAt: { N: 'not-a-number' } }, undefined],
    [{ revokedAt: { N: 'Infinity' } }, undefined],
    [{ revokedAt: { N: '-Infinity' } }, undefined],
    [{ revokedAt: { N: '' } }, undefined],
    [{ revokedAt: { N: '01' } }, undefined],
    [{ revokedAt: { S: '1' } }, undefined],
    [{ revokedAt: { N: 1 } }, undefined],
    [{ revokedAt: { NULL: true } }, undefined],
    [{ revokedAt: null }, undefined],
    [{ revokedAt: ['1'] }, undefined],
  ] as const)('conditionFailureRevokedAt(%j) is %j', (item, expected) => {
    expect(conditionFailureRevokedAt(item)).toBe(expected);
  });
});

describe('conditionFailureRotatedAt', () => {
  it.each([
    [undefined, undefined],
    [{ revokedAt: { N: '1' } }, undefined],
    [{ rotatedAt: 4 }, 4],
    [{ rotatedAt: { N: '9' } }, 9],
    [{ rotatedAt: { N: 'NaN' } }, undefined],
  ] as const)('conditionFailureRotatedAt(%j) is %j', (item, expected) => {
    expect(conditionFailureRotatedAt(item)).toBe(expected);
  });
});
