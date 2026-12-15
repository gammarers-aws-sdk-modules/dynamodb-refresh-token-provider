/**
 * DynamoDB `N` decimal text.
 *
 * Matched before `Number` so words such as `NaN` and `not-a-number` are not both collapsed to `NaN`.
 */
const DYNAMODB_NUMBER_TEXT = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/;

/**
 * Whether `value` is a plain object.
 *
 * @param value - Candidate attribute or cancellation reason.
 * @returns `true` when `value` is a non-null object and not an array.
 */
const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * Reads a finite number from a Document Client value or a raw DynamoDB `N` attribute.
 *
 * `CancellationReasons[].Item` stays in AttributeValue form. A plain number is accepted
 * so an already-unmarshalled item still counts.
 *
 * @param value - Attribute as returned on the cancellation item.
 * @returns The number when it is finite. `undefined` when the attribute is not a number.
 */
const finiteNumberAttribute = (value: unknown): number | undefined => {
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      return undefined;
    }
    return value;
  }
  if (!isRecord(value) || !('N' in value)) {
    return undefined;
  }
  const raw = value.N;
  if (typeof raw !== 'string' || !DYNAMODB_NUMBER_TEXT.test(raw)) {
    return undefined;
  }
  const parsed = Number(raw);
  if (!Number.isFinite(parsed)) {
    return undefined;
  }
  return parsed;
};

/**
 * Item returned for one canceled `TransactWriteItems` action.
 *
 * @param error - `TransactionCanceledException` from `TransactWriteItems`.
 * @param index - Index into `CancellationReasons`.
 * @returns The reason's `Item` when it is a plain object.
 */
export const cancellationReasonItem = (
  error: Error,
  index: number,
): Record<string, unknown> | undefined => {
  if (!('CancellationReasons' in error) || !Array.isArray(error.CancellationReasons)) {
    return undefined;
  }
  const reason: unknown = error.CancellationReasons[index];
  if (!isRecord(reason) || !('Item' in reason) || !isRecord(reason.Item)) {
    return undefined;
  }
  return reason.Item;
};

/**
 * Reads one finite timestamp from a condition-failure item.
 *
 * @param item - `CancellationReasons` item, when DynamoDB returned one.
 * @param name - Attribute name (`revokedAt` or `rotatedAt`).
 * @returns Unix seconds, or `undefined` when the attribute is absent or not a finite number.
 */
const conditionFailureEpoch = (
  item: Record<string, unknown> | undefined,
  name: string,
): number | undefined => {
  if (item === undefined || !(name in item)) {
    return undefined;
  }
  return finiteNumberAttribute(item[name]);
};

/**
 * `revokedAt` from a current-token condition failure, when that attribute is a finite number.
 *
 * A concurrent revoke and a concurrent rotate fail the same condition. Numeric `revokedAt`
 * means the revoke won. `0` is included because the attribute exists.
 *
 * @param item - `CancellationReasons` item for the current token, when DynamoDB returned one.
 * @returns Unix seconds, or `undefined` when `revokedAt` is absent or not a finite number.
 */
export const conditionFailureRevokedAt = (
  item: Record<string, unknown> | undefined,
): number | undefined => conditionFailureEpoch(item, 'revokedAt');

/**
 * `rotatedAt` from a current-token condition failure, when that attribute is a finite number.
 *
 * Used to decide whether that rotate still falls inside `reuseGraceSeconds`.
 *
 * @param item - `CancellationReasons` item for the current token, when DynamoDB returned one.
 * @returns Unix seconds, or `undefined` when `rotatedAt` is absent or not a finite number.
 */
export const conditionFailureRotatedAt = (
  item: Record<string, unknown> | undefined,
): number | undefined => conditionFailureEpoch(item, 'rotatedAt');
