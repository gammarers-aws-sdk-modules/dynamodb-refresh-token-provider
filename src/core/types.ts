import type { DynamoDBClientConfig } from '@aws-sdk/client-dynamodb';
import type { DynamoDBDocumentClient, marshallOptions, unmarshallOptions } from '@aws-sdk/lib-dynamodb';

/** Unix timestamp in whole seconds. */
export type EpochSec = number;

/**
 * Pass-through to {@link DynamoDBDocumentClient.from} `translateConfig` (marshall / unmarshall options).
 */
export type DocumentClientTranslateConfig = {
  /** Options for marshalling JavaScript values to DynamoDB attribute values. */
  marshallOptions?: marshallOptions;
  /** Options for unmarshalling DynamoDB attribute values to JavaScript values. */
  unmarshallOptions?: unmarshallOptions;
};

/**
 * Store configuration for the DynamoDB refresh token provider.
 * Included in {@link DynamodbRefreshTokenProviderOptions}; also the third argument of the deprecated
 * positional constructor.
 *
 * Token lifetime (`ttlDays` or `ttlSeconds`) drives both logical expiration (`expiresAt`) and the
 * DynamoDB TTL attribute (`ttl`) written on Put / Transact. When both are set, `ttlSeconds` takes
 * precedence. Session revocation options (`sessionIdIndexName`, `revokeSessionOnReuse`) require a
 * GSI whose partition key is `sessionId`. Subject-wide revocation (`subjectIdIndexName`,
 * {@link RefreshTokenStore.revokeSubject}) requires a GSI whose partition key is `subjectId`.
 * Those queries stamp token rows the index already contains. `revokeSession` and `revokeSubject`
 * also write marker rows (`sess#…`, `sub#…`) that `issue` and `rotate` check in the same
 * transaction, so a token the GSI has not indexed yet cannot stay active.
 * Pass `documentClient` to reuse an existing document client, or `clientConfig` to configure the
 * client this provider constructs. Those two options are mutually exclusive.
 */
export type StoreOptions = {
  /**
   * Refresh token lifetime in days (added to `now` when computing `expiresAt` / `ttl`).
   * Ignored when {@link StoreOptions.ttlSeconds} is set.
   * @defaultValue 60
   */
  ttlDays?: number;

  /**
   * Refresh token lifetime in seconds (added to `now` when computing `expiresAt` / `ttl`).
   * Takes precedence over {@link StoreOptions.ttlDays} when both are set.
   */
  ttlSeconds?: number;

  /**
   * Number of random bytes used when generating opaque refresh tokens.
   * @defaultValue 32
   */
  tokenBytes?: number;

  /**
   * Pass-through to {@link DynamoDBDocumentClient.from} `translateConfig` (e.g. `removeUndefinedValues`).
   * Ignored when {@link StoreOptions.documentClient} is set.
   */
  translateConfig?: DocumentClientTranslateConfig;

  /**
   * Partition key prefix for DynamoDB items; full `pk` is `prefix` + SHA-256 hex of the token.
   * @defaultValue `'rt#'`
   */
  pkPrefix?: string;

  /**
   * Whether to use strongly consistent reads on `GetItem`.
   * @defaultValue true
   */
  consistentRead?: boolean;

  /**
   * Custom DynamoDB API endpoint (e.g. LocalStack or DynamoDB Local).
   * When omitted, the AWS SDK resolves the endpoint for the region (including FIPS, dual-stack, and China partitions).
   * Applied when this provider constructs the client. Ignored when {@link StoreOptions.documentClient} is set.
   * Overridden by `endpoint` on {@link StoreOptions.clientConfig} when both are set.
   */
  endpoint?: string;

  /**
   * Existing document client. Commands are sent through this client.
   * The provider does not construct `DynamoDBClient` or call `DynamoDBDocumentClient.from`.
   * `clientConfig`, `endpoint`, `translateConfig`, and `region` are not applied.
   * Mutually exclusive with {@link StoreOptions.clientConfig}.
   * Use this to share a client, including one created from an X-Ray-wrapped `DynamoDBClient`.
   */
  documentClient?: DynamoDBDocumentClient;

  /**
   * Config for the internally constructed `DynamoDBClient` (credentials, retries, request handler, and so on).
   * `region`, {@link StoreOptions.endpoint}, and the default `NodeHttpHandler` (connection timeout
   * 5 seconds, request timeout 30 seconds) are the base; fields on this object override them.
   * `requestHandler` here replaces that default handler.
   * Mutually exclusive with {@link StoreOptions.documentClient}.
   */
  clientConfig?: DynamoDBClientConfig;

  /**
   * DynamoDB GSI name whose partition key attribute is `sessionId` (String).
   * Required for {@link RefreshTokenStore.revokeSession} and for `revokeSessionOnReuse`.
   * `KEYS_ONLY` projection is sufficient.
   * @defaultValue `'sessionId-index'`
   */
  sessionIdIndexName?: string;

  /**
   * DynamoDB GSI name whose partition key attribute is `subjectId` (String).
   * Required for {@link RefreshTokenStore.revokeSubject} (e.g. logout all devices, password change).
   * `KEYS_ONLY` projection is sufficient.
   * @defaultValue `'subjectId-index'`
   */
  subjectIdIndexName?: string;

  /**
   * When true, {@link RefreshTokenStore.rotate} calls {@link RefreshTokenStore.revokeSession}
   * for the token’s `sessionId` and `subjectId` before throwing {@link DynamodbRefreshTokenProviderReusedError}.
   * Aligns with OAuth 2.0 BCP refresh-token family revocation on reuse detection.
   * @defaultValue false
   */
  revokeSessionOnReuse?: boolean;

  /**
   * Seconds after `rotatedAt` during which presenting that token again is not reuse.
   *
   * {@link RefreshTokenStore.rotate} inserts another token for the same subject and session.
   * The presented row's `rotatedAt` stays put, so the window does not move, and the earlier
   * successor stays valid. `0` disables the window. A retry in the same second is reuse.
   * @defaultValue 0
   */
  reuseGraceSeconds?: number;
};

/**
 * Options for the recommended {@link DynamodbRefreshTokenProvider} constructor form:
 * the table name plus every {@link StoreOptions} field.
 */
export type DynamodbRefreshTokenProviderOptions = StoreOptions & {
  /** DynamoDB table name for refresh token items. */
  tableName: string;

  /**
   * AWS region for the client this provider constructs.
   * When omitted, the AWS SDK resolves it (e.g. `AWS_REGION`, shared config, or the Lambda runtime).
   * Overridden by `region` on {@link StoreOptions.clientConfig} when both are set.
   * Ignored when {@link StoreOptions.documentClient} is set.
   */
  region?: string;
};

/** Parameters for {@link RefreshTokenStore.issue}. */
export type IssueParams = {
  /** Subject (user) identifier to associate with the token. */
  subjectId: string;
  /** Session identifier to associate with the token. */
  sessionId: string;
  /** Clock override for tests; defaults to `new Date()`. */
  now?: Date;
  /**
   * Cancels this issue, including every DynamoDB request it has not sent yet.
   * When the signal is already aborted, or a request fails after it aborts, the call throws
   * {@link DynamodbRefreshTokenProviderAbortError}.
   */
  abortSignal?: AbortSignal;
};

/** Result of {@link RefreshTokenStore.issue}. */
export type IssueResult = {
  /** Opaque refresh token string (plaintext; only a hash is stored at rest). */
  refreshToken: string;
  /** Logical expiration time as Unix seconds (same value written to `expiresAt` / `ttl`). */
  refreshTokenExpiresAt: EpochSec;
};

/** Parameters for {@link RefreshTokenStore.rotate}. */
export type RotateParams = {
  /** Current refresh token from the client. */
  refreshToken: string;
  /** Clock override for tests; defaults to `new Date()`. */
  now?: Date;
  /**
   * Cancels this rotate, including the reuse cascade into {@link RefreshTokenStore.revokeSession}.
   * When the signal is already aborted, or a request fails after it aborts, the call throws
   * {@link DynamodbRefreshTokenProviderAbortError}.
   */
  abortSignal?: AbortSignal;
};

/** Result of {@link RefreshTokenStore.rotate}. */
export type RotateResult = {
  /** Subject identifier from the rotated token row. */
  subjectId: string;
  /** Session identifier from the rotated token row. */
  sessionId: string;
  /** New opaque refresh token after rotation. */
  refreshToken: string;
  /** Logical expiration of the new token as Unix seconds. */
  refreshTokenExpiresAt: EpochSec;
};

/** Parameters for {@link RefreshTokenStore.revoke}. */
export type RevokeParams = {
  /** Refresh token to revoke. */
  refreshToken: string;
  /** Clock override for tests; defaults to `new Date()`. */
  now?: Date;
  /**
   * Cancels this revoke, including the token-row update when it has not been sent yet.
   * When the signal is already aborted, or the update fails after it aborts, the call throws
   * {@link DynamodbRefreshTokenProviderAbortError}.
   */
  abortSignal?: AbortSignal;
};

/** Parameters for {@link RefreshTokenStore.revokeSession}. */
export type RevokeSessionParams = {
  /** Session whose refresh token rows should all be revoked. */
  sessionId: string;
  /**
   * When set, only this subject in the session is revoked.
   * The marker key is `sess#<sessionId>#<subjectId>` instead of `sess#<sessionId>`.
   * Also applied as an `UpdateItem` condition on each token row (not a GSI filter), so a
   * `KEYS_ONLY` session GSI is sufficient.
   */
  subjectId?: string;
  /** Clock override for tests; defaults to `new Date()`. */
  now?: Date;
  /**
   * Cancels this session revoke, including marker and token updates that have not been sent yet.
   * Writes that already succeeded stay. The call throws {@link DynamodbRefreshTokenProviderAbortError}
   * and does not return `revokedCount`.
   */
  abortSignal?: AbortSignal;
};

/** Result of {@link RefreshTokenStore.revokeSession}. */
export type RevokeSessionResult = {
  /**
   * Number of token rows successfully updated with `revokedAt` in this call.
   * The session marker write is not included.
   */
  revokedCount: number;
};

/** Parameters for {@link RefreshTokenStore.revokeSubject}. */
export type RevokeSubjectParams = {
  /** Subject (user) whose refresh token rows should all be revoked across every session. */
  subjectId: string;
  /** Clock override for tests; defaults to `new Date()`. */
  now?: Date;
  /**
   * Cancels this subject revoke, including the generation update and token updates that have not been sent yet.
   * Writes that already succeeded stay. The call throws {@link DynamodbRefreshTokenProviderAbortError}
   * and does not return `revokedCount`.
   */
  abortSignal?: AbortSignal;
};

/** Result of {@link RefreshTokenStore.revokeSubject}. */
export type RevokeSubjectResult = {
  /**
   * Number of token rows successfully updated with `revokedAt` in this call.
   * The subject generation increment is not included.
   */
  revokedCount: number;
};

/**
 * DynamoDB item shape for a stored refresh token (hash-keyed by `pk`).
 *
 * `expiresAt` is used for application-level validation; `ttl` is the DynamoDB TTL
 * attribute for asynchronous item deletion (enable TTL on the table for attribute `ttl`).
 */
export type TokenRecord = {
  /** Partition key: prefix + SHA-256 hex of the plaintext token. */
  pk: string;
  /** Subject (user) identifier; partition key of the subject GSI used by {@link RefreshTokenStore.revokeSubject}. */
  subjectId: string;
  /**
   * Session identifier. Partition key of the session GSI used by
   * {@link RefreshTokenStore.revokeSession}.
   */
  sessionId: string;
  /** Row creation time as Unix seconds. */
  createdAt: EpochSec;
  /** Logical expiration time as Unix seconds. */
  expiresAt: EpochSec;
  /**
   * DynamoDB TTL attribute (Unix seconds). Set on write; table TTL must target this attribute name.
   */
  ttl: EpochSec;
  /** Time the token was rotated, if applicable. */
  rotatedAt?: EpochSec | null;
  /** Partition key of the successor token after rotation. */
  replacedByPk?: string | null;
  /** Time the token was revoked, if applicable. */
  revokedAt?: EpochSec | null;
  /**
   * Subject generation copied from `sub#<subjectId>` when the token was issued.
   * `rotate` copies this value onto the successor. Absent on rows written before
   * generation tracking; those are generation 0.
   */
  subjectGeneration?: number | null;
};

/**
 * Persistence abstraction for opaque refresh tokens: issue, rotate, revoke, session revoke, and subject revoke.
 */
export interface RefreshTokenStore {
  /**
   * Creates a new refresh token row and returns the plaintext token.
   *
   * Fails when the session marker (`sess#<sessionId>`) or the session-subject marker
   * (`sess#<sessionId>#<subjectId>`) has `revokedAt` set. The new row stores the current
   * subject generation from `sub#<subjectId>` (0 when that marker is absent).
   *
   * @param params - Subject, session, optional clock, and optional `abortSignal`.
   * @returns Plaintext token and expiration as Unix seconds.
   * @throws {@link DynamodbRefreshTokenProviderRevokedError} When the session or the session-subject pair is revoked.
   * @throws {@link DynamodbRefreshTokenProviderInvalidError} When a revocation marker has an unexpected attribute type.
   * @throws {@link DynamodbRefreshTokenProviderAbortError} When `params.abortSignal` is aborted.
   */
  issue(params: IssueParams): Promise<IssueResult>;

  /**
   * Validates the current token, marks it rotated, inserts the successor row, and returns the new token.
   *
   * When {@link StoreOptions.reuseGraceSeconds} is greater than 0 and `rotatedAt` is within that
   * many seconds, this inserts another token instead of reporting reuse. The presented row's
   * `rotatedAt` stays unchanged, and the earlier successor stays valid.
   *
   * When reuse is detected and {@link StoreOptions.revokeSessionOnReuse} is enabled, the
   * implementation may revoke the whole session before throwing.
   *
   * @param params - Current token, optional clock, and optional `abortSignal`.
   * @returns Subject, session, new token, and new expiration.
   * @throws {@link DynamodbRefreshTokenProviderInvalidError} When the token is invalid, no row exists, or the
   *   stored row is malformed.
   * @throws {@link DynamodbRefreshTokenProviderExpiredError} When `expiresAt` is not after `now`.
   * @throws {@link DynamodbRefreshTokenProviderRevokedError} When the token row has `revokedAt` set,
   *   the session or session-subject marker is revoked, or the token's subject generation is stale.
   *   A revocation `ConditionCheck` failure inside the transaction is the same error, as is a
   *   current-token condition failure when the returned item has numeric `revokedAt`
   *   (a concurrent `revoke`). Session revocation does not run for that failure.
   * @throws {@link DynamodbRefreshTokenProviderReusedError} When the token was already rotated outside
   *   `reuseGraceSeconds`, or the current token's condition failed during rotation and the returned
   *   item has no numeric `revokedAt` and is outside that window (a concurrent rotate, or the item
   *   was not returned). May include `subjectId` / `sessionId` from the store row.
   * @throws {@link DynamodbRefreshTokenProviderRotateError} When the transaction was canceled for
   *   another reason (throttling, a transaction conflict, or a successor insert failure), including
   *   a grace reissue. The presented token is not consumed and may be retried.
   * @throws {@link DynamodbRefreshTokenProviderAbortError} When `params.abortSignal` is aborted.
   */
  rotate(params: RotateParams): Promise<RotateResult>;

  /**
   * Sets `revokedAt` on the token row. Idempotent if the row does not exist.
   *
   * Does not change DynamoDB TTL (`ttl`); cleanup still follows the value from issue/rotate.
   *
   * @param params - Token to revoke, optional clock, and optional `abortSignal`.
   * @returns `true` after a successful update or no-op when the item is absent.
   * @throws {@link DynamodbRefreshTokenProviderInvalidError} When the token string format is invalid.
   * @throws {@link DynamodbRefreshTokenProviderAbortError} When `params.abortSignal` is aborted.
   */
  revoke(params: RevokeParams): Promise<true>;

  /**
   * Revokes a session (OAuth 2.0 BCP family revocation).
   *
   * Writes `revokedAt` on `sess#<sessionId>`, or on `sess#<sessionId>#<subjectId>` when `subjectId`
   * is set, before querying the session GSI. The marker is the strongly consistent authority.
   * The GSI sweep stamps `revokedAt` on token rows the index already returns. `revokedCount` counts
   * those token updates only.
   *
   * Requires a DynamoDB GSI whose partition key is `sessionId` (see {@link StoreOptions.sessionIdIndexName}).
   * Optional `subjectId` is enforced on each base-table token update condition.
   *
   * @param params - Session id, optional subject filter, optional clock, and optional `abortSignal`.
   * @returns Count of token rows updated with `revokedAt`.
   * @throws {@link DynamodbRefreshTokenProviderAbortError} When `params.abortSignal` is aborted.
   *   Marker and token writes that already succeeded stay, and `revokedCount` is not returned.
   */
  revokeSession(params: RevokeSessionParams): Promise<RevokeSessionResult>;

  /**
   * Revokes every current refresh token for a subject
   * (logout all devices, password change, account suspension).
   *
   * Increments `generation` on `sub#<subjectId>` before querying the subject GSI. Later `issue`
   * calls store the new generation and succeed. Tokens that still carry the previous generation
   * fail `rotate`. The GSI sweep stamps `revokedAt` on token rows the index already returns.
   * `revokedCount` counts those token updates only.
   *
   * Requires a DynamoDB GSI whose partition key is `subjectId` (see {@link StoreOptions.subjectIdIndexName}).
   *
   * @param params - Subject id, optional clock, and optional `abortSignal`.
   * @returns Count of token rows updated with `revokedAt`.
   * @throws {@link DynamodbRefreshTokenProviderAbortError} When `params.abortSignal` is aborted.
   *   The generation update and token writes that already succeeded stay, and `revokedCount` is not returned.
   */
  revokeSubject(params: RevokeSubjectParams): Promise<RevokeSubjectResult>;
}
