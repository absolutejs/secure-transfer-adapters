import { checkPage, removeExact } from "./deletion";
import { createHash } from "node:crypto";
import {
  GetObjectCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  type S3Client,
} from "@aws-sdk/client-s3";
import {
  SecureTransferConfigurationError,
  SecureTransferProtocolError,
  type SecureTransferLifecycleStore,
} from "@absolutejs/secure-transfer";

export { s3ProtectedReceiptStore } from "./receipts";
export { s3SecureTransferRevocationStore } from "./revocations";
export type { S3SecureTransferRevocationStoreOptions } from "./revocations";

export type S3SecureTransferStoreOptions = {
  readonly bucket: string;
  readonly client: Pick<S3Client, "send">;
  readonly id?: string;
  /** Retries for S3's transient 409 conditional-write conflict. Default 2. */
  readonly maximumConditionalRetries?: number;
  /** Key namespace. Defaults to `secure-transfer/`. */
  readonly prefix?: string;
};

const EXPIRY_METADATA = "absolutejs-expiry-ms";
const RECORD_SUFFIX = ".record";

const requireText = (value: string, name: string): void => {
  if (value.trim().length === 0)
    throw new SecureTransferConfigurationError(`${name} must not be empty.`);
};

const requireTransferId = (transferId: string): void => {
  const bytes = new TextEncoder().encode(transferId).length;
  if (bytes < 1 || bytes > 512)
    throw new SecureTransferProtocolError(
      "transferId must contain between 1 and 512 UTF-8 bytes.",
    );
};

const requireRecordIndex = (recordIndex: number): void => {
  if (!Number.isSafeInteger(recordIndex) || recordIndex < 0)
    throw new SecureTransferProtocolError(
      "recordIndex must be a non-negative safe integer.",
    );
};

const requirePositiveInteger = (value: number, name: string): void => {
  if (!Number.isSafeInteger(value) || value < 1)
    throw new SecureTransferProtocolError(
      `${name} must be a positive safe integer.`,
    );
};

const isStatus = (error: unknown, status: number): boolean =>
  typeof error === "object" &&
  error !== null &&
  "$metadata" in error &&
  typeof error.$metadata === "object" &&
  error.$metadata !== null &&
  "httpStatusCode" in error.$metadata &&
  error.$metadata.httpStatusCode === status;

const isPreconditionFailed = (error: unknown): boolean =>
  isStatus(error, 412) ||
  (error instanceof Error && error.name === "PreconditionFailed");

/* A missing bucket answers 404 too: it must never read as "this object isn't
 * there", or a deleted or misnamed bucket makes every revocation check say
 * "not revoked". */
const isMissingBucket = (error: unknown): boolean =>
  error instanceof Error && error.name === "NoSuchBucket";

const isNotFound = (error: unknown): boolean =>
  !isMissingBucket(error) &&
  (isStatus(error, 404) ||
    (error instanceof Error &&
      (error.name === "NoSuchKey" || error.name === "NotFound")));

const missingBucket = (bucket: string, error: unknown) =>
  new SecureTransferConfigurationError(
    `S3 bucket ${bucket} does not exist or is not reachable with these credentials.`,
    { cause: error },
  );

const normalizePrefix = (prefix: string): string => {
  const trimmed = prefix.replace(/^\/+|\/+$/gu, "");
  return trimmed.length === 0 ? "" : `${trimmed}/`;
};

const transferHash = (transferId: string): string => {
  requireTransferId(transferId);
  return createHash("sha256").update(transferId).digest("hex");
};

const transferPrefix = (prefix: string, transferId: string): string =>
  `${prefix}${transferHash(transferId)}/`;

const recordKey = (
  prefix: string,
  transferId: string,
  recordIndex: number,
): string => {
  requireRecordIndex(recordIndex);
  return `${transferPrefix(prefix, transferId)}${recordIndex
    .toString()
    .padStart(16, "0")}${RECORD_SUFFIX}`;
};

export const s3SecureTransferStore = (
  options: S3SecureTransferStoreOptions,
): SecureTransferLifecycleStore => {
  requireText(options.bucket, "bucket");
  const id = options.id ?? "secure-transfer.s3";
  requireText(id, "store id");
  const prefix = normalizePrefix(options.prefix ?? "secure-transfer/");
  const maximumConditionalRetries = options.maximumConditionalRetries ?? 2;
  if (
    !Number.isSafeInteger(maximumConditionalRetries) ||
    maximumConditionalRetries < 0 ||
    maximumConditionalRetries > 10
  )
    throw new SecureTransferConfigurationError(
      "maximumConditionalRetries must be an integer between 0 and 10.",
    );

  return Object.freeze({
    id,
    getRecord: async ({ recordIndex, transferId }) => {
      try {
        const output = await options.client.send(
          new GetObjectCommand({
            Bucket: options.bucket,
            Key: recordKey(prefix, transferId, recordIndex),
          }),
        );
        if (output.Body === undefined)
          throw new SecureTransferProtocolError(
            "S3 returned a secure-transfer record without a body.",
          );
        return new Uint8Array(await output.Body.transformToByteArray());
      } catch (error) {
        if (isMissingBucket(error)) throw missingBucket(options.bucket, error);
        if (isNotFound(error)) return undefined;
        throw error;
      }
    },
    putRecord: async ({ bytes, expiresAt, recordIndex, transferId }) => {
      requirePositiveInteger(expiresAt, "expiresAt");
      if (bytes.length === 0)
        throw new SecureTransferProtocolError(
          "Ciphertext record must not be empty.",
        );
      for (let attempt = 0; ; attempt += 1) {
        try {
          await options.client.send(
            new PutObjectCommand({
              Body: bytes,
              Bucket: options.bucket,
              IfNoneMatch: "*",
              Key: recordKey(prefix, transferId, recordIndex),
              Metadata: { [EXPIRY_METADATA]: String(expiresAt) },
            }),
          );
          return "created" as const;
        } catch (error) {
          if (isPreconditionFailed(error)) return "exists" as const;
          if (isStatus(error, 409) && attempt < maximumConditionalRetries)
            continue;
          throw error;
        }
      }
    },
    removeTransfer: async (transferId) => {
      const scope = transferPrefix(prefix, transferId);
      const seen = new Set<string>();
      let cursor: string | undefined;
      do {
        const page = await options.client.send(
          new ListObjectsV2Command({
            Bucket: options.bucket,
            ...(cursor === undefined ? {} : { ContinuationToken: cursor }),
            Prefix: scope,
          }),
        );
        if (
          typeof page.IsTruncated !== "boolean" ||
          (page.IsTruncated &&
            (!page.NextContinuationToken ||
              seen.has(page.NextContinuationToken)))
        )
          throw new SecureTransferProtocolError(
            "Incomplete or repeated S3 cleanup listing.",
          );
        if (page.NextContinuationToken) seen.add(page.NextContinuationToken);
        const listed = page.Contents ?? [];
        for (const { Key } of listed)
          if (
            !Key ||
            !Key.startsWith(scope) ||
            !/^\d{16}\.record$/.test(Key.slice(scope.length))
          )
            throw new SecureTransferProtocolError(
              "Unexpected key in S3 cleanup listing.",
            );
        checkPage(page, scope, cursor, 1000);
        for (const object of listed) {
          const key = object.Key!;
          const head = await options.client.send(
            new HeadObjectCommand({ Bucket: options.bucket, Key: key }),
          );
          await removeExact(options, key, head.ETag);
        }
        cursor = page.IsTruncated ? page.NextContinuationToken : undefined;
        if (page.IsTruncated && cursor === undefined)
          throw new SecureTransferProtocolError(
            "S3 returned a truncated listing without a continuation token.",
          );
      } while (cursor !== undefined);
      const final = await options.client.send(
        new ListObjectsV2Command({
          Bucket: options.bucket,
          Prefix: scope,
          MaxKeys: 1,
        }),
      );
      checkPage(final, scope, undefined, 1);
      if (final.IsTruncated || final.Contents?.length || final.KeyCount)
        throw new SecureTransferProtocolError("Transfer prefix is not empty.");
    },
    sweepExpired: async ({ cursor, expiresAtOrBefore, maximumRecords }) => {
      requirePositiveInteger(expiresAtOrBefore, "expiresAtOrBefore");
      requirePositiveInteger(maximumRecords, "maximumRecords");
      const page = await options.client.send(
        new ListObjectsV2Command({
          Bucket: options.bucket,
          ...(cursor === undefined ? {} : { ContinuationToken: cursor }),
          MaxKeys: maximumRecords,
          Prefix: prefix,
        }),
      );
      checkPage(page, prefix, cursor, maximumRecords);
      let examinedRecords = 0;
      let removedRecords = 0;
      for (const object of page.Contents ?? []) {
        if (object.Key === undefined || !object.Key.endsWith(RECORD_SUFFIX))
          continue;
        if (
          !/^[a-f0-9]{64}\/\d{16}\.record$/u.test(
            object.Key.slice(prefix.length),
          )
        )
          throw new SecureTransferProtocolError("Unexpected S3 object name.");
        examinedRecords += 1;
        try {
          const head = await options.client.send(
            new HeadObjectCommand({
              Bucket: options.bucket,
              Key: object.Key,
            }),
          );
          const expiryText = head.Metadata?.[EXPIRY_METADATA];
          const expiry = expiryText === undefined ? NaN : Number(expiryText);
          if (!Number.isSafeInteger(expiry) || expiry < 1)
            throw new SecureTransferProtocolError(
              `S3 record ${object.Key} is missing valid expiry metadata.`,
            );
          if (expiry <= expiresAtOrBefore) {
            await removeExact(options, object.Key, head.ETag);
            removedRecords += 1;
          }
        } catch (error) {
          if (!isNotFound(error)) throw error;
        }
      }
      const truncated = page.IsTruncated === true;
      if (truncated && page.NextContinuationToken === undefined)
        throw new SecureTransferProtocolError(
          "S3 returned a truncated listing without a continuation token.",
        );
      return {
        ...(truncated ? { cursor: page.NextContinuationToken } : {}),
        examinedRecords,
        removedRecords,
        truncated,
      };
    },
  });
};
