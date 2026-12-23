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
  type SecureTransferRevocationLifecycleStore,
} from "@absolutejs/secure-transfer";

export type S3SecureTransferRevocationStoreOptions = {
  readonly bucket: string;
  readonly client: Pick<S3Client, "send">;
  readonly id?: string;
  readonly maximumConditionalRetries?: number;
  /** Key namespace. Defaults to `secure-transfer-revocations/`. */
  readonly prefix?: string;
};

const RETAIN_UNTIL = "absolutejs-retain-until-ms";
const REVOKED_AT = "absolutejs-revoked-at-ms";
const TRANSFER_HASH = "absolutejs-transfer-hash";

const requireText = (value: string, name: string): void => {
  if (value.trim().length === 0)
    throw new SecureTransferConfigurationError(`${name} must not be empty.`);
};

const requireTime = (value: number, name: string): void => {
  if (!Number.isSafeInteger(value) || value < 1)
    throw new SecureTransferProtocolError(
      `${name} must be a positive safe integer.`,
    );
};

const requireHash = (value: Uint8Array): string => {
  if (value.length !== 32)
    throw new SecureTransferProtocolError(
      "descriptorHash must contain exactly 32 bytes.",
    );
  return Buffer.from(value).toString("hex");
};

const transferHash = (transferId: string): string => {
  const bytes = new TextEncoder().encode(transferId).length;
  if (bytes < 1 || bytes > 512)
    throw new SecureTransferProtocolError(
      "transferId must contain between 1 and 512 UTF-8 bytes.",
    );
  return createHash("sha256").update(transferId).digest("hex");
};

const isStatus = (error: unknown, status: number): boolean =>
  typeof error === "object" &&
  error !== null &&
  "$metadata" in error &&
  typeof error.$metadata === "object" &&
  error.$metadata !== null &&
  "httpStatusCode" in error.$metadata &&
  error.$metadata.httpStatusCode === status;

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

const isPreconditionFailed = (error: unknown): boolean =>
  isStatus(error, 412) ||
  (error instanceof Error && error.name === "PreconditionFailed");

const normalizePrefix = (prefix: string): string => {
  const trimmed = prefix.replace(/^\/+|\/+$/gu, "");
  return trimmed.length === 0 ? "" : `${trimmed}/`;
};

export const s3SecureTransferRevocationStore = (
  options: S3SecureTransferRevocationStoreOptions,
): SecureTransferRevocationLifecycleStore => {
  requireText(options.bucket, "bucket");
  const id = options.id ?? "secure-transfer-revocations.s3";
  requireText(id, "store id");
  const prefix = normalizePrefix(
    options.prefix ?? "secure-transfer-revocations/",
  );
  const maximumConditionalRetries = options.maximumConditionalRetries ?? 2;
  if (
    !Number.isSafeInteger(maximumConditionalRetries) ||
    maximumConditionalRetries < 0 ||
    maximumConditionalRetries > 10
  )
    throw new SecureTransferConfigurationError(
      "maximumConditionalRetries must be an integer between 0 and 10.",
    );
  const keyFor = (descriptorHash: Uint8Array) =>
    `${prefix}${requireHash(descriptorHash)}.revocation`;

  return Object.freeze({
    id,
    has: async ({ descriptorHash, transferId }) => {
      try {
        // GET, not HEAD: a HEAD error has no body, so a missing bucket and a
        // missing tombstone both arrive as a bare 404 "NotFound". GET names
        // them (NoSuchBucket, NoSuchKey), and tombstones are empty.
        const head = await options.client.send(
          new GetObjectCommand({
            Bucket: options.bucket,
            Key: keyFor(descriptorHash),
          }),
        );
        await head.Body?.transformToByteArray();
        if (head.Metadata?.[TRANSFER_HASH] !== transferHash(transferId))
          throw new SecureTransferProtocolError(
            "Revocation tombstone transfer binding does not match.",
          );
        return true;
      } catch (error) {
        // Never "not revoked" because the store can't be read.
        if (isMissingBucket(error)) throw missingBucket(options.bucket, error);
        if (isNotFound(error)) return false;
        throw error;
      }
    },
    put: async ({ descriptorHash, retainUntil, revokedAt, transferId }) => {
      requireTime(retainUntil, "retainUntil");
      requireTime(revokedAt, "revokedAt");
      if (retainUntil < revokedAt)
        throw new SecureTransferProtocolError(
          "retainUntil must not precede revokedAt.",
        );
      for (let attempt = 0; ; attempt += 1) {
        try {
          await options.client.send(
            new PutObjectCommand({
              Body: new Uint8Array(),
              Bucket: options.bucket,
              IfNoneMatch: "*",
              Key: keyFor(descriptorHash),
              Metadata: {
                [RETAIN_UNTIL]: String(retainUntil),
                [REVOKED_AT]: String(revokedAt),
                [TRANSFER_HASH]: transferHash(transferId),
              },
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
    sweepExpiredRevocations: async ({
      cursor,
      maximumRevocations,
      retainUntilOrBefore,
    }) => {
      requireTime(retainUntilOrBefore, "retainUntilOrBefore");
      if (!Number.isSafeInteger(maximumRevocations) || maximumRevocations < 1)
        throw new SecureTransferProtocolError(
          "maximumRevocations must be a positive safe integer.",
        );
      const page = await options.client.send(
        new ListObjectsV2Command({
          Bucket: options.bucket,
          ...(cursor === undefined ? {} : { ContinuationToken: cursor }),
          MaxKeys: maximumRevocations,
          Prefix: prefix,
        }),
      );
      checkPage(page, prefix, cursor, maximumRevocations);
      let examinedRevocations = 0;
      let removedRevocations = 0;
      for (const object of page.Contents ?? []) {
        if (object.Key === undefined || !object.Key.endsWith(".revocation"))
          continue;
        if (
          !/^[a-f0-9]{64}\.revocation$/u.test(object.Key.slice(prefix.length))
        )
          throw new SecureTransferProtocolError("Unexpected S3 object name.");
        examinedRevocations += 1;
        try {
          const head = await options.client.send(
            new HeadObjectCommand({
              Bucket: options.bucket,
              Key: object.Key,
            }),
          );
          const retainUntil = Number(head.Metadata?.[RETAIN_UNTIL]);
          if (!Number.isSafeInteger(retainUntil) || retainUntil < 1)
            throw new SecureTransferProtocolError(
              `S3 revocation ${object.Key} lacks valid retention metadata.`,
            );
          if (retainUntil <= retainUntilOrBefore) {
            await removeExact(options, object.Key, head.ETag);
            removedRevocations += 1;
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
        examinedRevocations,
        removedRevocations,
        truncated,
      };
    },
  });
};
