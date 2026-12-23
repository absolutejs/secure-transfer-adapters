import { SecureTransferProtocolError } from "@absolutejs/secure-transfer";
import {
  DeleteObjectCommand,
  HeadObjectCommand,
  type ListObjectsV2CommandOutput,
  type S3Client,
} from "@aws-sdk/client-s3";
type Storage = { bucket: string; client: Pick<S3Client, "send"> };
export function checkPage(
  page: ListObjectsV2CommandOutput,
  prefix: string,
  cursor: string | undefined,
  limit: number,
) {
  const keys = new Set<string>();
  if (
    typeof page.IsTruncated !== "boolean" ||
    (page.KeyCount !== undefined &&
      page.KeyCount !== (page.Contents ?? []).length) ||
    (!page.IsTruncated && page.NextContinuationToken !== undefined) ||
    (page.IsTruncated && !page.Contents?.length) ||
    (page.IsTruncated &&
      (!page.NextContinuationToken || page.NextContinuationToken === cursor)) ||
    (page.Contents ?? []).length > limit
  )
    throw new SecureTransferProtocolError("Incomplete S3 listing.");
  for (const { Key } of page.Contents ?? []) {
    if (!Key || !Key.startsWith(prefix) || keys.has(Key))
      throw new SecureTransferProtocolError("Unexpected S3 listing key.");
    keys.add(Key);
  }
}
export async function removeExact(
  options: Storage,
  key: string,
  version?: string,
) {
  if (!version || version === "*")
    throw new SecureTransferProtocolError(
      "Conditional deletion requires a specific ETag.",
    );
  await options.client.send(
    new DeleteObjectCommand({
      Bucket: options.bucket,
      Key: key,
      IfMatch: version,
    }),
  );
  try {
    await options.client.send(
      new HeadObjectCommand({ Bucket: options.bucket, Key: key }),
    );
  } catch (err) {
    if (
      err instanceof Error &&
      (err.name === "NoSuchKey" || err.name === "NotFound") &&
      (err as { $metadata?: { httpStatusCode?: number } }).$metadata
        ?.httpStatusCode === 404
    )
      return;
    throw err;
  }
  throw new SecureTransferProtocolError("S3 removal was not confirmed.");
}
