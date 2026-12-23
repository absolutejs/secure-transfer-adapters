import { describe, expect, test } from "bun:test";
import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  type S3Client,
} from "@aws-sdk/client-s3";
import {
  s3ProtectedReceiptStore,
  s3SecureTransferRevocationStore,
  s3SecureTransferStore,
} from "../src";

type Stored = {
  readonly body: Uint8Array;
  readonly etag: string;
  readonly metadata: Record<string, string>;
};

const fakeS3 = () => {
  const objects = new Map<string, Stored>();
  const commands: unknown[] = [];

  const send = async (command: unknown): Promise<unknown> => {
    commands.push(command);
    if (command instanceof PutObjectCommand) {
      const key = command.input.Key!;
      const current = objects.get(key);
      if (command.input.IfNoneMatch === "*" && current !== undefined)
        throw Object.assign(new Error("collision"), {
          $metadata: { httpStatusCode: 412 },
          name: "PreconditionFailed",
        });
      if (
        command.input.IfMatch !== undefined &&
        command.input.IfMatch !== current?.etag
      )
        throw Object.assign(new Error("version conflict"), {
          $metadata: { httpStatusCode: 412 },
          name: "PreconditionFailed",
        });
      if (
        command.input.IfNoneMatch === undefined &&
        command.input.IfMatch === undefined
      )
        throw new Error("conditional creation or update was not required");

      const etag = JSON.stringify(
        Buffer.from(command.input.Body as Uint8Array).toString("hex"),
      );
      objects.set(key, {
        body: new Uint8Array(command.input.Body as Uint8Array),
        etag,
        metadata: { ...(command.input.Metadata ?? {}) },
      });
      return { ETag: etag };
    }
    if (command instanceof GetObjectCommand) {
      const stored = objects.get(command.input.Key!);
      if (stored === undefined)
        throw Object.assign(new Error("missing"), {
          $metadata: { httpStatusCode: 404 },
          name: "NoSuchKey",
        });
      return {
        Body: { transformToByteArray: async () => stored.body.slice() },
        ETag: stored.etag,
        Metadata: stored.metadata,
      };
    }
    if (command instanceof HeadObjectCommand) {
      const stored = objects.get(command.input.Key!);
      if (stored === undefined)
        throw Object.assign(new Error("missing"), {
          $metadata: { httpStatusCode: 404 },
          name: "NotFound",
        });
      return { ETag: stored.etag, Metadata: stored.metadata };
    }
    if (command instanceof DeleteObjectCommand) {
      if (
        !command.input.IfMatch ||
        objects.get(command.input.Key!)?.etag !== command.input.IfMatch
      )
        throw Object.assign(Error("stale"), {
          $metadata: { httpStatusCode: 412 },
        });
      objects.delete(command.input.Key!);
      return {};
    }
    if (command instanceof ListObjectsV2Command) {
      const keys = [...objects.keys()]
        .filter((key) => key.startsWith(command.input.Prefix ?? ""))
        .sort();
      const token = command.input.ContinuationToken;
      const offset =
        token === undefined ? 0 : keys.findIndex((key) => key > token);
      const limit = command.input.MaxKeys ?? 1_000;
      const selected = offset < 0 ? [] : keys.slice(offset, offset + limit);
      const truncated = selected.length > 0 && selected.at(-1) !== keys.at(-1);
      return {
        Contents: selected.map((Key) => ({ Key })),
        IsTruncated: truncated,
        ...(truncated ? { NextContinuationToken: selected.at(-1) } : {}),
      };
    }
    throw new Error("unexpected command");
  };
  return {
    commands,
    objects,
    client: { send } as unknown as Pick<S3Client, "send">,
  };
};

describe("S3 secure-transfer storage", () => {
  test("uses a real conditional PutObject and never overwrites", async () => {
    const surface = fakeS3();
    const store = s3SecureTransferStore({
      bucket: "ciphertext",
      client: surface.client,
    });
    const input = {
      bytes: Uint8Array.of(1, 2, 3),
      expiresAt: 2_000,
      recordIndex: 0,
      transferId: "transfer-one",
    };
    expect(await store.putRecord(input)).toBe("created");
    expect(await store.putRecord({ ...input, bytes: Uint8Array.of(9) })).toBe(
      "exists",
    );
    expect(await store.getRecord(input)).toEqual(Uint8Array.of(1, 2, 3));
    const puts = surface.commands.filter(
      (command): command is PutObjectCommand =>
        command instanceof PutObjectCommand,
    );
    expect(puts.every((command) => command.input.IfNoneMatch === "*")).toBe(
      true,
    );
    expect(puts[0]?.input.Key).not.toContain("transfer-one");
  });

  test("retries a transient 409 without dropping the create condition", async () => {
    const surface = fakeS3();
    let conflicted = false;
    const client = {
      send: async (command: unknown) => {
        if (command instanceof PutObjectCommand && !conflicted) {
          conflicted = true;
          throw Object.assign(new Error("conditional conflict"), {
            $metadata: { httpStatusCode: 409 },
          });
        }
        return surface.client.send(command as never);
      },
    } as unknown as Pick<S3Client, "send">;
    const store = s3SecureTransferStore({ bucket: "ciphertext", client });
    expect(
      await store.putRecord({
        bytes: Uint8Array.of(1),
        expiresAt: 2_000,
        recordIndex: 0,
        transferId: "retry-me",
      }),
    ).toBe("created");
    expect(conflicted).toBe(true);
    const put = surface.commands.find(
      (command): command is PutObjectCommand =>
        command instanceof PutObjectCommand,
    );
    expect(put?.input.IfNoneMatch).toBe("*");
  });

  test("uses continuation cursors in repeatable cleanup drills", async () => {
    const surface = fakeS3();
    const store = s3SecureTransferStore({
      bucket: "ciphertext",
      client: surface.client,
      prefix: "private/",
    });
    for (const [transferId, expiresAt] of [
      ["expired-a", 100],
      ["expired-b", 200],
      ["live", 2_000],
    ] as const)
      await store.putRecord({
        bytes: Uint8Array.of(7),
        expiresAt,
        recordIndex: 0,
        transferId,
      });

    let cursor: string | undefined;
    let removed = 0;
    let result;
    do {
      result = await store.sweepExpired({
        ...(cursor === undefined ? {} : { cursor }),
        expiresAtOrBefore: 500,
        maximumRecords: 1,
      });
      cursor = result.cursor;
      removed += result.removedRecords;
    } while (result.truncated);

    expect(removed).toBe(2);
    expect(
      await store.getRecord({ recordIndex: 0, transferId: "live" }),
    ).toEqual(Uint8Array.of(7));
  });

  test("removes every paginated record for one transfer", async () => {
    const surface = fakeS3();
    const store = s3SecureTransferStore({
      bucket: "ciphertext",
      client: surface.client,
    });
    for (let recordIndex = 0; recordIndex < 3; recordIndex += 1)
      await store.putRecord({
        bytes: Uint8Array.of(recordIndex + 1),
        expiresAt: 2_000,
        recordIndex,
        transferId: "remove-me",
      });
    await store.putRecord({
      bytes: Uint8Array.of(9),
      expiresAt: 2_000,
      recordIndex: 0,
      transferId: "keep-me",
    });
    await store.removeTransfer("remove-me");
    await store.removeTransfer("remove-me");
    expect(
      await store.getRecord({ recordIndex: 0, transferId: "remove-me" }),
    ).toBeUndefined();
    expect(
      await store.getRecord({ recordIndex: 0, transferId: "keep-me" }),
    ).toEqual(Uint8Array.of(9));
  });
});

describe("S3 protected receipt storage", () => {
  test("uses ETag compare-and-swap for leases and updates", async () => {
    const surface = fakeS3();
    const store = s3ProtectedReceiptStore({
      bucket: "ciphertext",
      client: surface.client,
    });
    expect(
      await store.create({
        expiresAt: 2_000,
        protectedBytes: Uint8Array.of(7, 8),
        receiptId: "receipt-one",
      }),
    ).toBe("created");
    const acquired = await store.acquire({
      leaseExpiresAt: 1_100,
      leaseId: "agent-a",
      now: 1_000,
      receiptId: "receipt-one",
    });
    expect(acquired).toMatchObject({ status: "acquired" });
    expect(
      await store.acquire({
        leaseExpiresAt: 1_100,
        leaseId: "agent-b",
        now: 1_000,
        receiptId: "receipt-one",
      }),
    ).toEqual({ status: "busy" });
    if (acquired.status !== "acquired") throw new Error("receipt not acquired");
    const updated = await store.update({
      expiresAt: 2_000,
      leaseExpiresAt: 1_200,
      leaseId: "agent-a",
      now: 1_001,
      protectedBytes: Uint8Array.of(9),
      receiptId: "receipt-one",
      version: acquired.version,
    });
    expect(updated.status).toBe("updated");
    expect(
      await store.update({
        expiresAt: 2_000,
        leaseExpiresAt: 1_200,
        leaseId: "agent-a",
        now: 1_002,
        protectedBytes: Uint8Array.of(10),
        receiptId: "receipt-one",
        version: acquired.version,
      }),
    ).toEqual({ status: "conflict" });
    const conditionalUpdates = surface.commands.filter(
      (command): command is PutObjectCommand =>
        command instanceof PutObjectCommand &&
        command.input.IfMatch !== undefined,
    );
    expect(conditionalUpdates.length).toBeGreaterThanOrEqual(2);
  });

  test("runs cursor-based expired receipt cleanup", async () => {
    const surface = fakeS3();
    const store = s3ProtectedReceiptStore({
      bucket: "ciphertext",
      client: surface.client,
    });
    for (const [receiptId, expiresAt] of [
      ["expired-a", 100],
      ["expired-b", 200],
      ["live", 2_000],
    ] as const)
      await store.create({
        expiresAt,
        protectedBytes: Uint8Array.of(1),
        receiptId,
      });
    let cursor: string | undefined;
    let removed = 0;
    let result;
    do {
      result = await store.sweepExpiredReceipts({
        ...(cursor === undefined ? {} : { cursor }),
        expiresAtOrBefore: 500,
        maximumReceipts: 1,
      });
      cursor = result.cursor;
      removed += result.removedReceipts;
    } while (result.truncated);
    expect(removed).toBe(2);
    expect(
      await store.acquire({
        leaseExpiresAt: 1_100,
        leaseId: "agent",
        now: 1_000,
        receiptId: "live",
      }),
    ).toMatchObject({ status: "acquired" });
  });
});

describe("S3 revocation storage", () => {
  test("uses immutable conditional tombstones and repeatable retention sweeps", async () => {
    const surface = fakeS3();
    const store = s3SecureTransferRevocationStore({
      bucket: "policy",
      client: surface.client,
    });
    const expiredHash = new Uint8Array(32).fill(1);
    const liveHash = new Uint8Array(32).fill(2);
    expect(
      await store.put({
        descriptorHash: expiredHash,
        retainUntil: 500,
        revokedAt: 100,
        transferId: "private-transfer-id",
      }),
    ).toBe("created");
    expect(
      await store.put({
        descriptorHash: expiredHash,
        retainUntil: 900,
        revokedAt: 200,
        transferId: "private-transfer-id",
      }),
    ).toBe("exists");
    await store.put({
      descriptorHash: liveHash,
      retainUntil: 2_000,
      revokedAt: 100,
      transferId: "live-transfer",
    });
    expect(
      await store.has({
        descriptorHash: expiredHash,
        transferId: "private-transfer-id",
      }),
    ).toBe(true);
    await expect(
      store.has({
        descriptorHash: expiredHash,
        transferId: "wrong-transfer",
      }),
    ).rejects.toThrow("binding does not match");

    let cursor: string | undefined;
    let removed = 0;
    let result;
    do {
      result = await store.sweepExpiredRevocations({
        ...(cursor === undefined ? {} : { cursor }),
        maximumRevocations: 1,
        retainUntilOrBefore: 1_000,
      });
      cursor = result.cursor;
      removed += result.removedRevocations;
    } while (result.truncated);
    expect(removed).toBe(1);
    expect(
      await store.has({
        descriptorHash: liveHash,
        transferId: "live-transfer",
      }),
    ).toBe(true);
    const tombstonePuts = surface.commands.filter(
      (command): command is PutObjectCommand =>
        command instanceof PutObjectCommand &&
        command.input.Key?.endsWith(".revocation") === true,
    );
    expect(
      tombstonePuts.every((command) => command.input.IfNoneMatch === "*"),
    ).toBe(true);
    expect(JSON.stringify([...surface.objects.keys()])).not.toContain(
      "live-transfer",
    );
  });
});

describe("a bucket that can't be read is never an empty store", () => {
  const goneBucket = () => {
    const sent: string[] = [];
    const client = {
      send: async (command: unknown) => {
        sent.push((command as object).constructor.name);
        // HEAD has no error body: S3 answers a missing bucket with a bare
        // 404 "NotFound", the same as a missing object. GET names it.
        if (command instanceof HeadObjectCommand)
          throw Object.assign(new Error("missing"), {
            $metadata: { httpStatusCode: 404 },
            name: "NotFound",
          });
        throw Object.assign(new Error("The specified bucket does not exist"), {
          $metadata: { httpStatusCode: 404 },
          name: "NoSuchBucket",
        });
      },
    } as unknown as Pick<S3Client, "send">;
    return { client, sent };
  };
  const hash = new Uint8Array(32).fill(7);

  test("a revocation check on a deleted bucket throws instead of saying 'not revoked'", async () => {
    const { client, sent } = goneBucket();
    const store = s3SecureTransferRevocationStore({ bucket: "policy", client });
    const error = await store
      .has({ descriptorHash: hash, transferId: "transfer-one" })
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({ name: "SecureTransferConfigurationError" });
    expect(sent).toEqual(["GetObjectCommand"]);
  });

  test("record and receipt reads on a deleted bucket throw instead of 'not found'", async () => {
    const { client } = goneBucket();
    const records = s3SecureTransferStore({ bucket: "ciphertext", client });
    expect(
      await records
        .getRecord({ recordIndex: 0, transferId: "transfer-one" })
        .catch((caught: unknown) => caught),
    ).toMatchObject({ name: "SecureTransferConfigurationError" });
  });

  test("a missing tombstone in a bucket that exists is still 'not revoked'", async () => {
    const store = s3SecureTransferRevocationStore({
      bucket: "policy",
      client: fakeS3().client,
    });
    expect(
      await store.has({ descriptorHash: hash, transferId: "transfer-one" }),
    ).toBe(false);
  });
});
test("cleanup refuses unrelated keys and incomplete pages before deletion", async () => {
  for (const page of [
    {
      Contents: [{ Key: "other/0000000000000000.record" }],
      IsTruncated: false,
    },
    { Contents: [], IsTruncated: true },
    {},
  ]) {
    let deletes = 0;
    const client = {
      send: async (command: unknown) => {
        if (command instanceof DeleteObjectCommand) deletes++;
        return page;
      },
    } as unknown as Pick<S3Client, "send">;
    const store = s3SecureTransferStore({ bucket: "fixture", client });
    await expect(store.removeTransfer("one")).rejects.toThrow();
    expect(deletes).toBe(0);
  }
});
test("competing receipt workers cannot both lease identical protected bytes", async () => {
  const s = fakeS3();
  const store = s3ProtectedReceiptStore({ bucket: "b", client: s.client });
  const receiptId = "claim";
  await store.create({
    receiptId,
    protectedBytes: Uint8Array.of(7),
    expiresAt: 1000,
  });
  const claims = await Promise.all(
    ["one", "two"].map((leaseId) =>
      store.acquire({ receiptId, now: 100, leaseId, leaseExpiresAt: 200 }),
    ),
  );
  expect(claims.filter((r) => r.status === "acquired")).toHaveLength(1);
  expect(claims.filter((r) => r.status === "busy")).toHaveLength(1);
  const acquired = claims.find((r) => r.status === "acquired");
  if (acquired?.status === "acquired")
    expect(acquired.protectedBytes).toEqual(Uint8Array.of(7));
});
test("cleanup rejects unconfirmed deletes and out-of-scope sweep pages", async () => {
  const s = fakeS3();
  const client = {
    send: async (c: unknown) =>
      c instanceof DeleteObjectCommand ? {} : s.client.send(c as never),
  } as unknown as Pick<S3Client, "send">;
  const store = s3SecureTransferStore({ bucket: "b", client });
  await store.putRecord({
    bytes: Uint8Array.of(1),
    expiresAt: 20,
    recordIndex: 0,
    transferId: "a",
  });
  await expect(store.removeTransfer("a")).rejects.toThrow();
  let heads = 0;
  const invalid = {
    send: async (c: unknown) => {
      if (c instanceof HeadObjectCommand) heads++;
      return { IsTruncated: false, Contents: [{ Key: "foreign/file.record" }] };
    },
  } as unknown as Pick<S3Client, "send">;
  await expect(
    s3SecureTransferStore({ bucket: "b", client: invalid }).sweepExpired({
      expiresAtOrBefore: 30,
      maximumRecords: 1,
    }),
  ).rejects.toThrow();
  expect(heads).toBe(0);
});
test("the installed SDK serializes conditional deletion without a network request", async () => {
  const { S3Client } = await import("@aws-sdk/client-s3");
  let match: string | undefined;
  const sdk = new S3Client({
    region: "us-east-1",
    credentials: { accessKeyId: "fixture", secretAccessKey: "fixture" },
    maxAttempts: 1,
    requestHandler: {
      handle: async (request: { headers: Record<string, string> }) => {
        match = request.headers["if-match"];
        return {
          response: { statusCode: 204, headers: {}, body: new Uint8Array() },
        };
      },
    },
  });
  try {
    await sdk.send(
      new DeleteObjectCommand({
        Bucket: "fixture",
        Key: "record",
        IfMatch: '"expected"',
      }),
    );
    expect(match).toBe('"expected"');
  } finally {
    sdk.destroy();
  }
});
