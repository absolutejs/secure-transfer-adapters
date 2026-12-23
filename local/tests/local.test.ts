import { afterEach, describe, expect, test } from "bun:test";
import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  localProtectedReceiptStore,
  localSecureTransferRevocationStore,
  localSecureTransferStore,
} from "../src";

const roots: string[] = [];

afterEach(async () => {
  for (const root of roots.splice(0))
    await rm(root, { force: true, recursive: true });
});

const surface = async () => {
  const root = await mkdtemp(join(tmpdir(), "absolute-secure-transfer-"));
  roots.push(root);
  return { root, store: localSecureTransferStore({ root }) };
};

describe("local secure-transfer storage", () => {
  test("creates records atomically and never overwrites a collision", async () => {
    const { root, store } = await surface();
    expect(
      await store.putRecord({
        bytes: Uint8Array.of(1, 2, 3),
        expiresAt: 2_000,
        recordIndex: 0,
        transferId: "transfer-one",
      }),
    ).toBe("created");
    expect(
      await store.putRecord({
        bytes: Uint8Array.of(9),
        expiresAt: 3_000,
        recordIndex: 0,
        transferId: "transfer-one",
      }),
    ).toBe("exists");
    expect(
      await store.getRecord({ recordIndex: 0, transferId: "transfer-one" }),
    ).toEqual(Uint8Array.of(1, 2, 3));
    expect((await readdir(root)).join("\n")).not.toContain("transfer-one");
  });

  test("isolates opaque IDs and removes an entire transfer", async () => {
    const { store } = await surface();
    await expect(
      store.putRecord({
        bytes: Uint8Array.of(1),
        expiresAt: 2_000,
        recordIndex: -1,
        transferId: "../../escape",
      }),
    ).rejects.toThrow("recordIndex");
    await store.putRecord({
      bytes: Uint8Array.of(1),
      expiresAt: 2_000,
      recordIndex: 0,
      transferId: "../../still-contained",
    });
    await store.removeTransfer("../../still-contained");
    await store.removeTransfer("../../still-contained");
    expect(
      await store.getRecord({
        recordIndex: 0,
        transferId: "../../still-contained",
      }),
    ).toBeUndefined();
  });

  test("runs bounded, repeatable orphan cleanup without deleting live records", async () => {
    const { root, store } = await surface();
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
    const [transferDirectory] = await readdir(root);
    expect(transferDirectory).toBeDefined();
    await writeFile(
      join(root, transferDirectory!, ".tmp-100-interrupted"),
      Uint8Array.of(1),
    );

    let removed = 0;
    let result;
    let cursor: string | undefined;
    do {
      result = await store.sweepExpired({
        ...(cursor === undefined ? {} : { cursor }),
        expiresAtOrBefore: 500,
        maximumRecords: 1,
      });
      removed += result.removedRecords;
      cursor = result.cursor;
    } while (result.truncated);

    expect(removed).toBe(3);
    expect(
      await store.getRecord({ recordIndex: 0, transferId: "live" }),
    ).toEqual(Uint8Array.of(7));
  });
});

describe("local protected receipt storage", () => {
  test("serializes leases and enforces compare-and-swap versions", async () => {
    const { root } = await surface();
    const store = localProtectedReceiptStore({ root });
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
    expect(acquired).toMatchObject({ status: "acquired", version: "0" });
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
    expect(updated).toEqual({ status: "updated", version: "1" });
    expect(
      await store.update({
        expiresAt: 2_000,
        leaseExpiresAt: 1_200,
        leaseId: "agent-a",
        now: 1_002,
        protectedBytes: Uint8Array.of(10),
        receiptId: "receipt-one",
        version: "0",
      }),
    ).toEqual({ status: "conflict" });
  });

  test("runs cursor-based expired receipt cleanup", async () => {
    const { root } = await surface();
    const store = localProtectedReceiptStore({ root });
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

describe("local revocation storage", () => {
  test("creates opaque immutable tombstones and sweeps only ended retention", async () => {
    const { root } = await surface();
    const store = localSecureTransferRevocationStore({ root });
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
    expect(
      JSON.stringify(await readdir(root, { recursive: true })),
    ).not.toContain("private-transfer-id");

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
  });
});

describe("a root that isn't there is never an empty store", () => {
  const hash = new Uint8Array(32).fill(7);

  test("a revocation check on a missing root (an unmounted volume, a typo) throws instead of saying 'not revoked'", async () => {
    const { root } = await surface();
    const store = localSecureTransferRevocationStore({
      root: join(root, "not-mounted"),
    });
    expect(
      await store
        .has({ descriptorHash: hash, transferId: "transfer-one" })
        .catch((caught: unknown) => caught),
    ).toMatchObject({ name: "SecureTransferConfigurationError" });
  });

  test("record reads on a missing root throw instead of 'not found'", async () => {
    const { root } = await surface();
    const store = localSecureTransferStore({ root: join(root, "typo") });
    expect(
      await store
        .getRecord({ recordIndex: 0, transferId: "transfer-one" })
        .catch((caught: unknown) => caught),
    ).toMatchObject({ name: "SecureTransferConfigurationError" });
  });

  test("a root that exists with nothing revoked yet is still 'not revoked'", async () => {
    const { root } = await surface();
    const store = localSecureTransferRevocationStore({ root });
    expect(
      await store.has({ descriptorHash: hash, transferId: "transfer-one" }),
    ).toBe(false);
  });
});
test("overlapping sweeps count one removal and an old receipt lock is never stolen", async () => {
  const { root } = await surface();
  const options = {
    root,
    lockTimeoutMs: 1,
    lockRetryMs: 1,
    maximumLockAttempts: 5,
  };
  const store = localProtectedReceiptStore(options);
  await store.create({
    receiptId: "first",
    expiresAt: 10,
    protectedBytes: Uint8Array.of(1),
  });
  const dir = join(root, ".receipts");
  const file = (await readdir(dir)).find((x) => x.endsWith(".receipt.json"))!;
  const lock = join(dir, file.replace(".receipt.json", ".lock"));
  const { mkdir, utimes } = await import("node:fs/promises");
  await mkdir(lock);
  await utimes(lock, 1, 1);
  const sweep = () =>
    store.sweepExpiredReceipts({ expiresAtOrBefore: 20, maximumReceipts: 2 });
  await expect(sweep()).rejects.toThrow();
  expect(await readdir(dir)).toContain(file);
  await rm(lock, { recursive: true });
  const normal = localProtectedReceiptStore({ root });
  const results = await Promise.all(
    [1, 2].map(() =>
      normal.sweepExpiredReceipts({
        expiresAtOrBefore: 20,
        maximumReceipts: 2,
      }),
    ),
  );
  expect(results.reduce((n, r) => n + r.removedReceipts, 0)).toBe(1);
});
test("missing volume cannot confirm deletion", async () => {
  const { store, root } = await surface();
  await rm(root, { recursive: true });
  await expect(store.removeTransfer("missing")).rejects.toThrow();
});
