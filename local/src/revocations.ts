import { createHash, randomUUID } from "node:crypto";
import {
  link,
  mkdir,
  readFile,
  readdir,
  unlink,
  writeFile,
} from "node:fs/promises";
import { join, resolve } from "node:path";
import {
  SecureTransferConfigurationError,
  SecureTransferProtocolError,
  type SecureTransferRevocationLifecycleStore,
} from "@absolutejs/secure-transfer";
import { requireRoot } from "./root";

export type LocalSecureTransferRevocationStoreOptions = {
  readonly id?: string;
  /** Private directory controlled by this process. */
  readonly root: string;
};

type StoredRevocation = {
  readonly descriptorHash: string;
  readonly retainUntil: number;
  readonly revokedAt: number;
  readonly transferHash: string;
};

const SUFFIX = ".revocation";

const requireHash = (value: Uint8Array): string => {
  if (value.length !== 32)
    throw new SecureTransferProtocolError(
      "descriptorHash must contain exactly 32 bytes.",
    );
  return Buffer.from(value).toString("hex");
};

const requireTime = (value: number, name: string): void => {
  if (!Number.isSafeInteger(value) || value < 1)
    throw new SecureTransferProtocolError(
      `${name} must be a positive safe integer.`,
    );
};

const transferHash = (transferId: string): string => {
  const bytes = new TextEncoder().encode(transferId).length;
  if (bytes < 1 || bytes > 512)
    throw new SecureTransferProtocolError(
      "transferId must contain between 1 and 512 UTF-8 bytes.",
    );
  return createHash("sha256").update(transferId).digest("hex");
};

const parse = (bytes: Uint8Array): StoredRevocation => {
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new SecureTransferProtocolError(
      "Stored revocation tombstone is invalid JSON.",
    );
  }
  if (
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value) ||
    Object.keys(value).sort().join(",") !==
      "descriptorHash,retainUntil,revokedAt,transferHash" ||
    !("descriptorHash" in value) ||
    typeof value.descriptorHash !== "string" ||
    !/^[a-f0-9]{64}$/u.test(value.descriptorHash) ||
    !("transferHash" in value) ||
    typeof value.transferHash !== "string" ||
    !/^[a-f0-9]{64}$/u.test(value.transferHash) ||
    !("retainUntil" in value) ||
    !Number.isSafeInteger(value.retainUntil) ||
    Number(value.retainUntil) < 1 ||
    !("revokedAt" in value) ||
    !Number.isSafeInteger(value.revokedAt) ||
    Number(value.revokedAt) < 1
  )
    throw new SecureTransferProtocolError(
      "Stored revocation tombstone has an invalid shape.",
    );
  return value as StoredRevocation;
};

export const localSecureTransferRevocationStore = (
  options: LocalSecureTransferRevocationStoreOptions,
): SecureTransferRevocationLifecycleStore => {
  if (options.root.trim().length === 0)
    throw new SecureTransferConfigurationError("root must not be empty.");
  const configuredRoot = resolve(options.root);
  const root = join(configuredRoot, ".revocations");
  const id = options.id ?? "secure-transfer-revocations.local";
  if (id.trim().length === 0)
    throw new SecureTransferConfigurationError("store id must not be empty.");
  const pathFor = (descriptorHash: Uint8Array) =>
    join(root, `${requireHash(descriptorHash)}${SUFFIX}`);

  return Object.freeze({
    id,
    has: async ({ descriptorHash, transferId }) => {
      try {
        const stored = parse(
          new Uint8Array(await readFile(pathFor(descriptorHash))),
        );
        if (stored.transferHash !== transferHash(transferId))
          throw new SecureTransferProtocolError(
            "Revocation tombstone transfer binding does not match.",
          );
        return true;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") {
          // Never "not revoked" because the store isn't there.
          await requireRoot(configuredRoot);
          return false;
        }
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
      await mkdir(root, { recursive: true, mode: 0o700 });
      const destination = pathFor(descriptorHash);
      const temporary = join(root, `.tmp-${randomUUID()}`);
      const bytes = new TextEncoder().encode(
        JSON.stringify({
          descriptorHash: requireHash(descriptorHash),
          retainUntil,
          revokedAt,
          transferHash: transferHash(transferId),
        }),
      );
      try {
        await writeFile(temporary, bytes, { flag: "wx", mode: 0o600 });
        try {
          await link(temporary, destination);
          return "created" as const;
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code === "EEXIST")
            return "exists" as const;
          throw error;
        }
      } finally {
        await unlink(temporary).catch(() => undefined);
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
      const names = await readdir(root).catch(async (error: unknown) => {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
        await requireRoot(configuredRoot);
        return [];
      });
      const eligible = names
        .filter(
          (name) =>
            /^[a-f0-9]{64}\.revocation$/u.test(name) &&
            (cursor === undefined || name > cursor),
        )
        .sort();
      const selected = eligible.slice(0, maximumRevocations);
      let removedRevocations = 0;
      for (const name of selected) {
        const path = join(root, name);
        try {
          if (
            parse(new Uint8Array(await readFile(path))).retainUntil <=
            retainUntilOrBefore
          ) {
            await unlink(path);
            removedRevocations += 1;
          }
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
        }
      }
      const truncated = eligible.length > selected.length;
      return {
        ...(truncated && selected.at(-1) !== undefined
          ? { cursor: selected.at(-1) }
          : {}),
        examinedRevocations: selected.length,
        removedRevocations,
        truncated,
      };
    },
  });
};
