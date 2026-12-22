import { stat } from "node:fs/promises";
import { SecureTransferConfigurationError } from "@absolutejs/secure-transfer";

/**
 * A file that isn't there means "not stored" only when the configured root
 * is. A typo in the path, or a volume that isn't mounted, would otherwise make
 * every revocation check say "not revoked" and every read say "not found".
 * Called only after a read found nothing, so the common path pays nothing.
 */
export const requireRoot = async (root: string) => {
  try {
    const found = await stat(root);
    if (found.isDirectory()) return;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code !== "ENOENT" && code !== "ENOTDIR") throw error;
    throw new SecureTransferConfigurationError(
      "The secure-transfer root does not exist: check the path, and that its volume is mounted.",
      { cause: error },
    );
  }
  throw new SecureTransferConfigurationError(
    "The secure-transfer root is not a directory.",
  );
};
