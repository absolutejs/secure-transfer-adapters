# `@absolutejs/secure-transfer-local`

Local-filesystem `SecureTransferLifecycleStore` for development, tests, and
single-host deployments.

```ts
import {
  localProtectedReceiptStore,
  localSecureTransferRevocationStore,
  localSecureTransferStore,
} from "@absolutejs/secure-transfer-local";

const store = localSecureTransferStore({ root: "/srv/private/ciphertext" });
const receiptStore = localProtectedReceiptStore({
  root: "/srv/private/ciphertext",
});
const revocations = localSecureTransferRevocationStore({
  root: "/srv/private/policy",
});
```

Records are atomically installed with a same-filesystem hard link. Existing
records are never overwritten. Each record carries a private binary expiry
header so an interrupted write cannot leave ciphertext without cleanup data.

Run `sweepExpired()` on a schedule and repeat while `truncated` is true. The
adapter validates transfer IDs and never follows caller-controlled paths.
Expiry-stamped temporary writes are swept too, including partial files left by a
process crash before the atomic link.

The receipt store persists only bytes already protected by a
`SecureTransferReceiptProtector`. It uses cross-process lock directories, lease
expiry, version checks, and atomic rename. Run `sweepExpiredReceipts()` for
abandoned resumable-upload state.

The revocation store creates immutable SHA-256 descriptor tombstones without
placing transfer IDs in paths or plaintext files. Use a policy root protected
from ciphertext-storage credentials. Run `sweepExpiredRevocations()` repeatedly
with its cursor only after each tombstone's required retention has ended.

Create each `root` before the app starts. A file that isn't there means "not
stored" only when its root exists, so a missing root (a typo, or a volume that
isn't mounted yet) throws `SecureTransferConfigurationError`. It never makes a
revocation check answer "not revoked" or a read answer "not found".

## Secure Transfer 0.4

Use a shared transactional attachment ledger with live enrollment and conversation authorization. Keep the object and receipt namespace isolated per tenant. Restart unfinished 0.3 uploads under new IDs. Preserve protected completed receipts until expiry. Authenticate the current sender and epoch before activation. Only an authorized worker should run pending object cleanup.

## Migration to 0.4

Stop all earlier workers. Complete the Secure Transfer 0.5 inventory and assign separate private roots per tenant. Verify the correct volume is mounted before enabling writes and cleanup. A missing root cannot confirm transfer removal. Receipt sweeps acquire the same exclusive directory lock as other changes. The lock timeout bounds waiting. An old lock remains authoritative regardless of its age. To recover, stop the former worker, verify no filesystem operation remains, back up the receipt and remove only the reviewed lock directory offline. Retain the evidence with the operation record. Keep IDs permanently reserved.
