# `@absolutejs/secure-transfer-s3`

AWS SDK storage adapter for `@absolutejs/secure-transfer`. It also works with
S3-compatible services such as Cloudflare R2 when the SDK client is configured
with that service's endpoint and credentials.

```ts
import { S3Client } from "@aws-sdk/client-s3";
import {
  s3ProtectedReceiptStore,
  s3SecureTransferRevocationStore,
  s3SecureTransferStore,
} from "@absolutejs/secure-transfer-s3";

const store = s3SecureTransferStore({
  bucket: "private-ciphertext",
  client: new S3Client({ region: "us-east-1" }),
  prefix: "secure-transfer/",
});
const receiptStore = s3ProtectedReceiptStore({
  bucket: "private-ciphertext",
  client: new S3Client({ region: "us-east-1" }),
  prefix: "secure-transfer/",
});
const revocations = s3SecureTransferRevocationStore({
  bucket: "trusted-transfer-policy",
  client: new S3Client({ region: "us-east-1" }),
});
```

Writes use `If-None-Match: *`; a precondition failure becomes `"exists"` and is
never retried as an unconditional write. Transient `409` conflicts are retried
with the condition still attached, following AWS guidance. Configure bucket
lifecycle expiration as defense in depth, and run `sweepExpired()` with its
continuation cursor for a testable application-level cleanup path.

Protected receipts use ETags as compare-and-swap versions. Lease acquisition and
checkpoint updates use `If-Match`; creation uses `If-None-Match: *`. Completion
first installs a conditional tombstone so a stale resumer cannot revive state,
then removes it. Run `sweepExpiredReceipts()` for abandoned receipt state.

A bucket that doesn't exist, or can't be seen with these credentials, throws
`SecureTransferConfigurationError`. It is never read as an empty store. Revocation
checks use `GetObject` on the empty tombstone, not `HeadObject`. A HEAD error has
no body, so S3 can't tell a missing bucket from a missing tombstone there.

Revocation tombstones use conditional create-only writes, opaque SHA-256 keys,
and required-retention metadata. Prefer a separately permissioned policy bucket;
download authorization fails safely only when clients can trust this state. Run
`sweepExpiredRevocations()` until its cursor is exhausted after retention ends.

Cloud credentials and paid object storage are bring-your-own. Managed credentials
and scheduled lifecycle operations belong in AbsoluteJS PaaS.

## Secure Transfer 0.4

Use a shared transactional attachment ledger with live enrollment and conversation authorization. Keep the object and receipt namespace isolated per tenant. Restart unfinished 0.3 uploads under new IDs. Preserve protected completed receipts until expiry. Authenticate the current sender and epoch before activation. Only an authorized worker should run pending object cleanup.

## Migration to 0.4

Stop all previous clients and sweepers. Review the Secure Transfer 0.5 inventory and isolate prefixes per tenant. Use @aws-sdk/client-s3 3.1095.0 or a later compatible 3.x release. Require a backend and SDK that enforce If-Match on DeleteObject and PutObject, return version-specific ETags and provide strongly consistent listing and reads. Verify a mismatched conditional delete leaves a disposable test object intact before enabling production. A successful delete must also pass a follow-up absence check. The worker checks the exact prefix again before returning capacity. Object versions, retention locks and delete markers can still consume provider storage.

Existing unframed receipts remain readable. Every new receipt write adds a fresh 16-byte prefix and a format marker in metadata, including changes to lease ownership. All readers must upgrade together. Preserve metadata on backup and restore. Never downgrade a live namespace or reuse receipt IDs. Restart unfinished uploads with new IDs after the core inventory review.
