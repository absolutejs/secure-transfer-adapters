# Changelog

## 0.2.2

- Certify compatibility with `@absolutejs/secure-transfer@0.3.x` attachment
  replacement while retaining the same adapter contracts.

## 0.2.1

- Fail closed when a stored descriptor tombstone does not match the requested
  transfer binding.

## 0.2.0

- Add immutable S3/R2 revocation tombstones using conditional creation and
  opaque descriptor-hash keys.
- Add bounded, continuation-based revocation-retention drills.

## 0.1.0

- Add opaque resumable-receipt persistence using ETag leases and conditional
  compare-and-swap updates.
- Add completion tombstones and bounded expiry drills for abandoned receipts.

## 0.0.1

- Add conditional `PutObject` storage for AWS S3 and Cloudflare R2.
- Add collision and transient conflict handling without unconditional writes.
- Add bounded, cursor-based cleanup sweeps.
