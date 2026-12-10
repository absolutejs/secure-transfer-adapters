# Changelog

## 0.2.2

- Certify compatibility with `@absolutejs/secure-transfer@0.3.x` attachment
  replacement while retaining the same adapter contracts.

## 0.2.1

- Fail closed when a stored descriptor tombstone does not match the requested
  transfer binding.

## 0.2.0

- Add immutable, opaque local revocation tombstones bound to descriptor and
  transfer hashes.
- Add bounded, cursor-based revocation-retention drills.

## 0.1.0

- Add protected resumable-receipt persistence with cross-process leases,
  compare-and-swap versions, atomic state replacement, and stale-lock recovery.
- Add bounded expiry drills for abandoned receipts.

## 0.0.1

- Add atomic, create-only local record storage.
- Add opaque transfer paths and embedded expiry framing.
- Add bounded, cursor-based cleanup sweeps, including interrupted temporary files.
