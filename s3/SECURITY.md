# Security policy

Report vulnerabilities privately through GitHub Security Advisories for
`absolutejs/secure-transfer-adapters`. Use a private bucket and credentials scoped
to the configured prefix. A bucket policy that requires conditional writes is
recommended as defense in depth.
Use separate IAM permissions for revocation policy state when possible. A
ciphertext-storage principal should not be able to delete live tombstones.
