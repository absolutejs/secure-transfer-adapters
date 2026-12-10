# Security policy

Report vulnerabilities privately through GitHub Security Advisories for
`absolutejs/secure-transfer-adapters`. The configured root must be private to the
application process; do not let untrusted users create symlinks or files inside it.
Keep revocation policy state in a separately permissioned root when possible;
deleting a tombstone early can restore future fetches for a cooperating client.
