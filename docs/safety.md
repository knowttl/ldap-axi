# Safety and permissions

## Directory boundary

v1 has no write commands yet, so it only reads and requires only directory read access.
It implements no add, modify, modifyDN, rename, move, delete, password-set, password-reset, or write-capable extended operation.
This is a missing feature, not a fixed rule.
No flag or environment setting unlocks writes today because there are none to unlock, and `LDAP_AXI_READ_ONLY=false` changes nothing.
`setup` writes only the explicitly selected local agent integration.
The sealed client admits only read operations and allowlisted controls and extended operations; see the [authoritative design](design/v1.md#3-read-only-posture-and-client-enforcement).

## Permission matrix

| Operation | Required permission or credential |
| --- | --- |
| Configured home, entry, user, group, computer and membership reads | Read access to selected base, entries, and attributes; no directory administrator role required |
| `server` | Access to advertised rootDSE facts |
| Ambient authentication | Existing Kerberos cache on Linux or signed-in domain context on Windows |
| Simple authentication | Directory identity permitted to bind and read |
| Offline commands and help | Local configuration access only; no directory permission |
| `setup` | Write access to selected local agent configuration |

Every connected invocation uses one authentication exchange with no retry or password fallback.
A failed AD bind can increment lockout counters; inspect configuration offline before connecting.
Directory requests and authentication go only to the selected server; referrals are reported without being chased.

## Transport and credentials

TLS verification stays enabled by default.
`--ca-file` appends to Node's bundled trust roots; `--ca-only` replaces them.
`NODE_EXTRA_CA_CERTS` extends Node's store and must be set before starting Node.
Keep verification enabled rather than using `--tls-no-verify`.
Simple bind over unprotected LDAP requires `--insecure-plaintext`; anonymous access requires `--anonymous`.
Plain `ldap://` GSSAPI requires confidentiality and needs no plaintext override.
LDAPS/StartTLS GSSAPI uses verified TLS with channel binding and no SASL security layer.

Passwords come only from environment or file SecretRefs, never argv, inline config, or credential-bearing URLs.
A stored password is sent only to the scheme, host and port stored beside it, over connection security no weaker than stored.
A caller-supplied `--url` for another server, `--ca-file` other than the stored one, or `--tls-no-verify` is refused with `CREDENTIAL_ORIGIN_MISMATCH` before the password is read.
To bind to another server with a password, create a profile for that server.
Resolved passwords are redacted; directory data and configured identities are output intentionally.
Secret attributes (`userPassword`, `unicodePwd`, LAPS passwords, `msDS-ManagedPassword`, BitLocker recovery keys and similar) follow the profile's `showSecrets` setting, or `LDAP_AXI_SHOW_SECRETS` for the environment profile.
Without it, naming `userPassword` or `unicodePwd` in `--attributes` is refused before any connection, and other secret attributes are requested as before but printed as `[REDACTED]` with one `secrets` notice.
With `showSecrets: true`, every secret attribute may be requested and the directory's access rules decide what is returned.
In a hosted run (`LDAP_AXI_HOSTED=1`) without the setting, output is exactly as in earlier releases: password attributes are refused and other secret attributes are shown.
The one exception: attribute names that only differ by spaces, options or a repeated `OID.` prefix from a wildcard or a password attribute, such as `" *"`, `"*;binary"`, `"+;binary"`, `"userPassword "`, `" userPassword"` and `"OID.2.5.4.35"`, are now refused in hosted runs too.
Outside hosted runs requested attribute names are also trimmed before they are matched in the output.
The `*` and `+` wildcards stay refused in every case.
Every attribute rule sees the name trimmed, without options and without any repeated `OID.` prefix, so `" *"`, `"*;binary"` and `"userPassword "` are refused too.
When the switch cannot be on for the selected profile, a password attribute is refused exactly as in earlier releases, before the configuration, the origin or any secret is checked.
While secret attributes are hidden, a `--filter` that compares one with a value, at any depth and also in an extensible match, is refused so that a value cannot be guessed letter by letter.
A presence test such as `(ms-Mcs-AdmPwd=*)` stays allowed, and an extensible match without an attribute is refused because it compares every attribute.

The secret attributes and their OIDs:

| Attribute | OID | Source |
|---|---|---|
| `userPassword` | 2.5.4.35 | RFC 4519 |
| `unicodePwd` | 1.2.840.113556.1.4.90 | Microsoft Learn, Active Directory schema |
| `ms-Mcs-AdmPwd` | 1.2.840.113556.1.8000.2554.50051.45980.28112.18903.35903.6685103.1224907.2.1 | MS-ADA2 |
| `msLAPS-Password` | 1.2.840.113556.1.6.44.1.2 | Windows LAPS schema reference, MS-ADA2 |
| `msLAPS-EncryptedPassword` | 1.2.840.113556.1.6.44.1.3 | Windows LAPS schema reference, MS-ADA2 |
| `msLAPS-EncryptedPasswordHistory` | 1.2.840.113556.1.6.44.1.4 | Windows LAPS schema reference, MS-ADA2 |
| `msLAPS-EncryptedDSRMPassword` | 1.2.840.113556.1.6.44.1.5 | Windows LAPS schema reference, MS-ADA2 |
| `msLAPS-EncryptedDSRMPasswordHistory` | 1.2.840.113556.1.6.44.1.6 | Windows LAPS schema reference, MS-ADA2 |
| `msDS-ManagedPassword` | 1.2.840.113556.1.4.2196 | Microsoft Learn, Active Directory schema |
| `msFVE-RecoveryPassword` | 1.2.840.113556.1.4.1964 | Microsoft Learn, Active Directory schema |
| `msFVE-KeyPackage` | 1.2.840.113556.1.4.1999 | Microsoft Learn, Active Directory schema |
| `msTPM-OwnerInformation` | 1.2.840.113556.1.4.1966 | Microsoft Learn, Active Directory schema |
| `unixUserPassword` | 1.2.840.113556.1.4.1910 | Microsoft Learn, Active Directory schema |
| `supplementalCredentials` | 1.2.840.113556.1.4.125 | Microsoft Learn, Active Directory schema |
| `trustAuthIncoming` | 1.2.840.113556.1.4.129 | Microsoft Learn, Active Directory schema |
| `trustAuthOutgoing` | 1.2.840.113556.1.4.135 | Microsoft Learn, Active Directory schema |
| `lmPwdHistory` | 1.2.840.113556.1.4.160 | Microsoft Learn, Active Directory schema |
| `ntPwdHistory` | 1.2.840.113556.1.4.94 | Microsoft Learn, Active Directory schema |
| `dBCSPwd` | 1.2.840.113556.1.4.55 | Microsoft Learn, Active Directory schema |
| `currentValue` | 1.2.840.113556.1.4.27 | Microsoft Learn, Active Directory schema |
| `priorValue` | 1.2.840.113556.1.4.100 | Microsoft Learn, Active Directory schema |
| `userPKCS12` | 2.16.840.1.113730.3.1.216 | RFC 2798 |
| `krbPrincipalKey` | 2.16.840.1.113719.1.301.4.39.1 | MIT Kerberos LDAP schema |
| `sambaNTPassword` | 1.3.6.1.4.1.7165.2.1.25 | Samba LDAP schema |
| `sambaLMPassword` | 1.3.6.1.4.1.7165.2.1.24 | Samba LDAP schema |
| `initialAuthIncoming` | 1.2.840.113556.1.4.539 | Microsoft Learn, Active Directory schema |
| `initialAuthOutgoing` | 1.2.840.113556.1.4.540 | Microsoft Learn, Active Directory schema |
| `msPKI-CredentialRoamingTokens` | 1.2.840.113556.1.4.2050 | Microsoft Learn, Active Directory schema |
| `msPKIDPAPIMasterKeys` | 1.2.840.113556.1.4.1893 | MS-ADA2 |
| `msPKIAccountCredentials` | 1.2.840.113556.1.4.1894 | MS-ADA2 |
| `msSFU30Password` | matched by name only | no vendor schema source for its OID was found |

`msDS-KeyCredentialLink` holds public keys and stays readable.
POSIX secret files must be private and owned by the current user; Windows ACL checks are reported as `unchecked (windows)` and remain the operator's responsibility.
See [configuration](configuration.md#profiles) for profile and secret examples and [SECURITY.md](../SECURITY.md) for vulnerability reporting.

## Installation and evidence

Windows native installation may download a digest-verified binary from the matching GitHub release.
Native artifacts have release attestations but are not platform-code-signed; installation does not independently verify attestations.
Platform requirements and what is proved versus unproved belong in the [support matrix](support-matrix.md#what-is-proved-and-what-is-not).
