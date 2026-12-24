# Changelog

## [1.0.0](https://github.com/knowttl/ldap-axi/compare/v0.3.4...v1.0.0) (2026-12-24)


### ⚠ BREAKING CHANGES

* outside hosted runs, values of LAPS passwords, msDS-ManagedPassword, the BitLocker recovery attributes, msTPM-OwnerInformation, unixUserPassword, supplementalCredentials, trustAuthIncoming, trustAuthOutgoing, initialAuthIncoming, initialAuthOutgoing, lmPwdHistory, ntPwdHistory, dBCSPwd, currentValue, priorValue, userPKCS12, krbPrincipalKey, sambaNTPassword, sambaLMPassword, msPKI-CredentialRoamingTokens, msPKIDPAPIMasterKeys, msPKIAccountCredentials and msSFU30Password now print as [REDACTED], and a --filter that compares one of these or a password attribute with a value is refused, unless the profile sets showSecrets: true, or LDAP_AXI_SHOW_SECRETS=true for the environment profile. Set showSecrets: true to see them again. An invalid LDAP_AXI_SHOW_SECRETS is now CONFIG_INVALID also with a file profile. Hosted callers set LDAP_AXI_HOSTED=1 to keep the former output exactly, with one exception: attribute names that differ from a wildcard or a password attribute only by spaces, options or an OID. prefix, such as " *", "*;binary", "+;binary", "userPassword ", " userPassword" and "OID.2.5.4.35", are now refused in hosted runs too. LDAP_AXI_READ_ONLY refuses nothing, because there are no write commands.

### Features

* add one switch for secret attributes and label every command ([#85](https://github.com/knowttl/ldap-axi/issues/85)) ([e94c3d5](https://github.com/knowttl/ldap-axi/commit/e94c3d5b96ed17bc8f0171a0b14bf1af876cd981))


### Bug Fixes

* leave Codex config.toml untouched when installing hooks ([#83](https://github.com/knowttl/ldap-axi/issues/83)) ([29f029c](https://github.com/knowttl/ldap-axi/commit/29f029c0e65985240886dfaaa8e942f4313a6834))
* send a stored password only to the origin stored beside it ([#82](https://github.com/knowttl/ldap-axi/issues/82)) ([9d23f7a](https://github.com/knowttl/ldap-axi/commit/9d23f7a22d017004ea4ea7084c73dc4513029f9e))

## [0.3.4](https://github.com/knowttl/ldap-axi/compare/v0.3.3...v0.3.4) (2026-11-08)


### Miscellaneous Chores

* release 0.3.4 ([791d464](https://github.com/knowttl/ldap-axi/commit/791d464d5dfed4a7edc06eb25f7a41ae8f6453f9))

## [0.3.3](https://github.com/knowttl/ldap-axi/compare/v0.3.2...v0.3.3) (2026-11-02)


### Bug Fixes

* correct version aliases, flag validation and configured home ([#49](https://github.com/knowttl/ldap-axi/issues/49)) ([e6a48fd](https://github.com/knowttl/ldap-axi/commit/e6a48fdc4f664d69785afc59e3f1421d996d2f40))

## [0.3.2](https://github.com/knowttl/ldap-axi/compare/v0.3.1...v0.3.2) (2026-10-30)


### Bug Fixes

* **directory:** preserve LDAP failure diagnostics without exposing values ([#44](https://github.com/knowttl/ldap-axi/issues/44)) ([6ae6889](https://github.com/knowttl/ldap-axi/commit/6ae68895122cb31de17b9341d507fe99716b29f4))
* install dependencies before pipeline validation ([#47](https://github.com/knowttl/ldap-axi/issues/47)) ([7c1bdca](https://github.com/knowttl/ldap-axi/commit/7c1bdcaf9836074a0e103ad807d17b4333008077))

## [0.3.1](https://github.com/knowttl/ldap-axi/compare/v0.3.0...v0.3.1) (2026-10-28)


### Bug Fixes

* correct README references and GSSAPI help defaults ([#40](https://github.com/knowttl/ldap-axi/issues/40)) ([a424f7f](https://github.com/knowttl/ldap-axi/commit/a424f7fb9492a0f71e18d8c7df716e065ec88ace))
* guide agents directly to bounded directory investigations ([#43](https://github.com/knowttl/ldap-axi/issues/43)) ([a2de501](https://github.com/knowttl/ldap-axi/commit/a2de5015814481b03b78b617be1a33dc0fdc5a0f))

## [0.3.0](https://github.com/knowttl/ldap-axi/compare/v0.2.0...v0.3.0) (2026-10-22)


### Features

* add Codex and OpenCode setup integrations ([#20](https://github.com/knowttl/ldap-axi/issues/20)) ([6966c17](https://github.com/knowttl/ldap-axi/commit/6966c171be87535437d2273dad31839970f3a315))


### Bug Fixes

* correct Active Directory group lookup by name ([#33](https://github.com/knowttl/ldap-axi/issues/33)) ([aabc92c](https://github.com/knowttl/ldap-axi/commit/aabc92ccb4083c1697430cc40838aba0c6f0b9c6))
* expose missing user fields and improve field-selection hints ([#34](https://github.com/knowttl/ldap-axi/issues/34)) ([f390d5c](https://github.com/knowttl/ldap-axi/commit/f390d5c314c23a994d60c96d52bfdf3b730259b6))
* recover existing releases using updated workflows ([#18](https://github.com/knowttl/ldap-axi/issues/18)) ([1a45948](https://github.com/knowttl/ldap-axi/commit/1a4594885216fa03a7a86b0926aea8cc2911db7f))

## [0.2.0](https://github.com/knowttl/ldap-axi/compare/v0.1.5...v0.2.0) (2026-10-19)


### Features

* add computer list and show commands ([#10](https://github.com/knowttl/ldap-axi/issues/10)) ([c0dfbae](https://github.com/knowttl/ldap-axi/commit/c0dfbae475dbc7ad9e50938f1da519d5a8fd4e75))
* add opt-in agent skill and Claude hook setup ([#13](https://github.com/knowttl/ldap-axi/issues/13)) ([e619444](https://github.com/knowttl/ldap-axi/commit/e6194440e72afc2258d014816b8524d667e5343b))
* add read-only server capabilities report ([#11](https://github.com/knowttl/ldap-axi/issues/11)) ([61478a7](https://github.com/knowttl/ldap-axi/commit/61478a797dce6f29031d597b151e8dd2438fb4ae))
* generate installable skill from static CLI guidance ([#12](https://github.com/knowttl/ldap-axi/issues/12)) ([c359198](https://github.com/knowttl/ldap-axi/commit/c3591988895b59ba57cd5bb9b34be55d7bba6275))


### Bug Fixes

* connect release automation to native package publication ([#16](https://github.com/knowttl/ldap-axi/issues/16)) ([b736136](https://github.com/knowttl/ldap-axi/commit/b7361360858724ceac176c72b32460dbe0bb131e))
* make command help complete and discoverable ([#9](https://github.com/knowttl/ldap-axi/issues/9)) ([7af5bde](https://github.com/knowttl/ldap-axi/commit/7af5bde620f5ed16374b565548c6f0843cbdbf8f))
