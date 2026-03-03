# Changelog

All notable changes to `wdk_secret_manager_flutter` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## 1.0.0-beta.1

- Initial Dart implementation of the secret manager.
- Added PBKDF2‑SHA256 key derivation helper.
- Implemented versioned `EncryptedData` wire format with KDF metadata,
  salt, and nonce.
- Added `SecretManager` with passkey mode, master‑key mode, and
  `generateAndEncrypt` helper for entropy + seed.
- Added `MnemonicUtils` and secure random utilities.

