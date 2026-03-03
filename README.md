# wdk_secret_manager_flutter

`wdk_secret_manager` is a small, security‑focused utility for
generating, encrypting, and managing wallet secrets in Dart. It
provides:

- Versioned, self‑describing encrypted payloads
- PBKDF2‑SHA256 key derivation
- Authenticated encryption using XSalsa20‑Poly1305 (NaCl secretbox)
- BIP‑39 mnemonic/entropy helpers

## Features

- **PBKDF2‑SHA256 KDF** – derives strong keys from user passkeys and a
  16‑byte salt
- **Versioned payloads** – header includes version, KDF algorithm,
  iterations, salt, and nonce
- **Authenticated encryption** – XSalsa20‑Poly1305 secretbox with MAC
- **BIP‑39 support** – convert entropy ↔ mnemonic and derive the
  standard 64‑byte seed
- **Master‑key override** – optionally provide a 32‑byte key to skip
  PBKDF2
- **Secure memory handling** – supports `dispose()` to wipe sensitive
  state

## Installation

```sh
dart pub add wdk_secret_manager_flutter
```

## Quick Start

```dart
import 'dart:typed_data';

import 'package:wdk_secret_manager_flutter/wdk_secret_manager.dart';

void main() async {
  const passkey = 'correct horse battery staple'; // ≥ 12 chars
  final salt = SecretManager.generateSalt();      // 16 bytes

  final sm = SecretManager(passkey, salt, iterations: 100000);

  // Encrypt a 32‑byte payload
  final data = Uint8List(32);
  for (var i = 0; i < data.length; i++) {
    data[i] = i;
  }

  final payload = sm.encrypt(data);
  final decrypted = sm.decrypt(payload);

  print('Round‑trip OK: ${decrypted.length} bytes');

  sm.dispose();
}
```

## Generating and Encrypting Entropy + Seed

```dart
final sm = SecretManager(
  'another strong passphrase',
  SecretManager.generateSalt(),
  iterations: 100000,
);

// Generates 16‑byte entropy, converts to BIP‑39 mnemonic, derives
// 64‑byte seed, and encrypts both.
final result = await sm.generateAndEncrypt();

final entropy = sm.decryptEntropy(result.encryptedEntropy); // 16 bytes
final seed = sm.decrypt(result.encryptedSeed);              // 64 bytes
```

## Mnemonic Helpers

```dart
final entropy16 = SecretManager.generateRandomBuffer(); // 16 bytes
final mnemonic = MnemonicUtils.entropyToMnemonic(entropy16);
final entropyRoundTrip =
    MnemonicUtils.mnemonicToEntropy(mnemonic); // back to 16 bytes
```

## API Overview

### SecretManager

- `SecretManager(dynamic passkey, Uint8List salt, {int iterations})`
- `SecretManager.withMasterKey(Uint8List masterKey)`
- `static Uint8List generateSalt()`
- `static Uint8List generateRandomBuffer()`
- `Future<({Uint8List encryptedSeed, Uint8List encryptedEntropy})> generateAndEncrypt({Uint8List? entropy, Uint8List? masterKey})`
- `Uint8List encrypt(Uint8List data)`
- `Uint8List decrypt(Uint8List payload)`
- `Uint8List encryptSeed(String mnemonic)`
- `String decryptSeed(Uint8List encrypted)`
- `Uint8List encryptEntropy(Uint8List entropy)`
- `Uint8List decryptEntropy(Uint8List encrypted)`
- `void dispose()`

### EncryptedData

Represents a parsed encrypted payload with header fields:

- `version`, `kdfAlg`, `iterations`, `salt`, `nonce`, `ciphertext`

## Learn More

For broader context on how secret management fits into the WDK
architecture, see the official
[WDK documentation](https://docs.wdk.tether.io/overview/about).

## License

This project is licensed under the Apache License 2.0 – see the
`LICENSE` file for details.

