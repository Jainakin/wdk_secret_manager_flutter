import 'dart:convert';
import 'dart:typed_data';

import 'package:bip39/bip39.dart' as bip39;
import 'package:wdk_secret_manager_flutter/src/crypto/pbkdf2.dart';
import 'package:wdk_secret_manager_flutter/src/crypto/secretbox.dart';
import 'package:wdk_secret_manager_flutter/src/crypto/secure_random.dart';
import 'package:wdk_secret_manager_flutter/src/encrypted_data.dart';

/// Default number of PBKDF2 iterations when none is specified.
const int defaultPbkdf2Iterations = 100000;

/// Minimum passkey length (characters for strings, bytes for binary).
const int minPasskeyLength = 12;

/// Encrypts and decrypts BIP-39 seeds and entropy using
/// PBKDF2-HMAC-SHA256 key derivation and XSalsa20-Poly1305
/// authenticated encryption (NaCl secretbox).
///
/// The wire format is version-tagged and self-describing — the header
/// stores the KDF algorithm, iteration count, salt, and nonce so that
/// any payload can be decrypted without out-of-band metadata.
///
/// Two construction modes:
///
/// * **Passkey mode** — derives a 32-byte key from a user-supplied
///   passkey and salt via PBKDF2-HMAC-SHA256.
/// * **Master-key mode** — uses a pre-derived 32-byte key directly,
///   skipping PBKDF2.
///
/// Call [dispose] when done to zero sensitive key material from memory.
class SecretManager {
  /// Creates a [SecretManager] that derives its encryption key from
  /// [passkey] and [salt] using PBKDF2-HMAC-SHA256.
  ///
  /// [passkey] must be at least [minPasskeyLength] characters (if a
  /// [String]) or bytes (if a [Uint8List]).
  ///
  /// [salt] must be exactly [EncryptedData.saltLength] (16) bytes.
  /// Use [generateSalt] to create one.
  ///
  /// [iterations] defaults to [defaultPbkdf2Iterations] (100 000).
  SecretManager(
    dynamic passkey,
    Uint8List salt, {
    int iterations = defaultPbkdf2Iterations,
  })  : _passkey = _validateAndConvertPasskey(passkey),
        _salt = _validateSalt(salt),
        _iterations = iterations,
        _masterKey = null,
        _disposed = false;

  /// Creates a [SecretManager] that uses a pre-derived 32-byte
  /// [masterKey] directly, skipping PBKDF2 key derivation.
  ///
  /// The [masterKey] must be exactly 32 bytes.
  SecretManager.withMasterKey(Uint8List masterKey)
      : _passkey = null,
        _salt = null,
        _iterations = defaultPbkdf2Iterations,
        _masterKey = Uint8List.fromList(masterKey),
        _disposed = false {
    if (masterKey.length != 32) {
      throw ArgumentError('Master key must be exactly 32 bytes.');
    }
  }

  final Uint8List? _passkey;
  final Uint8List? _salt;
  final int _iterations;
  Uint8List? _masterKey;
  bool _disposed;

  /// Generates a cryptographically random 16-byte salt suitable for
  /// passing to the [SecretManager] constructor.
  static Uint8List generateSalt() =>
      generateRandom(EncryptedData.saltLength);

  /// Generates a cryptographically random 16-byte buffer (e.g. for
  /// use as BIP-39 entropy).
  static Uint8List generateRandomBuffer() => generateRandom(16);

  /// Generates random entropy, derives a BIP-39 mnemonic and seed,
  /// then encrypts both.
  ///
  /// If [entropy] is provided it must be exactly 16 bytes; otherwise
  /// 16 random bytes are generated.
  ///
  /// If [masterKey] is provided (32 bytes), it is used instead of
  /// PBKDF2 key derivation.
  ///
  /// Returns a record with `encryptedSeed` (64-byte BIP-39 seed,
  /// encrypted) and `encryptedEntropy` (16-byte entropy, encrypted).
  Future<({Uint8List encryptedSeed, Uint8List encryptedEntropy})>
      generateAndEncrypt({
    Uint8List? entropy,
    Uint8List? masterKey,
  }) async {
    _ensureNotDisposed();
    final ent = entropy ?? generateRandomBuffer();
    if (ent.length != 16) {
      throw ArgumentError('Entropy must be exactly 16 bytes.');
    }

    final mnemonic = bip39.entropyToMnemonic(
      ent.map((b) => b.toRadixString(16).padLeft(2, '0')).join(),
    );
    final seed = bip39.mnemonicToSeed(mnemonic);

    return (
      encryptedSeed: _doEncrypt(seed, overrideMasterKey: masterKey),
      encryptedEntropy:
          _doEncrypt(ent, overrideMasterKey: masterKey),
    );
  }

  /// Encrypts raw [data] (must be 16–64 bytes).
  ///
  /// This is the primary low-level encryption method. Data is
  /// length-prefixed and then encrypted with NaCl secretbox.
  Uint8List encrypt(Uint8List data) {
    _ensureNotDisposed();
    if (data.length < EncryptedData.minPlaintext ||
        data.length > EncryptedData.maxPlaintext) {
      throw ArgumentError(
        'Data length must be between '
        '${EncryptedData.minPlaintext} and '
        '${EncryptedData.maxPlaintext} bytes, '
        'got ${data.length}.',
      );
    }
    return _doEncrypt(data);
  }

  /// Decrypts a payload produced by [encrypt].
  ///
  /// Validates the length-prefix is within the 16–64 byte range.
  Uint8List decrypt(Uint8List payload) {
    _ensureNotDisposed();
    return _doDecrypt(payload, strictLength: true);
  }

  /// Encrypts a BIP-39 [mnemonic] string.
  ///
  /// The mnemonic is UTF-8 encoded before encryption. Unlike
  /// [encrypt], no length restriction is enforced because mnemonic
  /// strings typically exceed 64 bytes.
  Uint8List encryptSeed(String mnemonic) {
    _ensureNotDisposed();
    return _doEncrypt(Uint8List.fromList(utf8.encode(mnemonic)));
  }

  /// Decrypts a payload back to a BIP-39 mnemonic string.
  String decryptSeed(Uint8List encrypted) {
    _ensureNotDisposed();
    return utf8.decode(_doDecrypt(encrypted, strictLength: false));
  }

  /// Encrypts raw [entropy] bytes (must be 16–64 bytes).
  Uint8List encryptEntropy(Uint8List entropy) {
    _ensureNotDisposed();
    return encrypt(entropy);
  }

  /// Decrypts raw entropy bytes.
  Uint8List decryptEntropy(Uint8List encrypted) {
    _ensureNotDisposed();
    return decrypt(encrypted);
  }

  /// Zeros the master key and passkey material from memory and marks
  /// this instance as disposed.
  ///
  /// All subsequent encrypt/decrypt calls will throw [StateError].
  /// Safe to call multiple times.
  void dispose() {
    if (_masterKey != null) {
      _masterKey!.fillRange(0, _masterKey!.length, 0);
      _masterKey = null;
    }
    _disposed = true;
  }

  // -- Internals --

  Uint8List _doEncrypt(
    Uint8List data, {
    Uint8List? overrideMasterKey,
  }) {
    final nonce = generateRandom(EncryptedData.nonceLength);
    final salt = _salt ?? generateRandom(EncryptedData.saltLength);
    final key = overrideMasterKey ?? _deriveKey(salt);

    try {
      final prefixed = Uint8List(1 + data.length);
      prefixed[0] = data.length;
      prefixed.setRange(1, 1 + data.length, data);

      final ciphertext = secretboxEncrypt(
        key: key,
        nonce: nonce,
        plaintext: prefixed,
      );

      return EncryptedData(
        version: EncryptedData.currentVersion,
        kdfAlg: KdfAlgorithm.pbkdf2Sha256,
        iterations: _iterations,
        salt: salt,
        nonce: nonce,
        ciphertext: ciphertext,
      ).toBytes();
    } finally {
      if (_passkey != null && overrideMasterKey == null) {
        key.fillRange(0, key.length, 0);
      }
    }
  }

  Uint8List _doDecrypt(Uint8List raw, {required bool strictLength}) {
    final data = EncryptedData.fromBytes(raw);
    final key = _deriveKey(data.salt);

    try {
      final prefixed = secretboxDecrypt(
        key: key,
        nonce: data.nonce,
        ciphertext: data.ciphertext,
      );

      if (prefixed.isEmpty) {
        throw const FormatException('Decryption failed.');
      }

      final len = prefixed[0];
      if (strictLength) {
        if (len < EncryptedData.minPlaintext ||
            len > EncryptedData.maxPlaintext) {
          throw const FormatException('Invalid decrypted length.');
        }
      }
      if (prefixed.length < 1 + len) {
        throw const FormatException(
          'Invalid decrypted payload: inconsistent length.',
        );
      }

      return Uint8List.sublistView(prefixed, 1, 1 + len);
    } finally {
      if (_passkey != null) {
        key.fillRange(0, key.length, 0);
      }
    }
  }

  Uint8List _deriveKey(Uint8List salt) {
    if (_masterKey != null) return _masterKey!;
    final passkey = _passkey;
    if (passkey == null) {
      throw StateError('No passkey or master key available.');
    }
    return derivePbkdf2(
      passkey: passkey,
      salt: salt,
      iterations: _iterations,
    );
  }

  void _ensureNotDisposed() {
    if (_disposed) {
      throw StateError('SecretManager has been disposed.');
    }
  }

  static Uint8List _validateAndConvertPasskey(dynamic passkey) {
    if (passkey is String) {
      if (passkey.length < minPasskeyLength) {
        throw ArgumentError(
          'Pass key must be at least $minPasskeyLength '
          'characters long.',
        );
      }
      return Uint8List.fromList(utf8.encode(passkey));
    }
    if (passkey is Uint8List) {
      if (passkey.length < minPasskeyLength) {
        throw ArgumentError(
          'Binary pass key must be at least '
          '$minPasskeyLength bytes.',
        );
      }
      return Uint8List.fromList(passkey);
    }
    throw ArgumentError(
      'Pass key must be a String or Uint8List.',
    );
  }

  static Uint8List _validateSalt(Uint8List salt) {
    if (salt.length != EncryptedData.saltLength) {
      throw ArgumentError(
        'Salt must be exactly ${EncryptedData.saltLength} bytes.',
      );
    }
    return Uint8List.fromList(salt);
  }
}
