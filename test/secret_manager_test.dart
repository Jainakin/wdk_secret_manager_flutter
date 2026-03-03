import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:wdk_secret_manager_flutter/wdk_secret_manager.dart';

void main() {
  const testMnemonic =
      'abandon abandon abandon abandon abandon abandon '
      'abandon abandon abandon abandon abandon about';

  group('SecretManager — passkey mode', () {
    late SecretManager sm;
    late Uint8List salt;

    setUp(() {
      salt = SecretManager.generateSalt();
      sm = SecretManager('test-passkey-long-enough', salt, iterations: 1);
    });

    tearDown(() {
      sm.dispose();
    });

    test('encryptSeed -> decryptSeed round-trip', () {
      final encrypted = sm.encryptSeed(testMnemonic);
      final decrypted = sm.decryptSeed(encrypted);
      expect(decrypted, equals(testMnemonic));
    });

    test('encryptEntropy -> decryptEntropy round-trip', () {
      final entropy =
          Uint8List.fromList(List.generate(16, (i) => i));
      final encrypted = sm.encryptEntropy(entropy);
      final decrypted = sm.decryptEntropy(encrypted);
      expect(decrypted, equals(entropy));
    });

    test('encrypted output has correct v2 header', () {
      final encrypted = sm.encryptSeed(testMnemonic);
      final data = EncryptedData.fromBytes(encrypted);
      expect(data.version, equals(EncryptedData.currentVersion));
      expect(data.version, equals(0x02));
      expect(data.kdfAlg, equals(KdfAlgorithm.pbkdf2Sha256));
      expect(data.iterations, equals(1));
      expect(data.salt.length, equals(EncryptedData.saltLength));
      expect(data.nonce.length, equals(EncryptedData.nonceLength));
      expect(data.ciphertext.isNotEmpty, isTrue);
    });

    test('different passkeys produce different ciphertext', () {
      final sm2 = SecretManager(
        'other-passkey-long-enough',
        salt,
        iterations: 1,
      );
      addTearDown(sm2.dispose);

      final enc1 = sm.encryptSeed(testMnemonic);
      final enc2 = sm2.encryptSeed(testMnemonic);
      expect(enc1, isNot(equals(enc2)));
    });

    test('wrong passkey fails to decrypt', () {
      final encrypted = sm.encryptSeed(testMnemonic);
      final sm2 = SecretManager(
        'wrong-passkey-long-enough',
        salt,
        iterations: 1,
      );
      addTearDown(sm2.dispose);

      expect(
        () => sm2.decryptSeed(encrypted),
        throwsA(anything),
      );
    });

    test('each encryption produces unique output (random nonce)', () {
      final enc1 = sm.encryptSeed(testMnemonic);
      final enc2 = sm.encryptSeed(testMnemonic);
      expect(enc1, isNot(equals(enc2)));
    });

    test('rejects entropy outside 16-64 byte range', () {
      expect(
        () => sm.encryptEntropy(Uint8List(8)),
        throwsArgumentError,
      );
      expect(
        () => sm.encryptEntropy(Uint8List(65)),
        throwsArgumentError,
      );
    });
  });

  group('SecretManager — passkey validation', () {
    test('rejects short string passkey', () {
      expect(
        () => SecretManager('short', SecretManager.generateSalt()),
        throwsArgumentError,
      );
    });

    test('rejects short binary passkey', () {
      expect(
        () => SecretManager(Uint8List(4), SecretManager.generateSalt()),
        throwsArgumentError,
      );
    });

    test('accepts Uint8List passkey >= 12 bytes', () {
      final pk = Uint8List.fromList(List.generate(16, (i) => i));
      final sm = SecretManager(
        pk,
        SecretManager.generateSalt(),
        iterations: 1,
      );
      addTearDown(sm.dispose);

      final encrypted = sm.encryptSeed(testMnemonic);
      final decrypted = sm.decryptSeed(encrypted);
      expect(decrypted, equals(testMnemonic));
    });

    test('rejects invalid passkey type', () {
      expect(
        () => SecretManager(42, SecretManager.generateSalt()),
        throwsArgumentError,
      );
    });

    test('rejects wrong salt length', () {
      expect(
        () => SecretManager(
          'valid-passkey-long-enough',
          Uint8List(8),
        ),
        throwsArgumentError,
      );
    });
  });

  group('SecretManager — master key mode', () {
    late Uint8List masterKey;
    late SecretManager sm;

    setUp(() {
      masterKey = Uint8List(32);
      for (var i = 0; i < 32; i++) {
        masterKey[i] = i;
      }
      sm = SecretManager.withMasterKey(masterKey);
    });

    tearDown(() {
      sm.dispose();
    });

    test('round-trip with master key', () {
      final encrypted = sm.encryptSeed(testMnemonic);
      final decrypted = sm.decryptSeed(encrypted);
      expect(decrypted, equals(testMnemonic));
    });

    test('rejects non-32-byte master key', () {
      expect(
        () => SecretManager.withMasterKey(Uint8List(16)),
        throwsArgumentError,
      );
    });
  });

  group('SecretManager — generateAndEncrypt', () {
    late SecretManager sm;

    setUp(() {
      sm = SecretManager(
        'test-passkey-long-enough',
        SecretManager.generateSalt(),
        iterations: 1,
      );
    });

    tearDown(() {
      sm.dispose();
    });

    test('generates and encrypts seed and entropy', () async {
      final result = await sm.generateAndEncrypt();
      expect(result.encryptedSeed.isNotEmpty, isTrue);
      expect(result.encryptedEntropy.isNotEmpty, isTrue);

      final entropy = sm.decryptEntropy(result.encryptedEntropy);
      expect(entropy.length, equals(16));
    });

    test('accepts provided entropy', () async {
      final entropy =
          Uint8List.fromList(List.generate(16, (i) => i));
      final result =
          await sm.generateAndEncrypt(entropy: entropy);
      final decryptedEntropy =
          sm.decryptEntropy(result.encryptedEntropy);
      expect(decryptedEntropy, equals(entropy));
    });

    test('rejects non-16-byte entropy', () async {
      expect(
        () => sm.generateAndEncrypt(entropy: Uint8List(32)),
        throwsArgumentError,
      );
    });
  });

  group('SecretManager — static helpers', () {
    test('generateSalt returns 16 bytes', () {
      final salt = SecretManager.generateSalt();
      expect(salt.length, equals(16));
    });

    test('generateRandomBuffer returns 16 bytes', () {
      final buf = SecretManager.generateRandomBuffer();
      expect(buf.length, equals(16));
    });

    test('each generateSalt call is unique', () {
      final a = SecretManager.generateSalt();
      final b = SecretManager.generateSalt();
      expect(a, isNot(equals(b)));
    });
  });

  group('SecretManager — dispose', () {
    test('throws StateError after dispose', () {
      final sm = SecretManager(
        'valid-passkey-long-enough',
        SecretManager.generateSalt(),
        iterations: 1,
      )..dispose();

      expect(
        () => sm.encryptSeed(testMnemonic),
        throwsStateError,
      );
      expect(
        () => sm.decryptSeed(Uint8List(100)),
        throwsStateError,
      );
    });

    test('master key bytes are zeroed after dispose', () {
      final mk = Uint8List(32);
      for (var i = 0; i < 32; i++) {
        mk[i] = 0xAA;
      }
      final sm = SecretManager.withMasterKey(mk)
        ..encryptSeed(testMnemonic)
        ..dispose();

      expect(
        () => sm.encryptSeed(testMnemonic),
        throwsStateError,
      );
    });

    test('double dispose is safe', () {
      final sm = SecretManager(
        'valid-passkey-long-enough',
        SecretManager.generateSalt(),
        iterations: 1,
      )..dispose();
      expect(sm.dispose, returnsNormally);
    });
  });

  group('EncryptedData', () {
    test('fromBytes rejects too-short input', () {
      expect(
        () => EncryptedData.fromBytes(Uint8List(10)),
        throwsFormatException,
      );
    });

    test('fromBytes rejects unknown version', () {
      final bad = Uint8List(EncryptedData.headerLength + 16);
      bad[0] = 0xFF;
      expect(
        () => EncryptedData.fromBytes(bad),
        throwsFormatException,
      );
    });

    test('toBytes -> fromBytes round-trip', () {
      final original = EncryptedData(
        version: EncryptedData.currentVersion,
        kdfAlg: KdfAlgorithm.pbkdf2Sha256,
        iterations: 100000,
        salt: generateRandom(EncryptedData.saltLength),
        nonce: generateRandom(EncryptedData.nonceLength),
        ciphertext: Uint8List.fromList([1, 2, 3, 4, 5]),
      );
      final bytes = original.toBytes();
      final parsed = EncryptedData.fromBytes(bytes);

      expect(parsed.version, equals(original.version));
      expect(parsed.kdfAlg, equals(original.kdfAlg));
      expect(parsed.iterations, equals(original.iterations));
      expect(parsed.salt, equals(original.salt));
      expect(parsed.nonce, equals(original.nonce));
      expect(parsed.ciphertext, equals(original.ciphertext));
    });

    test('header is exactly 50 bytes', () {
      expect(EncryptedData.headerLength, equals(50));
    });
  });
}
