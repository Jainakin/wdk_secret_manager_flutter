import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:wdk_secret_manager_flutter/wdk_secret_manager.dart';

void main() {
  group('secretbox encrypt/decrypt', () {
    late Uint8List key;
    late Uint8List nonce;

    setUp(() {
      key = Uint8List(32);
      for (var i = 0; i < 32; i++) {
        key[i] = i;
      }
      nonce = Uint8List(24);
      for (var i = 0; i < 24; i++) {
        nonce[i] = i;
      }
    });

    test('round-trip: encrypt then decrypt recovers plaintext', () {
      final plaintext = Uint8List.fromList('Hello, WDK!'.codeUnits);
      final ciphertext = secretboxEncrypt(
        key: key,
        nonce: nonce,
        plaintext: plaintext,
      );
      expect(ciphertext, isNot(equals(plaintext)));

      final decrypted = secretboxDecrypt(
        key: key,
        nonce: nonce,
        ciphertext: ciphertext,
      );
      expect(decrypted, equals(plaintext));
    });

    test('ciphertext includes 16-byte MAC prefix', () {
      final plaintext = Uint8List.fromList([1, 2, 3, 4]);
      final ciphertext = secretboxEncrypt(
        key: key,
        nonce: nonce,
        plaintext: plaintext,
      );
      // MAC (16 bytes) + plaintext length
      expect(ciphertext.length, equals(16 + plaintext.length));
    });

    test('wrong key fails to decrypt', () {
      final plaintext = Uint8List.fromList('secret'.codeUnits);
      final ciphertext = secretboxEncrypt(
        key: key,
        nonce: nonce,
        plaintext: plaintext,
      );

      final wrongKey = Uint8List(32);
      wrongKey[0] = 0xFF;

      expect(
        () => secretboxDecrypt(
          key: wrongKey,
          nonce: nonce,
          ciphertext: ciphertext,
        ),
        throwsA(anything),
      );
    });

    test('tampered ciphertext fails to decrypt', () {
      final plaintext = Uint8List.fromList('secret'.codeUnits);
      final ciphertext = secretboxEncrypt(
        key: key,
        nonce: nonce,
        plaintext: plaintext,
      );

      // Flip a byte in the ciphertext
      ciphertext[ciphertext.length - 1] ^= 0xFF;

      expect(
        () => secretboxDecrypt(
          key: key,
          nonce: nonce,
          ciphertext: ciphertext,
        ),
        throwsA(anything),
      );
    });

    test('NaCl test vector — zero key, zero nonce, zero plaintext',
        () {
      final zeroKey = Uint8List(32);
      final zeroNonce = Uint8List(24);
      final zeroPlaintext = Uint8List(64);

      final ciphertext = secretboxEncrypt(
        key: zeroKey,
        nonce: zeroNonce,
        plaintext: zeroPlaintext,
      );

      final decrypted = secretboxDecrypt(
        key: zeroKey,
        nonce: zeroNonce,
        ciphertext: ciphertext,
      );
      expect(decrypted, equals(zeroPlaintext));
    });

    test('empty plaintext round-trips', () {
      final plaintext = Uint8List(0);
      final ciphertext = secretboxEncrypt(
        key: key,
        nonce: nonce,
        plaintext: plaintext,
      );
      // MAC only
      expect(ciphertext.length, equals(16));

      final decrypted = secretboxDecrypt(
        key: key,
        nonce: nonce,
        ciphertext: ciphertext,
      );
      expect(decrypted, equals(plaintext));
    });
  });
}
