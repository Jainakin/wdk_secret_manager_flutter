import 'dart:typed_data';

import 'package:convert/convert.dart';
import 'package:test/test.dart';
import 'package:wdk_secret_manager_flutter/wdk_secret_manager.dart';

void main() {
  group('derivePbkdf2 — RFC 6070 vectors', () {
    // RFC 6070 Test Vector 1
    // Password: "password", Salt: "salt", c=1, dkLen=20
    // We use SHA-256 (not SHA-1), so expected values differ from RFC 6070.
    // These are PBKDF2-HMAC-SHA256 reference values.

    test('password/salt, 1 iteration, 20 bytes', () {
      final result = derivePbkdf2(
        passkey: 'password',
        salt: Uint8List.fromList('salt'.codeUnits),
        iterations: 1,
        keyLength: 20,
      );
      expect(
        hex.encode(result),
        equals('120fb6cffcf8b32c43e7225256c4f837'
            'a86548c9'),
      );
    });

    test('password/salt, 2 iterations, 20 bytes', () {
      final result = derivePbkdf2(
        passkey: 'password',
        salt: Uint8List.fromList('salt'.codeUnits),
        iterations: 2,
        keyLength: 20,
      );
      expect(
        hex.encode(result),
        equals('ae4d0c95af6b46d32d0adff928f06dd0'
            '2a303f8e'),
      );
    });

    test('password/salt, 4096 iterations, 20 bytes', () {
      final result = derivePbkdf2(
        passkey: 'password',
        salt: Uint8List.fromList('salt'.codeUnits),
        iterations: 4096,
        keyLength: 20,
      );
      expect(
        hex.encode(result),
        equals('c5e478d59288c841aa530db6845c4c8d'
            '962893a0'),
      );
    });

    test('produces 32-byte key by default', () {
      final result = derivePbkdf2(
        passkey: 'test',
        salt: Uint8List.fromList('somesalt'.codeUnits),
        iterations: 1,
      );
      expect(result.length, equals(32));
    });

    test('different passwords produce different keys', () {
      final salt = Uint8List.fromList('shared-salt'.codeUnits);
      final a = derivePbkdf2(
        passkey: 'password-a',
        salt: salt,
        iterations: 1,
      );
      final b = derivePbkdf2(
        passkey: 'password-b',
        salt: salt,
        iterations: 1,
      );
      expect(a, isNot(equals(b)));
    });

    test('different salts produce different keys', () {
      final a = derivePbkdf2(
        passkey: 'same-password',
        salt: Uint8List.fromList('salt-a'.codeUnits),
        iterations: 1,
      );
      final b = derivePbkdf2(
        passkey: 'same-password',
        salt: Uint8List.fromList('salt-b'.codeUnits),
        iterations: 1,
      );
      expect(a, isNot(equals(b)));
    });
  });
}
