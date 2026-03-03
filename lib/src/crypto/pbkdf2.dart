import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// Derives a cryptographic key from [passkey] using PBKDF2 with HMAC-SHA256.
///
/// [passkey] may be a [String] (UTF-8 encoded internally) or a
/// [Uint8List] (used as-is). [salt] should be cryptographically random.
///
/// Returns a [Uint8List] of [keyLength] bytes (default 32).
///
/// Throws [ArgumentError] if [passkey] is neither a [String] nor a
/// [Uint8List].
Uint8List derivePbkdf2({
  required dynamic passkey,
  required Uint8List salt,
  int iterations = 100000,
  int keyLength = 32,
}) {
  final Uint8List passBytes;
  if (passkey is Uint8List) {
    passBytes = passkey;
  } else if (passkey is String) {
    passBytes = Uint8List.fromList(utf8.encode(passkey));
  } else {
    throw ArgumentError('passkey must be a String or Uint8List.');
  }

  final derivator = PBKDF2KeyDerivator(HMac(SHA256Digest(), 64))
    ..init(Pbkdf2Parameters(salt, iterations, keyLength));
  return derivator.process(passBytes);
}
