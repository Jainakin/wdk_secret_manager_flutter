import 'package:pinenacl/api.dart' show EncryptedMessage, Uint8List;
import 'package:pinenacl/x25519.dart' hide EncryptedMessage;

/// Encrypts [plaintext] using XSalsa20-Poly1305 (NaCl secretbox).
///
/// [key] must be 32 bytes. [nonce] must be 24 bytes.
/// Returns ciphertext (MAC + encrypted payload).
Uint8List secretboxEncrypt({
  required Uint8List key,
  required Uint8List nonce,
  required Uint8List plaintext,
}) {
  final box = SecretBox(key);
  final encrypted = box.encrypt(plaintext, nonce: nonce);
  return Uint8List.fromList(encrypted.cipherText.toList());
}

/// Decrypts [ciphertext] using XSalsa20-Poly1305 (NaCl secretbox).
///
/// [key] must be 32 bytes. [nonce] must be 24 bytes.
/// [ciphertext] includes the 16-byte Poly1305 MAC prepended by the
/// encrypt step.
///
/// Throws if the Poly1305 MAC verification fails, indicating the
/// ciphertext was tampered with or the wrong key/nonce was used.
Uint8List secretboxDecrypt({
  required Uint8List key,
  required Uint8List nonce,
  required Uint8List ciphertext,
}) {
  final box = SecretBox(key);
  final encrypted = EncryptedMessage(
    nonce: nonce,
    cipherText: ciphertext,
  );
  return Uint8List.fromList(box.decrypt(encrypted).toList());
}
