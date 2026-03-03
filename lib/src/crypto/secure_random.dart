import 'dart:math';
import 'dart:typed_data';

/// Generates [length] cryptographically secure random bytes using the
/// platform's CSPRNG ([Random.secure]).
Uint8List generateRandom(int length) {
  final rng = Random.secure();
  final bytes = Uint8List(length);
  for (var i = 0; i < length; i++) {
    bytes[i] = rng.nextInt(256);
  }
  return bytes;
}
