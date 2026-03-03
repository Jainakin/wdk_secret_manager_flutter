import 'dart:typed_data';

/// KDF algorithm identifiers stored in the encrypted payload header.
enum KdfAlgorithm {
  /// PBKDF2 with HMAC-SHA256.
  pbkdf2Sha256(1);

  const KdfAlgorithm(this.value);

  /// The single-byte identifier written to the wire format.
  final int value;

  /// Resolves a byte value to its [KdfAlgorithm], or throws.
  static KdfAlgorithm fromValue(int value) {
    for (final alg in values) {
      if (alg.value == value) return alg;
    }
    throw FormatException('Unsupported KDF algorithm: $value.');
  }
}

/// Versioned wire format for encrypted seed/entropy payloads.
///
/// Layout (50-byte header + variable ciphertext):
/// ```text
/// Offset  Bytes  Field
///   0       1    version       (0x02)
///   1       1    kdfAlg        (0x01 = PBKDF2-SHA256)
///   2       4    iterations    (uint32 LE)
///   6       4    reserved      (uint32 LE, always 0)
///  10      16    salt
///  26      24    nonce         (XSalsa20)
///  50      var   ciphertext    (secretbox output: 16-byte MAC + encrypted)
/// ```
///
/// The ciphertext encrypts `[len(1 byte) | data(len bytes)]`.
class EncryptedData {
  /// Creates an [EncryptedData] with the given header fields and ciphertext.
  ///
  /// Prefer [EncryptedData.fromBytes] when parsing an existing payload.
  const EncryptedData({
    required this.version,
    required this.kdfAlg,
    required this.iterations,
    required this.salt,
    required this.nonce,
    required this.ciphertext,
  });

  /// Parses a binary payload produced by [toBytes].
  factory EncryptedData.fromBytes(Uint8List bytes) {
    if (bytes.length < headerLength) {
      throw FormatException(
        'Encrypted data too short: ${bytes.length} bytes, '
        'minimum $headerLength.',
      );
    }

    final version = bytes[0];
    if (version != currentVersion) {
      throw FormatException(
        'Unsupported encrypted data version: $version.',
      );
    }

    final kdfAlg = KdfAlgorithm.fromValue(bytes[1]);
    final bd = ByteData.sublistView(bytes);
    final iterations = bd.getUint32(2, Endian.little);

    final salt = Uint8List.sublistView(bytes, 10, 10 + saltLength);
    final nonce = Uint8List.sublistView(
      bytes,
      10 + saltLength,
      headerLength,
    );
    final ciphertext = Uint8List.sublistView(bytes, headerLength);

    return EncryptedData(
      version: version,
      kdfAlg: kdfAlg,
      iterations: iterations,
      salt: salt,
      nonce: nonce,
      ciphertext: ciphertext,
    );
  }

  /// Current wire-format version.
  static const int currentVersion = 0x02;

  /// Byte length of the salt field.
  static const int saltLength = 16;

  /// Byte length of the XSalsa20 nonce field.
  static const int nonceLength = 24;

  /// Total header size before the ciphertext begins.
  ///
  /// 1 (version) + 1 (kdfAlg) + 4 (iterations) + 4 (reserved)
  /// + 16 (salt) + 24 (nonce) = 50.
  static const int headerLength = 50;

  /// Minimum plaintext length this format supports when using
  /// strict length validation.
  static const int minPlaintext = 16;

  /// Maximum plaintext length this format supports when using
  /// strict length validation.
  static const int maxPlaintext = 64;

  /// The wire-format version byte.
  final int version;

  /// The KDF algorithm used to derive the encryption key.
  final KdfAlgorithm kdfAlg;

  /// The number of PBKDF2 iterations used for key derivation.
  final int iterations;

  /// The 16-byte salt used for PBKDF2 derivation.
  final Uint8List salt;

  /// The 24-byte nonce used for XSalsa20-Poly1305.
  final Uint8List nonce;

  /// The raw secretbox ciphertext (MAC + encrypted payload).
  final Uint8List ciphertext;

  /// Serialises this payload to a single [Uint8List].
  Uint8List toBytes() {
    final header = Uint8List(headerLength)
      ..[0] = version
      ..[1] = kdfAlg.value;

    ByteData.sublistView(header)
      ..setUint32(2, iterations, Endian.little)
      ..setUint32(6, 0, Endian.little);

    header
      ..setRange(10, 10 + saltLength, salt)
      ..setRange(10 + saltLength, headerLength, nonce);

    final out = BytesBuilder(copy: false)
      ..add(header)
      ..add(ciphertext);
    return out.toBytes();
  }
}
