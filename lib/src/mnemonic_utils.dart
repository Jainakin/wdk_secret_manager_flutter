import 'dart:typed_data';

import 'package:bip39/bip39.dart' as bip39;

/// Utility helpers for converting between BIP-39 mnemonic phrases and
/// their underlying entropy byte representations.
///
/// All methods are static; this class is not intended to be instantiated.
class MnemonicUtils {
  /// Converts a BIP-39 [mnemonic] phrase to its raw entropy bytes.
  ///
  /// The returned [Uint8List] length depends on the word count
  /// (e.g. 12 words produce 16 bytes of entropy).
  static Uint8List mnemonicToEntropy(String mnemonic) {
    final hex = bip39.mnemonicToEntropy(mnemonic);
    return _hexToBytes(hex);
  }

  /// Converts raw [entropy] bytes back to a BIP-39 mnemonic phrase.
  ///
  /// [entropy] must be a valid BIP-39 entropy length (16, 20, 24, 28,
  /// or 32 bytes).
  static String entropyToMnemonic(Uint8List entropy) {
    final hex = _bytesToHex(entropy);
    return bip39.entropyToMnemonic(hex);
  }

  static Uint8List _hexToBytes(String hex) {
    final result = Uint8List(hex.length ~/ 2);
    for (var i = 0; i < result.length; i++) {
      result[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
    }
    return result;
  }

  static String _bytesToHex(Uint8List bytes) {
    final sb = StringBuffer();
    for (final b in bytes) {
      sb.write(b.toRadixString(16).padLeft(2, '0'));
    }
    return sb.toString();
  }
}
