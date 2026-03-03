import 'dart:typed_data';

import 'package:convert/convert.dart';
import 'package:test/test.dart';
import 'package:wdk_secret_manager_flutter/wdk_secret_manager.dart';

void main() {
  group('MnemonicUtils', () {
    // BIP-39 reference: 128-bit entropy (12 words)
    const mnemonic12 =
        'abandon abandon abandon abandon abandon abandon '
        'abandon abandon abandon abandon abandon about';
    const entropy12Hex = '00000000000000000000000000000000';

    // BIP-39 reference: 256-bit entropy (24 words)
    const mnemonic24 =
        'abandon abandon abandon abandon abandon abandon '
        'abandon abandon abandon abandon abandon abandon '
        'abandon abandon abandon abandon abandon abandon '
        'abandon abandon abandon abandon abandon art';
    const entropy24Hex =
        '00000000000000000000000000000000'
        '00000000000000000000000000000000';

    test('mnemonicToEntropy — 12 words', () {
      final entropy = MnemonicUtils.mnemonicToEntropy(mnemonic12);
      expect(hex.encode(entropy), equals(entropy12Hex));
      expect(entropy.length, equals(16));
    });

    test('mnemonicToEntropy — 24 words', () {
      final entropy = MnemonicUtils.mnemonicToEntropy(mnemonic24);
      expect(hex.encode(entropy), equals(entropy24Hex));
      expect(entropy.length, equals(32));
    });

    test('entropyToMnemonic — 16 bytes', () {
      final entropy = Uint8List(16);
      final result = MnemonicUtils.entropyToMnemonic(entropy);
      expect(result, equals(mnemonic12));
    });

    test('entropyToMnemonic — 32 bytes', () {
      final entropy = Uint8List(32);
      final result = MnemonicUtils.entropyToMnemonic(entropy);
      expect(result, equals(mnemonic24));
    });

    test('round-trip: mnemonic -> entropy -> mnemonic', () {
      final entropy = MnemonicUtils.mnemonicToEntropy(mnemonic12);
      final recovered = MnemonicUtils.entropyToMnemonic(entropy);
      expect(recovered, equals(mnemonic12));
    });

    test('round-trip with non-zero entropy', () {
      final entropyBytes =
          Uint8List.fromList(hex.decode('7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f'));
      final mnemonic = MnemonicUtils.entropyToMnemonic(entropyBytes);
      final recovered = MnemonicUtils.mnemonicToEntropy(mnemonic);
      expect(recovered, equals(entropyBytes));
    });
  });
}
