import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:encrypt/encrypt.dart';
import 'package:pointycastle/asymmetric/api.dart';

// Utilidades de encriptacion hibrida RSA + AES-256
class CryptoUtils {

  // Path por defecto de la clave privada SSH
  static String get defaultPrivateKeyPath {
    final home = Platform.isWindows
        ? Platform.environment['USERPROFILE'] ?? ''
        : Platform.environment['HOME'] ?? '';
    return '$home${Platform.pathSeparator}.ssh${Platform.pathSeparator}id_rsa';
  }

  // parsea clave publica en formato PEM o SSH (ssh-rsa AAAA...)
  static RSAPublicKey _parsePublicKey(String content) {
    final trimmed = content.trim();
    if (trimmed.startsWith('ssh-rsa ')) {
      return _parseSshPublicKey(trimmed);
    }
    return RSAKeyParser().parse(trimmed) as RSAPublicKey;
  }

  // parsea el formato wire de SSH: campos length-prefixed big-endian
  static RSAPublicKey _parseSshPublicKey(String line) {
    final data = base64.decode(line.split(' ')[1]);
    int pos = 0;

    Uint8List readField() {
      final len = ByteData.sublistView(Uint8List.fromList(data.sublist(pos, pos + 4))).getUint32(0);
      pos += 4;
      final field = Uint8List.fromList(data.sublist(pos, pos + len));
      pos += len;
      return field;
    }

    BigInt toBigInt(Uint8List bytes) {
      var result = BigInt.zero;
      for (final b in bytes) { result = (result << 8) | BigInt.from(b); }
      return result;
    }

    readField(); // nombre del algoritmo "ssh-rsa"
    final e = toBigInt(readField());
    final n = toBigInt(readField());
    return RSAPublicKey(n, e);
  }

  // Encriptar un archivo con clave publica RSA
  // Usa encriptacion hibrida: AES-256-CBC para los datos, RSA para la clave AES
  static Future<void> encryptFile({
    required String publicKeyPath,
    required String inputPath,
    required String outputPath,
  }) async {
    final publicKeyPem = await File(publicKeyPath).readAsString();
    final publicKey = _parsePublicKey(publicKeyPem);

    // Generar clave AES-256 e IV aleatorios
    final aesKey = Key.fromSecureRandom(32);
    final iv = IV.fromSecureRandom(16);

    // Encriptar datos con AES-CBC
    final fileBytes = await File(inputPath).readAsBytes();
    final aesEncrypter = Encrypter(AES(aesKey, mode: AESMode.cbc));
    final encryptedData = aesEncrypter.encryptBytes(fileBytes, iv: iv);

    // Encriptar la clave AES con RSA
    final rsaEncrypter = Encrypter(RSA(publicKey: publicKey));
    final encryptedAesKey = rsaEncrypter.encryptBytes(aesKey.bytes);

    // Formato: [keyLen(4B)] [encryptedKey] [IV(16B)] [encryptedData]
    final keyBytes = encryptedAesKey.bytes;
    final keyLen = keyBytes.length;

    final output = BytesBuilder();
    output.add([
      (keyLen >> 24) & 0xFF,
      (keyLen >> 16) & 0xFF,
      (keyLen >> 8) & 0xFF,
      keyLen & 0xFF,
    ]);
    output.add(keyBytes);
    output.add(iv.bytes);
    output.add(encryptedData.bytes);

    await File(outputPath).writeAsBytes(output.toBytes());
  }

  // parsea clave privada en formato PEM clasico o OpenSSH
  static RSAPrivateKey _parsePrivateKey(String content) {
    final trimmed = content.trim();
    if (trimmed.startsWith('-----BEGIN OPENSSH PRIVATE KEY-----')) {
      return _parseOpenSshPrivateKey(trimmed);
    }
    return RSAKeyParser().parse(trimmed) as RSAPrivateKey;
  }

  // parsea el formato OpenSSH (openssh-key-v1), solo sin passphrase
  static RSAPrivateKey _parseOpenSshPrivateKey(String pem) {
    final lines = pem.split('\n').where((l) => !l.startsWith('-----')).join();
    final data = base64.decode(lines);

    const magic = 'openssh-key-v1';
    if (String.fromCharCodes(data.sublist(0, magic.length)) != magic) {
      throw Exception('Formato OpenSSH no valido');
    }

    // helper: leer un campo length-prefixed de src en la posicion p
    Uint8List readField(Uint8List src, List<int> p) {
      final len = ByteData.sublistView(src.sublist(p[0], p[0] + 4)).getUint32(0);
      p[0] += 4;
      final field = src.sublist(p[0], p[0] + len);
      p[0] += len;
      return field;
    }

    int readUint32(Uint8List src, List<int> p) {
      final val = ByteData.sublistView(src.sublist(p[0], p[0] + 4)).getUint32(0);
      p[0] += 4;
      return val;
    }

    BigInt readMpint(Uint8List src, List<int> p) {
      final bytes = readField(src, p);
      var result = BigInt.zero;
      for (final b in bytes) { result = (result << 8) | BigInt.from(b); }
      return result;
    }

    final p = [magic.length + 1]; // +1 por el null byte del magic

    final cipherName = utf8.decode(readField(data, p));
    readField(data, p); // kdfname
    readField(data, p); // kdfoptions

    if (cipherName != 'none') throw Exception('Claves con passphrase no soportadas');

    readUint32(data, p);  // numero de claves
    readField(data, p);   // public key blob

    // bloque privado: tiene sus propios offsets
    final blob = readField(data, p);
    final bp = [0];

    final check1 = readUint32(blob, bp);
    final check2 = readUint32(blob, bp);
    if (check1 != check2) throw Exception('Clave corrupta o con passphrase');

    utf8.decode(readField(blob, bp)); // key type "ssh-rsa"
    final n    = readMpint(blob, bp); // modulus
    readMpint(blob, bp);              // public exponent
    final d    = readMpint(blob, bp); // private exponent
    readMpint(blob, bp);              // iqmp
    final pVal = readMpint(blob, bp); // prime p
    final q    = readMpint(blob, bp); // prime q

    return RSAPrivateKey(n, d, pVal, q);
  }

  // Desencriptar un archivo con clave privada RSA
  static Future<void> decryptFile({
    required String privateKeyPath,
    required String inputPath,
    required String outputPath,
  }) async {
    final privateKeyPem = await File(privateKeyPath).readAsString();
    final privateKey = _parsePrivateKey(privateKeyPem);

    final fileBytes = await File(inputPath).readAsBytes();

    // Leer longitud de la clave encriptada
    final keyLen = (fileBytes[0] << 24) |
        (fileBytes[1] << 16) |
        (fileBytes[2] << 8) |
        fileBytes[3];

    // Extraer las partes del archivo
    final encryptedKeyBytes = fileBytes.sublist(4, 4 + keyLen);
    final ivBytes = fileBytes.sublist(4 + keyLen, 4 + keyLen + 16);
    final encryptedDataBytes = fileBytes.sublist(4 + keyLen + 16);

    // Desencriptar clave AES con RSA
    final rsaEncrypter = Encrypter(RSA(privateKey: privateKey));
    final aesKeyBytes = rsaEncrypter.decryptBytes(
      Encrypted(Uint8List.fromList(encryptedKeyBytes)),
    );

    // Desencriptar datos con AES-CBC
    final aesKey = Key(Uint8List.fromList(aesKeyBytes));
    final iv = IV(Uint8List.fromList(ivBytes));
    final aesEncrypter = Encrypter(AES(aesKey, mode: AESMode.cbc));
    final decryptedBytes = aesEncrypter.decryptBytes(
      Encrypted(Uint8List.fromList(encryptedDataBytes)),
      iv: iv,
    );

    await File(outputPath).writeAsBytes(decryptedBytes);
  }
}
