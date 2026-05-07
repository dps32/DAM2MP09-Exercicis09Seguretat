import 'dart:io';
import 'package:flutter/material.dart';
import 'package:file_picker/file_picker.dart';
import 'crypto_utils.dart';

void main() {
  runApp(const CipherApp());
}

class CipherApp extends StatelessWidget {
  const CipherApp({super.key});

  @override
  Widget build(BuildContext context) {
    return const MaterialApp(
      title: 'Encriptador',
      debugShowCheckedModeBanner: false,
      home: HomePage(),
    );
  }
}

// Pantalla principal con tabs de encriptar/desencriptar
class HomePage extends StatefulWidget {
  const HomePage({super.key});
  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> with SingleTickerProviderStateMixin {
  late TabController _tabController;

  @override
  void initState() {
    super.initState();
    _tabController = TabController(length: 2, vsync: this);
  }

  @override
  void dispose() {
    _tabController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Encriptador de archivos'),
        bottom: TabBar(
          controller: _tabController,
          tabs: const [
            Tab(text: 'Encriptar'),
            Tab(text: 'Desencriptar'),
          ],
        ),
      ),
      body: TabBarView(
        controller: _tabController,
        children: const [EncryptTab(), DecryptTab()],
      ),
    );
  }
}

// Card para seleccionar un archivo con boton
class FilePickerCard extends StatelessWidget {
  final String title;
  final String? filePath;
  final String placeholder;
  final VoidCallback onSelect;

  const FilePickerCard({
    super.key,
    required this.title,
    required this.filePath,
    required this.placeholder,
    required this.onSelect,
  });

  @override
  Widget build(BuildContext context) {
    return Card(
      margin: const EdgeInsets.symmetric(vertical: 6),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(title, style: const TextStyle(fontWeight: FontWeight.bold)),
            const SizedBox(height: 8),
            Text(
              filePath ?? placeholder,
              style: TextStyle(
                color: filePath != null ? Colors.black87 : Colors.grey,
                fontSize: 12,
              ),
              overflow: TextOverflow.ellipsis,
              maxLines: 2,
            ),
            const SizedBox(height: 8),
            SizedBox(
              width: double.infinity,
              child: ElevatedButton(
                onPressed: onSelect,
                style: ElevatedButton.styleFrom(
                  backgroundColor: Colors.blueGrey.shade700,
                  foregroundColor: Colors.white,
                ),
                child: const Text('Seleccionar archivo'),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

// Mensaje de exito o error
class StatusMessage extends StatelessWidget {
  final String message;
  final bool isError;

  const StatusMessage({super.key, required this.message, required this.isError});

  @override
  Widget build(BuildContext context) {
    return Text(
      message,
      style: TextStyle(
        color: isError ? Colors.red : Colors.green.shade700,
        fontSize: 13,
      ),
    );
  }
}

class EncryptTab extends StatefulWidget {
  const EncryptTab({super.key});
  @override
  State<EncryptTab> createState() => _EncryptTabState();
}

class _EncryptTabState extends State<EncryptTab> {
  String? _publicKeyPath;
  String? _inputFilePath;
  bool _loading = false;
  String? _statusMessage;
  bool _isError = false;

  Future<void> _pickPublicKey() async {
    final result = await FilePicker.platform.pickFiles(
      dialogTitle: 'Seleccionar clave publica RSA',
    );
    if (result != null && result.files.single.path != null) {
      setState(() {
        _publicKeyPath = result.files.single.path;
        _statusMessage = null;
      });
    }
  }

  Future<void> _pickInputFile() async {
    final result = await FilePicker.platform.pickFiles(
      dialogTitle: 'Seleccionar archivo a encriptar',
    );
    if (result != null && result.files.single.path != null) {
      setState(() {
        _inputFilePath = result.files.single.path;
        _statusMessage = null;
      });
    }
  }

  Future<void> _encrypt() async {
    if (_publicKeyPath == null || _inputFilePath == null) {
      setState(() {
        _statusMessage = 'Selecciona la clave publica y el archivo a encriptar';
        _isError = true;
      });
      return;
    }

    final fileName = _inputFilePath!.split(Platform.pathSeparator).last;
    final outputPath = await FilePicker.platform.saveFile(
      dialogTitle: 'Guardar archivo encriptado',
      fileName: '$fileName.enc',
    );
    if (outputPath == null) return;

    setState(() { _loading = true; _statusMessage = null; });

    try {
      await CryptoUtils.encryptFile(
        publicKeyPath: _publicKeyPath!,
        inputPath: _inputFilePath!,
        outputPath: outputPath,
      );
      setState(() {
        _statusMessage = 'Archivo encriptado en:\n$outputPath';
        _isError = false;
      });
    } catch (e) {
      setState(() {
        _statusMessage = 'Error al encriptar: $e';
        _isError = true;
      });
    } finally {
      setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          FilePickerCard(
            title: 'Clave Publica RSA',
            filePath: _publicKeyPath,
            placeholder: 'Ninguna clave seleccionada...',
            onSelect: _pickPublicKey,
          ),
          FilePickerCard(
            title: 'Archivo a Encriptar',
            filePath: _inputFilePath,
            placeholder: 'Ningun archivo seleccionado...',
            onSelect: _pickInputFile,
          ),
          const SizedBox(height: 16),
          ElevatedButton(
            onPressed: _loading ? null : _encrypt,
            style: ElevatedButton.styleFrom(
              backgroundColor: Colors.indigo.shade700,
              foregroundColor: Colors.white,
              padding: const EdgeInsets.symmetric(vertical: 14),
            ),
            child: _loading
                ? const SizedBox(
                    height: 20, width: 20,
                    child: CircularProgressIndicator(color: Colors.white, strokeWidth: 2),
                  )
                : const Text('Encriptar archivo'),
          ),
          if (_statusMessage != null) ...[
            const SizedBox(height: 16),
            StatusMessage(message: _statusMessage!, isError: _isError),
          ],
        ],
      ),
    );
  }
}

class DecryptTab extends StatefulWidget {
  const DecryptTab({super.key});
  @override
  State<DecryptTab> createState() => _DecryptTabState();
}

class _DecryptTabState extends State<DecryptTab> {
  late String _privateKeyPath;
  String? _inputFilePath;
  String? _outputFilePath;
  bool _loading = false;
  String? _statusMessage;
  bool _isError = false;

  @override
  void initState() {
    super.initState();
    _privateKeyPath = CryptoUtils.defaultPrivateKeyPath;
  }

  Future<void> _pickPrivateKey() async {
    final result = await FilePicker.platform.pickFiles(
      dialogTitle: 'Seleccionar clave privada RSA',
    );
    if (result != null && result.files.single.path != null) {
      setState(() {
        _privateKeyPath = result.files.single.path!;
        _statusMessage = null;
      });
    }
  }

  Future<void> _pickInputFile() async {
    final result = await FilePicker.platform.pickFiles(
      dialogTitle: 'Seleccionar archivo encriptado',
    );
    if (result != null && result.files.single.path != null) {
      setState(() {
        _inputFilePath = result.files.single.path;
        _statusMessage = null;
      });
    }
  }

  Future<void> _pickOutputFile() async {
    String defaultName = 'decrypted_file';
    if (_inputFilePath != null) {
      defaultName = _inputFilePath!.split(Platform.pathSeparator).last;
      if (defaultName.endsWith('.enc')) {
        defaultName = defaultName.substring(0, defaultName.length - 4);
      }
    }

    final outputPath = await FilePicker.platform.saveFile(
      dialogTitle: 'Guardar archivo desencriptado',
      fileName: defaultName,
    );
    if (outputPath != null) {
      setState(() {
        _outputFilePath = outputPath;
        _statusMessage = null;
      });
    }
  }

  Future<void> _decrypt() async {
    if (_inputFilePath == null || _outputFilePath == null) {
      setState(() {
        _statusMessage = 'Selecciona el archivo encriptado y el destino';
        _isError = true;
      });
      return;
    }

    setState(() { _loading = true; _statusMessage = null; });

    try {
      await CryptoUtils.decryptFile(
        privateKeyPath: _privateKeyPath,
        inputPath: _inputFilePath!,
        outputPath: _outputFilePath!,
      );
      setState(() {
        _statusMessage = 'Archivo desencriptado en:\n$_outputFilePath';
        _isError = false;
      });
    } catch (e) {
      setState(() {
        _statusMessage = 'Error al desencriptar: $e';
        _isError = true;
      });
    } finally {
      setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          FilePickerCard(
            title: 'Clave Privada RSA',
            filePath: _privateKeyPath,
            placeholder: 'Ninguna clave seleccionada...',
            onSelect: _pickPrivateKey,
          ),
          FilePickerCard(
            title: 'Archivo Encriptado',
            filePath: _inputFilePath,
            placeholder: 'Ningun archivo seleccionado...',
            onSelect: _pickInputFile,
          ),
          FilePickerCard(
            title: 'Archivo Destino',
            filePath: _outputFilePath,
            placeholder: 'Selecciona donde guardar el resultado...',
            onSelect: _pickOutputFile,
          ),
          const SizedBox(height: 16),
          ElevatedButton(
            onPressed: _loading ? null : _decrypt,
            style: ElevatedButton.styleFrom(
              backgroundColor: Colors.indigo.shade700,
              foregroundColor: Colors.white,
              padding: const EdgeInsets.symmetric(vertical: 14),
            ),
            child: _loading
                ? const SizedBox(
                    height: 20, width: 20,
                    child: CircularProgressIndicator(color: Colors.white, strokeWidth: 2),
                  )
                : const Text('Desencriptar archivo'),
          ),
          if (_statusMessage != null) ...[
            const SizedBox(height: 16),
            StatusMessage(message: _statusMessage!, isError: _isError),
          ],
        ],
      ),
    );
  }
}
