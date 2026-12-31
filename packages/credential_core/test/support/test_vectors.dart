import 'dart:convert';
import 'dart:io';

/// Repository-level shared vectors. `dart test` runs from the package
/// directory, so the path is relative to `packages/credential_core`.
const testVectorsPath = '../../test-vectors';

/// Reads a vector file as trimmed text, e.g. `valid/status_list.txt`.
String readVectorText(String relativePath) =>
    File('$testVectorsPath/$relativePath').readAsStringSync().trim();

/// Reads a vector JSON object, e.g. `keys/issuer_public_jwk.json`.
Map<String, Object?> readVectorJson(String relativePath) =>
    (jsonDecode(readVectorText(relativePath)) as Map).cast<String, Object?>();

/// Reads a vector JSON array.
List<Object?> readVectorJsonList(String relativePath) =>
    (jsonDecode(readVectorText(relativePath)) as List).cast<Object?>();
