/// A semantic SD-JWT disclosure: salt, claim name, and claim value.
///
/// This model's JSON form is a named object for application use. RFC 9901's
/// encoded disclosure array and Base64URL representation are handled by the
/// SD-JWT codec milestone.
class Disclosure {
  const Disclosure({
    required this.salt,
    required this.claimName,
    required this.claimValue,
  });

  final String salt;
  final String claimName;
  final Object? claimValue;

  Map<String, Object?> toJson() => {
        'salt': salt,
        'claim': claimName,
        'value': claimValue,
      };

  factory Disclosure.fromJson(Map<String, Object?> json) {
    final salt = json['salt'];
    final claimName = json['claim'];
    if (salt is! String) {
      throw const FormatException('"salt" must be a string.');
    }
    if (claimName is! String || claimName.isEmpty) {
      throw const FormatException('"claim" must be a non-empty string.');
    }
    if (!json.containsKey('value')) {
      throw const FormatException('Missing required field "value".');
    }
    return Disclosure(
      salt: salt,
      claimName: claimName,
      claimValue: json['value'],
    );
  }
}
