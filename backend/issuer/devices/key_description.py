"""Parses Android's KeyDescription attestation extension.

Structure (Android "Key and ID attestation"; extension OID
1.3.6.1.4.1.11129.2.1.17):

    KeyDescription ::= SEQUENCE {
        attestationVersion       INTEGER,
        attestationSecurityLevel ENUMERATED,   -- 0 Software, 1 TEE, 2 StrongBox
        keyMintVersion           INTEGER,
        keyMintSecurityLevel     ENUMERATED,
        attestationChallenge     OCTET STRING,
        uniqueId                 OCTET STRING,
        softwareEnforced         AuthorizationList,
        hardwareEnforced         AuthorizationList,
    }

AuthorizationList is a SEQUENCE of optional explicitly tagged fields. Only the
tags the issuer checks are decoded; unknown tags (which newer Android versions
add) are skipped, so new phones still parse.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import der

KEY_DESCRIPTION_OID = "1.3.6.1.4.1.11129.2.1.17"

# AuthorizationList tags used by the issuer.
TAG_PURPOSE = 1
TAG_ALGORITHM = 2
TAG_EC_CURVE = 10
TAG_NO_AUTH_REQUIRED = 503
TAG_USER_AUTH_TYPE = 504
TAG_AUTH_TIMEOUT = 505
TAG_ORIGIN = 702
TAG_ROOT_OF_TRUST = 704
TAG_ATTESTATION_APPLICATION_ID = 709

# Enumerated values.
PURPOSE_SIGN = 2
ALGORITHM_EC = 3
EC_CURVE_P256 = 1
ORIGIN_GENERATED = 0
VERIFIED_BOOT_VERIFIED = 0
SECURITY_LEVELS = {0: "software", 1: "trusted_environment", 2: "strongbox"}


@dataclass(frozen=True)
class RootOfTrust:
    device_locked: bool
    verified_boot_state: int


@dataclass(frozen=True)
class AuthorizationList:
    fields: dict[int, der.Tlv] = field(default_factory=dict)

    def has(self, tag: int) -> bool:
        return tag in self.fields

    def integer(self, tag: int) -> int | None:
        return der.as_int(self.fields[tag]) if tag in self.fields else None

    def integer_set(self, tag: int) -> set[int]:
        return der.as_int_set(self.fields[tag]) if tag in self.fields else set()


@dataclass(frozen=True)
class AttestationApplicationId:
    package_names: tuple[str, ...]
    signature_digests: tuple[str, ...]  # lowercase hex SHA-256


@dataclass(frozen=True)
class KeyDescription:
    attestation_version: int
    attestation_security_level: int
    challenge: bytes
    software_enforced: AuthorizationList
    hardware_enforced: AuthorizationList

    def lookup(self, tag: int) -> tuple[AuthorizationList | None, bool]:
        """Returns the list holding `tag` (hardware first) and whether it is
        hardware-enforced."""
        if self.hardware_enforced.has(tag):
            return self.hardware_enforced, True
        if self.software_enforced.has(tag):
            return self.software_enforced, False
        return None, False

    def root_of_trust(self) -> RootOfTrust | None:
        # Only the secure hardware can vouch for the boot state.
        holder = self.hardware_enforced
        if not holder.has(TAG_ROOT_OF_TRUST):
            return None
        items = der.parse_contents(
            der.expect(holder.fields[TAG_ROOT_OF_TRUST], der.SEQUENCE).value
        )
        if len(items) < 3:
            raise der.DerError("RootOfTrust is too short.")
        der.as_octets(items[0])  # verifiedBootKey
        return RootOfTrust(
            device_locked=der.as_bool(items[1]),
            verified_boot_state=der.as_int(items[2]),
        )

    def application_id(self) -> AttestationApplicationId | None:
        holder, _ = self.lookup(TAG_ATTESTATION_APPLICATION_ID)
        if holder is None:
            return None
        inner = der.parse_single(
            der.as_octets(holder.fields[TAG_ATTESTATION_APPLICATION_ID])
        )
        items = der.parse_contents(der.expect(inner, der.SEQUENCE).value)
        if len(items) != 2:
            raise der.DerError("AttestationApplicationId must have two fields.")
        packages = []
        for info in der.parse_contents(der.expect(items[0], der.SET).value):
            parts = der.parse_contents(der.expect(info, der.SEQUENCE).value)
            if len(parts) != 2:
                raise der.DerError("AttestationPackageInfo must have two fields.")
            packages.append(der.as_octets(parts[0]).decode("utf-8"))
            der.as_int(parts[1])  # version
        digests = [
            der.as_octets(item).hex()
            for item in der.parse_contents(der.expect(items[1], der.SET).value)
        ]
        return AttestationApplicationId(tuple(packages), tuple(digests))


def parse_key_description(extension_value: bytes) -> KeyDescription:
    items = der.parse_contents(
        der.expect(der.parse_single(extension_value), der.SEQUENCE).value
    )
    if len(items) < 8:
        raise der.DerError("KeyDescription is too short.")
    return KeyDescription(
        attestation_version=der.as_int(items[0]),
        attestation_security_level=der.as_int(items[1]),
        challenge=der.as_octets(items[4]),
        software_enforced=_authorization_list(items[6]),
        hardware_enforced=_authorization_list(items[7]),
    )


def _authorization_list(tlv: der.Tlv) -> AuthorizationList:
    fields: dict[int, der.Tlv] = {}
    for item in der.parse_contents(der.expect(tlv, der.SEQUENCE).value):
        if item.tag_class != der.CONTEXT or not item.constructed:
            raise der.DerError("AuthorizationList fields must be explicit tags.")
        if item.number in fields:
            raise der.DerError(f"Duplicate AuthorizationList tag {item.number}.")
        fields[item.number] = der.parse_single(item.value)
    return AuthorizationList(fields)
