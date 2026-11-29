"""Demonstrate a public JWK directory across a key rotation.

Run from the repository root::

    .venv/bin/python examples/jwk_directory_rotation.py

Two freshly generated local keys are used.  The internal directory keeps
private material; the exported directories only ever contain public keys
plus each key's current/retired approval status.
"""

import json

from cryptography.hazmat.primitives.asymmetric import rsa

from josepy import jwa, jwk, jwkset


def _key() -> jwk.JWKRSA:
    return jwk.JWKRSA(key=rsa.generate_private_key(public_exponent=65537, key_size=2048))


def main() -> None:
    first, second = _key(), _key()

    # 1. Directory with the first signing key, exported for verifiers.
    directory = jwkset.JWKSet().add(first)
    old_directory = directory.export()
    old_signature = directory.sign(b"issued before rotation", jwa.RS256)

    # 2. Rotate: add the new key, retire the old one, export again.
    old_kid = old_signature.signature.combined.kid
    rotated = directory.add(second).retire(old_kid)
    new_directory = rotated.export()
    new_signature = rotated.sign(b"issued after rotation", jwa.RS256)

    print("old directory:", old_directory.json_dumps(indent=2))
    print("new directory:", new_directory.json_dumps(indent=2))
    print("old result, old directory:", old_directory.verify(old_signature))
    print("old result, new directory:", new_directory.verify(old_signature))
    print("new result, new directory:", new_directory.verify(new_signature))

    # 3. Exports contain public members only.
    for directory_json in (old_directory, new_directory):
        assert not any(
            jwkset.PRIVATE_MEMBERS.intersection(entry)
            for entry in json.loads(directory_json.json_dumps())["keys"]
        )
    for entry in rotated:
        print("status", entry.kid, "->", new_directory.status(entry.kid).value)


if __name__ == "__main__":
    main()
