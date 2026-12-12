"""Generate one RSA-2048 private key per Render service, for the NODE_PRIVATE_KEY env var.

    python make_keys.py

Writes render_keys/<service>.pem (multi-line PEM) and render_keys/<service>.txt
(same key on one line, with \\n escapes) - paste either one into the service's
NODE_PRIVATE_KEY on Render. The folder is git-ignored: NEVER commit these keys,
whoever has the teacher's key can sign grades as the teacher.
Existing keys are kept, so running it twice does not change any identity.
"""
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app import node_id_for, private_key_from_pem

SERVICES = ["handous-grades-teacher", "handous-grades-mehdi", "handous-grades-sami",
            "handous-grades-registrar", "handous-grades-dean"]
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "render_keys")


def main():
    os.makedirs(OUT, exist_ok=True)
    for service in SERVICES:
        pem_path = os.path.join(OUT, service + ".pem")
        if os.path.exists(pem_path):
            with open(pem_path, "rb") as f:
                pem = f.read()
            state = "kept"
        else:
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
            with open(pem_path, "wb") as f:
                f.write(pem)
            state = "new "
        with open(os.path.join(OUT, service + ".txt"), "w", encoding="ascii") as f:
            f.write(pem.decode("ascii").strip().replace("\n", "\\n"))
        node_id = node_id_for(private_key_from_pem(pem).public_key())
        print(f"{state} {service:26s} -> {node_id}")
    print(f"\nKeys in {OUT}\nPaste each one into NODE_PRIVATE_KEY of the matching Render service.")


if __name__ == "__main__":
    main()
