import base64
import hashlib
import json
import sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def empreinte_cle(pub_bytes: bytes) -> str:
    return hashlib.sha256(pub_bytes).hexdigest()[:16]


def charger_cle_publique(pub_path: Path) -> Ed25519PublicKey:
    data = pub_path.read_bytes()
    cle = serialization.load_pem_public_key(data)
    if not isinstance(cle, Ed25519PublicKey):
        raise ValueError("La clé fournie n'est pas une clé Ed25519.")
    raw = cle.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    print(f"Clé publique chargée | Empreinte SHA-256 courte : {empreinte_cle(raw)}")
    return cle


def verifier_payload(payload_obj: dict, pub_key: Ed25519PublicKey) -> bool:
    data = payload_obj.get("doc")
    sig_b64 = payload_obj.get("sig")
    if not isinstance(data, dict) or not isinstance(sig_b64, str):
        print("Format de payload invalide.")
        return False

    message = json.dumps(
        data, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    try:
        signature = base64.b64decode(sig_b64, validate=True)
        pub_key.verify(signature, message)
        print("RÉSULTAT : True -> VALIDE (signature authentique et intégrité intacte)")
        print(
            f"Champs à comparer au document : id={data.get('id')} | "
            f"nom={data.get('nom')} | diplome={data.get('diplome')} | "
            f"annee={data.get('annee')} | emetteur={data.get('emetteur')}"
        )
        return True
    except Exception:
        print("RÉSULTAT : False -> INVALIDE / FALSIFIE")
        return False


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage : python verify_qr.py <chemin_payload.json> [chemin_issuer_public.pem]")
        sys.exit(1)

    payload_path = Path(sys.argv[1])
    pub_path = Path(sys.argv[2]) if len(sys.argv) >= 3 else Path("keys/issuer_public.pem")

    pub_key = charger_cle_publique(pub_path)
    payload_obj = json.loads(payload_path.read_text(encoding="utf-8"))
    valide = verifier_payload(payload_obj, pub_key)
    sys.exit(0 if valide else 1)


if __name__ == "__main__":
    main()