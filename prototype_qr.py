import base64
import csv
import hashlib
import json
from pathlib import Path

import qrcode
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

BASE_DIR = Path(__file__).parent
KEYS_DIR = BASE_DIR / "keys"
OUT_DIR = BASE_DIR / "output"


def generer_cles() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    KEYS_DIR.mkdir(exist_ok=True)
    priv_path = KEYS_DIR / "issuer_private.pem"
    pub_path = KEYS_DIR / "issuer_public.pem"

    if priv_path.exists() and pub_path.exists():
        priv = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
        pub = serialization.load_pem_public_key(pub_path.read_bytes())
        return priv, pub

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    priv_path.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return priv, pub


def payload_canonique(doc: dict) -> bytes:
    # Sérialisation déterministe pour que la signature reste stable
    return json.dumps(doc, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def signer_et_generer_qr(doc: dict, priv: Ed25519PrivateKey) -> Path:
    OUT_DIR.mkdir(exist_ok=True)
    data_bytes = payload_canonique(doc)
    signature = priv.sign(data_bytes)

    enveloppe = {
        "doc": doc,
        "sig": base64.b64encode(signature).decode("ascii"),
    }
    qr_texte = json.dumps(enveloppe, ensure_ascii=False, separators=(",", ":"))

    img = qrcode.make(qr_texte)
    fichier_qr = OUT_DIR / f"{doc['id']}.png"
    img.save(fichier_qr)
    return fichier_qr


def verifier_qr_texte(qr_texte: str, pub: Ed25519PublicKey) -> tuple[bool, str]:
    try:
        enveloppe = json.loads(qr_texte)
        doc = enveloppe["doc"]
        sig = base64.b64decode(enveloppe["sig"])
        pub.verify(sig, payload_canonique(doc))
        return True, f"VALIDE — {doc['nom']} ({doc['diplome']}, {doc['annee']})"
    except Exception as exc:
        return False, f"INVALIDE / FALSIFIE — {exc}"


def creer_csv_exemple(csv_path: Path) -> None:
    if csv_path.exists():
        return
    lignes = [
        {"id": "DIP-2026-001", "nom": "Amina Hassan", "diplome": "Licence Info", "annee": "2026", "emetteur": "Univ-DJ"},
        {"id": "DIP-2026-002", "nom": "Idriss Omar", "diplome": "Master Cyber", "annee": "2026", "emetteur": "Univ-DJ"},
        {"id": "DIP-2026-003", "nom": "Fatouma Ali", "diplome": "Licence Reseau", "annee": "2026", "emetteur": "Univ-DJ"},
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["id", "nom", "diplome", "annee", "emetteur"])
        writer.writeheader()
        writer.writerows(lignes)


def main() -> None:
    priv, pub = generer_cles()
    csv_path = BASE_DIR / "diplomes.csv"
    creer_csv_exemple(csv_path)

    # 1) Signature en lot depuis CSV (zéro saisie manuelle ligne par ligne)
    qr_payloads = {}
    with csv_path.open("r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            qr_path = signer_et_generer_qr(row, priv)
            # On garde aussi le texte JSON pour simuler la lecture du QR dans le test
            data_bytes = payload_canonique(row)
            sig_b64 = base64.b64encode(priv.sign(data_bytes)).decode("ascii")
            qr_payloads[row["id"]] = json.dumps({"doc": row, "sig": sig_b64}, ensure_ascii=False)
            print(f"QR généré : {qr_path}")

    # 2) Test positif (document authentique)
    ok, msg = verifier_qr_texte(qr_payloads["DIP-2026-001"], pub)
    print("Test 1 (original) :", ok, "->", msg)

    # 3) Test négatif (modification d'une lettre dans le nom)
    falsifie = json.loads(qr_payloads["DIP-2026-001"])
    falsifie["doc"]["nom"] = "Amina Hassn"
    ok2, msg2 = verifier_qr_texte(json.dumps(falsifie, ensure_ascii=False), pub)
    print("Test 2 (falsifié) :", ok2, "->", msg2)

    # Empreinte de la clé publique (utile pour le dossier technique)
    fp = hashlib.sha256(
        pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).hexdigest()[:16]
    Path("test_valide.json").write_text(qr_payloads["DIP-2026-001"], encoding="utf-8")
    print("Empreinte clé publique (SHA-256 court) :", fp)

if __name__ == "__main__":
    main()