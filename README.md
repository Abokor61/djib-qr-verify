# Djib-QR-Verify

Prototype (MVP) de vérification hors ligne de diplômes, attestations et certifications par QR code et signature **Ed25519** (Concours National de l'Innovation — Forum Cyber Djibouti, Décembre 2026).

- **Vidéo de démonstration :** https://youtu.be/yY3cxpC-R9o
- **Empreinte clé publique :** `d92645bd9997bb92` (la clé privée est isolée côté émetteur et absente de ce dépôt)
- **Fichiers inclus :** `prototype_qr.py`, `verify_qr.py`, `diplomes.csv`, `test_valide.json`, `keys/issuer_public.pem`, `output/DIP-2026-001.png`

## Test rapide hors ligne
1. Vérifier la signature sur `test_valide.json` avec `verify_qr.py` (résultat attendu : **VALIDE**).
```bash
cd djib-qr-verify
python verify_qr.py test_valide.json keys/issuer_public.pem
```

2. Pour la démonstration vidéo, la falsification a été simulée en modifiant `test_valide.json` sur place (pas de fichier `test_faux.json` séparé dans ce dépôt).
