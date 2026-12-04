"""Appel à l'API Google Gemini.

    clé dans le fichier .env :  GEMINI_API_KEY=...
                                GEMINI_MODEL=gemini-flash-latest

Chaque réponse est gardée dans cache/ : un 2e lancement ne consomme pas de quota
et donne exactement le même résultat (supprimer cache/gemini_*.json pour redemander).
"""
import hashlib
import json
import os
import time
from pathlib import Path

import requests

CACHE = Path("cache")
CACHE.mkdir(exist_ok=True)

if Path(".env").exists():
    for ligne in Path(".env").read_text(encoding="utf-8").splitlines():
        if "=" in ligne and not ligne.strip().startswith("#"):
            nom, valeur = ligne.split("=", 1)
            os.environ.setdefault(nom.strip(), valeur.strip().strip('"\''))
URL = "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent"


def demander_gemini(consigne, json_attendu=True):
    """Envoie la consigne à Gemini. Renvoie un objet Python (json_attendu) ou du texte."""
    modele = os.environ.get("GEMINI_MODEL", "gemini-flash-latest")
    cle = hashlib.sha256((modele + consigne).encode()).hexdigest()[:16]
    fichier = CACHE / f"gemini_{cle}.json"
    if fichier.exists():
        texte = json.loads(fichier.read_text(encoding="utf-8"))
    else:
        cle_api = os.environ.get("GEMINI_API_KEY")
        if not cle_api:
            raise SystemExit("GEMINI_API_KEY manquante : créer une clé gratuite sur "
                             "https://aistudio.google.com/apikey puis la mettre dans le fichier .env")
        corps = {"contents": [{"parts": [{"text": consigne}]}],
                 "generationConfig": {"temperature": 0.1}}
        if json_attendu:
            corps["generationConfig"]["responseMimeType"] = "application/json"

        for essai in range(6):
            r = requests.post(URL.format(modele), json=corps, headers={"x-goog-api-key": cle_api}, timeout=300)
            if r.status_code in (429, 500, 503):
                attente = 15 * (essai + 1)
                print(f"   Gemini {r.status_code}, nouvel essai dans {attente} s...")
                time.sleep(attente)
                continue
            if not r.ok:
                raise SystemExit(f"Erreur Gemini {r.status_code} : {r.text[:500]}")
            break
        else:
            raise SystemExit("Gemini ne répond pas (quota épuisé ?). Réessayer plus tard.")

        parties = r.json()["candidates"][0]["content"]["parts"]
        texte = "".join(p.get("text", "") for p in parties)
        fichier.write_text(json.dumps(texte, ensure_ascii=False), encoding="utf-8")

    return json.loads(texte) if json_attendu else texte
