# Projet 2 — Découverte des actifs et gestion des vulnérabilités (BOTS v3)

Plateforme multi-agents qui analyse le jeu de données officiel **Splunk Boss of the SOC v3**
(entreprise fictive *Frothly*, août 2018, 2 030 269 événements) pour découvrir les actifs, évaluer leur
criticité, rechercher leurs vulnérabilités (NIST NVD, CISA KEV, FIRST EPSS), calculer un risque et
proposer des remédiations.

## Architecture

```
botsv3_journal.py   lecture directe des fichiers de l'index Splunk (journal.gz), sans installer Splunk
agents.py           les 5 agents (une fonction chacun)
ia.py               appel à l'API Google Gemini (gratuite), réponses gardées dans cache/
main.py             orchestrateur : enchaîne les agents, écrit les livrables dans sorties/, dessine le graphe
dashboard.py        tableau de bord Streamlit (relit les fichiers de sorties/)
```

| Agent | Entrée | Sortie |
|---|---|---|
| 1. Découverte | logs BOTS v3 | actifs (OS, IP, comptes, logiciels + versions, ports), comptes cloud, relations réseau |
| 2. Classification | inventaire | criticité 1-5 = moyenne(fréquence, exposition, rôle métier, données) ; fréquence et exposition sont calculées, **Gemini** juge le type d'actif, le rôle métier et la sensibilité des données |
| 3. Vulnérabilités | inventaire | **Gemini** traduit chaque logiciel / OS en CPE, puis CVE + CVSS (NVD), CVE exploitées (CISA KEV), probabilité (EPSS) |
| 4. Risque | criticité + CVE | score 0-100 = 100 × criticité/5 × CVSS max/10 × probabilité d'exploitation |
| 5. Remédiation | tout | **Gemini** propose correctifs, mises à jour, segmentation, MFA, durcissement, et rédige la synthèse |

Ce qui doit être exact et reproductible reste du code : lecture des logs, données NVD / CISA KEV / EPSS,
fréquence et exposition, formule du risque. L'IA ne reçoit que des faits déjà établis et ses réponses sont
vérifiées (actif connu, catégorie connue, note entre 1 et 5, CPE bien formé et accepté par la NVD).

Critères calculés de la classification :
- **Fréquence** (1-5) : activité de l'actif = événements qu'il envoie + connexions qu'il reçoit des autres
  actifs, sur une échelle logarithmique. Les connexions reçues comptent pour qu'un serveur sans logs mais très
  sollicité (ex. la base MySQL du site web) ne soit pas sous-estimé.
- **Exposition** (1-5) : 4 ou 5 si l'actif est réellement contacté depuis Internet (5 avec un port sensible :
  21, 22, 23, 445, 1433, 3306, 3389, 5900), sinon 1 à 3 selon le nombre de ports ouverts. L'adresse publique
  d'un poste n'est pas prise en compte : c'est son adresse de sortie NAT, pas la preuve qu'il est joignable.

Probabilité d'exploitation : 1 si une CVE du logiciel est dans CISA KEV, sinon 0,5 + 0,5 × EPSS max.
Niveaux : Critique ≥ 70, Élevé ≥ 40, Moyen ≥ 20, Faible en dessous.

### Les données

Le jeu de données BOTS v3 est distribué sous forme d'index Splunk. Au lieu d'installer Splunk, `botsv3_journal.py`
lit directement les événements bruts dans `var/lib/splunk/botsv3/db/db_*/rawdata/journal.gz` (27 buckets).

Sourcetypes utilisés par l'agent de découverte : `WinHostMon`, `Script:InstalledApps`,
`Script:ListeningPorts`, `Script:GetEndpointInfo`, `package`, `Unix:Version`, `Unix:ListeningPorts`,
`Unix:UserAccounts`, `interfaces`, `WinEventLog:Security` (4624), `linux_secure`, `osquery:results`,
`ms:aad:signin`, `cisco:asa`, `stream:tcp/http/mysql/smb`.

Les serveurs qui n'envoient pas de logs sont aussi découverts grâce au trafic réseau : une IP privée inconnue
qui reçoit au moins 20 connexions sur un même port (< 10000) devient un actif. Pour un actif sans inventaire
logiciel, l'en-tête HTTP `Server:` de ses réponses (ex. `Apache/2.2.34 (Amazon)`, vu au moins 20 fois) donne
le logiciel et sa version.


## Installation

1. Télécharger le jeu de données sur https://github.com/splunk/botsv3 (`botsv3_data_set.tgz`) et
   l'extraire dans l'un de ces dossiers :
   `~/Téléchargements/botsv3_app/botsv3_data_set`, `~/Téléchargements/botsv3_data_set`,
   `~/Downloads/botsv3_data_set` ou `data/botsv3_data_set`.
2. Installer les dépendances :
   ```bash
   python3 -m venv .venv && source .venv/bin/activate
   pip install -r requirements.txt
   ```
3. *(optionnel)* `export NVD_API_KEY=...` pour accélérer les requêtes à la NVD (clé gratuite sur
   https://nvd.nist.gov/developers/request-an-api-key).
4. Créer une clé API Gemini gratuite sur https://aistudio.google.com/apikey et la coller dans le
   fichier `.env` :
   ```
   GEMINI_API_KEY=ta_cle
   # GEMINI_MODEL=gemini-flash-latest
   ```
   Le pipeline fait 4 appels à Gemini par analyse, ce qui tient dans le quota gratuit. En cas de
   quota dépassé (erreur 429) ou de serveur surchargé (erreur 503), `ia.py` attend puis réessaie
   6 fois. Si l'erreur persiste, relancer plus tard ou choisir un autre modèle
   (ex. `GEMINI_MODEL=gemini-2.5-flash`) : le cache dépend du modèle, les appels sont alors refaits.

## Utilisation

```bash
python main.py              
streamlit run dashboard.py  # puis ouvrir http://localhost:8501
```

Le dossier `cache/` garde le résultat de la découverte et les réponses des API (NVD, CISA KEV, EPSS, Gemini).
Pour redemander l'avis de l'IA, supprimer `cache/gemini_*.json`.
Pour relire les logs, supprimer `cache/decouverte.json` ; pour tout recalculer, supprimer `cache/`.

## Livrables (dossier `sorties/`)

| Livrable demandé | Fichier | Résultat obtenu |
|---|---|---|
| Inventaire automatisé des actifs | `inventaire.json` | 29 actifs, 7 comptes cloud, 8 relations |
| Cartographie des dépendances | `graphe_actifs.html` | graphe interactif (actifs, comptes, applications SaaS, flux) |
| Base de connaissances des vulnérabilités | `vulnerabilites.json` | 26 logiciels versionnés, 101 CVE distinctes présentes dans KEV (dont 3 liées à des ransomwares) |
| Tableau de bord des risques | `dashboard.py` (+ `risques.json`, `classification.json`) | 15 actifs évalués : 7 critiques, 8 élevés ; 14 non évalués |
| Rapport de recommandations généré par IA | `rapport_recommandations.md` (+ `recommandations.json`) | 22 recommandations (16 urgentes) et synthèse rédigées par Gemini |
