# Rapport de recommandations — BOTS v3 (Frothly)

## Synthèse rédigée par l'IA (Gemini)

### Synthèse exécutive

L'analyse de sécurité met en évidence un niveau de risque critique sur l'infrastructure, principalement concentré sur les serveurs web (notamment les instances `gacrux`, `hoth`, `mars` et `ip-172-16-0-109.ec2.internal`) affichant des scores de 78 à 80. Ces serveurs cumulent des milliers de CVE, dont plusieurs dizaines référencées dans le catalogue CISA KEV (Known Exploited Vulnerabilities), avec des indices CVSS atteignant 10.0. De plus, les postes de travail Windows (`ABUNGST-L`, `BGIST-L`, `BSTOLL-L`) présentent un niveau de risque élevé avec des centaines de vulnérabilités et des failles d'administration (UAC). L'exposition de services sensibles sur Internet, l'absence de MFA sur certains comptes et l'utilisation de composants logiciels obsolètes (PHP 5.3.29, Apache 2.2.34) exposent directement l'organisation à un risque critique de compromission totale.

### Plan d'action priorisé

#### Priorité 1 : Mesures d'urgence et durcissement critique
* **Exposition réseau (Serveurs web) :** Restreindre immédiatement l'accès au service SSH (port 22) depuis Internet sur les instances `gacrux.i-0920036c8ca91e501` et `mars.i-08e52f8b5a034012d` via les groupes de sécurité AWS et les ACL.
* **Segmentation (Bases de données) :** Isoler les serveurs de bases de données (`172.16.2.234` et `172.16.3.197`) en restreignant l'exposition du port MySQL (3306) aux seuls serveurs applicatifs légitimes.
* **Gestion des identités :** Activer l'authentification multifacteur (MFA) pour les comptes cloud impactés (`ghoppy@froth.ly`, `jacobsmythe@frothly.onmicrosoft.com`, `klagerfield@froth.ly`) et leurs accès aux services Office 365.
* **Postes de travail :** Activer le contrôle de compte d'utilisateur (`UAC / EnableLUA=1`) sur les postes Windows concernés, notamment `BSTOLL-L`.
* **Correction KEV :** Appliquer en urgence les correctifs de sécurité pour traiter les vulnérabilités de la liste KEV CISA sur le serveur `hoth` (Apache, Tomcat, Bash) et `gacrux.i-06fea586f3d3c8ce8` (noyau Linux).

#### Priorité 2 : Mises à niveau et correctifs applicatifs
* **Obsolescence logicielle :** Mettre à jour les versions obsolètes de PHP (5.3.29) et d'Apache HTTP Server (2.2.34) vers des versions supportées sur l'ensemble des instances `gacrux` et sur `ip-172-16-0-109.ec2.internal`.
* **Postes de travail Windows :** Déployer les correctifs de sécurité du système d'exploitation et des logiciels tiers (notamment pour traiter la CVE-2020-1147) sur les postes `ABUNGST-L` et `BGIST-L`.

## Actifs les plus à risque

| Actif | Type | Criticité | CVSS max | CVE (dont KEV) | Score | Niveau |
|---|---|---|---|---|---|---|
| gacrux.i-06fea586f3d3c8ce8 | Serveur web | 4/5 | 10.0 | 5624 (22) | 80 | Critique |
| gacrux.i-0920036c8ca91e501 | Serveur web | 4/5 | 10.0 | 5624 (22) | 80 | Critique |
| gacrux.i-09cbc261e84259b54 | Serveur web | 4/5 | 10.0 | 5624 (22) | 80 | Critique |
| gacrux.i-0cc93bade2b3cba63 | Serveur web | 4/5 | 10.0 | 5624 (22) | 80 | Critique |
| hoth | Serveur web | 4/5 | 10.0 | 295 (10) | 80 | Critique |
| mars.i-08e52f8b5a034012d | Serveur web | 4/5 | 10.0 | 5385 (21) | 80 | Critique |
| ip-172-16-0-109.ec2.internal | Serveur web | 4/5 | 9.8 | 40 (1) | 78 | Critique |
| ABUNGST-L | Poste de travail Windows | 3/5 | 10.0 | 8143 (75) | 60 | Élevé |
| BGIST-L | Poste de travail Windows | 3/5 | 9.9 | 1792 (1) | 59 | Élevé |
| BSTOLL-L | Poste de travail Windows | 3/5 | 9.9 | 1849 (4) | 59 | Élevé |
| BTUN-L | Poste de travail Windows | 3/5 | 9.9 | 1843 (3) | 59 | Élevé |
| FYODOR-L | Poste de travail Windows | 3/5 | 9.9 | 1792 (1) | 59 | Élevé |
| JWORTOS-L | Poste de travail Windows | 3/5 | 9.9 | 1843 (3) | 59 | Élevé |
| MKRAEUS-L | Poste de travail Windows | 3/5 | 9.9 | 1843 (3) | 59 | Élevé |
| PCERF-L | Poste de travail Windows | 3/5 | 9.9 | 1843 (3) | 59 | Élevé |
| 172.16.2.234 | Serveur base de données | 3/5 | 0.0 | 0 (0) | 0 | Non évalué (aucune version logicielle connue) |
| 172.16.3.197 | Serveur base de données | 3/5 | 0.0 | 0 (0) | 0 | Non évalué (aucune version logicielle connue) |
| 192.168.9.20 | Serveur web | 2/5 | 0.0 | 0 (0) | 0 | Non évalué (aucune version logicielle connue) |
| 192.168.9.31 | Serveur web | 3/5 | 0.0 | 0 (0) | 0 | Non évalué (aucune version logicielle connue) |
| FROTHLY-FW1 | Équipement réseau (pare-feu) | 4/5 | 0.0 | 0 (0) | 0 | Non évalué (aucune version logicielle connue) |
| OD-FM-NA-i-0ad2d665d4bdace22.amazonaws.com | Service cloud AWS | 2/5 | 0.0 | 0 (0) | 0 | Non évalué (aucune version logicielle connue) |
| SEPM | Serveur interne (découvert par le trafic) | 3/5 | 0.0 | 0 (0) | 0 | Non évalué (aucune version logicielle connue) |
| console.us.code42.com:443 | Service SaaS | 3/5 | 0.0 | 0 (0) | 0 | Non évalué (aucune version logicielle connue) |
| ip-172-31-36-235 | Service cloud AWS | 2/5 | 0.0 | 0 (0) | 0 | Non évalué (aucune version logicielle connue) |
| matar | Serveur interne (découvert par le trafic) | 4/5 | 0.0 | 0 (0) | 0 | Non évalué (aucune version logicielle connue) |
| ntesla | Serveur interne (découvert par le trafic) | 2/5 | 0.0 | 0 (0) | 0 | Non évalué (aucune version logicielle connue) |
| serverless | Service cloud AWS | 4/5 | 0.0 | 0 (0) | 0 | Non évalué (aucune version logicielle connue) |
| splunk.froth.ly | Serveur SIEM (Splunk) | 4/5 | 0.0 | 0 (0) | 0 | Non évalué (aucune version logicielle connue) |
| splunkhwf.froth.ly | Serveur SIEM (Splunk) | 4/5 | 0.0 | 0 (0) | 0 | Non évalué (aucune version logicielle connue) |

## Plan de remédiation (par priorité)

### Priorité 1

- **gacrux.i-0920036c8ca91e501** — *Renforcement des configurations* : Restreindre l'accès au service SSH (port 22) depuis Internet en configurant les règles de sécurité AWS et les listes de contrôle d'accès (ACL).
- **mars.i-08e52f8b5a034012d** — *Renforcement des configurations* : Restreindre l'accès au service SSH (port 22) depuis Internet en configurant les règles de sécurité AWS et les listes de contrôle d'accès (ACL).
- **BSTOLL-L** — *Renforcement des configurations* : Activer le contrôle de compte d'utilisateur (UAC / EnableLUA=1) sur le poste de travail Windows.
- **MKRAEUS-L** — *Renforcement des configurations* : Activer le contrôle de compte d'utilisateur (UAC / EnableLUA=1) sur le poste de travail Windows.
- **ghoppy@froth.ly** — *Activation du MFA* : Activer l'authentification multifacteur (MFA) pour le compte cloud et ses accès aux applications Office 365.
- **jacobsmythe@frothly.onmicrosoft.com** — *Activation du MFA* : Activer l'authentification multifacteur (MFA) pour le compte cloud et son accès à Office 365 Exchange Online.
- **klagerfield@froth.ly** — *Activation du MFA* : Activer l'authentification multifacteur (MFA) pour le compte cloud et ses accès aux applications Office 365.
- **hoth** — *Application de correctifs* : Appliquer les correctifs de sécurité pour traiter les vulnérabilités critiques listées dans la KEV CISA, notamment CVE-2024-38475, CVE-2021-40438 et CVE-2019-0211 sur Apache, ainsi que les failles sur Tomcat et Bash.
- **gacrux.i-06fea586f3d3c8ce8** — *Application de correctifs* : Mettre à jour le noyau Linux et les composants système pour corriger les CVE KEV identifiées (ex: CVE-2021-22555, CVE-2023-0266, CVE-2018-14634, CVE-2021-40438).
- **172.16.2.234** — *Segmentation réseau* : Isoler le serveur de base de données (port MySQL 3306 exposé) derrière une segmentation réseau stricte limitant l'accès aux seuls serveurs applicatifs autorisés.
- **172.16.3.197** — *Segmentation réseau* : Isoler le serveur de base de données (port MySQL 3306 exposé) derrière une segmentation réseau stricte limitant l'accès aux seuls serveurs applicatifs autorisés.

### Priorité 2

- **gacrux.i-06fea586f3d3c8ce8** — *Mise à jour de version* : Mettre à jour PHP 5.3.29 et httpd 2.2.34 qui sont des versions obsolètes et non maintenues vers des versions supportées.
- **gacrux.i-0920036c8ca91e501** — *Mise à jour de version* : Mettre à jour PHP 5.3.29 et httpd 2.2.34 qui sont des versions obsolètes et non maintenues vers des versions supportées.
- **gacrux.i-09cbc261e84259b54** — *Mise à jour de version* : Mettre à jour PHP 5.3.29 et httpd 2.2.34 qui sont des versions obsolètes et non maintenues vers des versions supportées.
- **gacrux.i-0cc93bade2b3cba63** — *Mise à jour de version* : Mettre à jour PHP 5.3.29 et httpd 2.2.34 qui sont des versions obsolètes et non maintenues vers des versions supportées.
- **ip-172-16-0-109.ec2.internal** — *Mise à jour de version* : Mettre à jour Apache 2.2.34 vers une version récente et maintenue pour corriger la CVE-2021-40438.
- **ABUNGST-L** — *Application de correctifs* : Mettre à jour Google Chrome et les composants Windows pour traiter les CVE listées dans la KEV CISA (ex: CVE-2020-1147).
- **BGIST-L** — *Application de correctifs* : Appliquer les correctifs de sécurité du système d'exploitation Windows pour corriger la CVE-2020-1147.
- **BTUN-L** — *Application de correctifs* : Appliquer les correctifs de sécurité sur les logiciels tiers (7-Zip, Notepad++) et le système d'exploitation Windows.
- **FYODOR-L** — *Application de correctifs* : Appliquer les correctifs de sécurité du système d'exploitation Windows pour corriger la CVE-2020-1147.
- **JWORTOS-L** — *Application de correctifs* : Appliquer les correctifs de sécurité sur les postes de travail Windows pour traiter les vulnérabilités KEV.
- **PCERF-L** — *Application de correctifs* : Appliquer les correctifs de sécurité sur les postes de travail Windows pour traiter les vulnérabilités KEV.
