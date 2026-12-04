import ipaddress
import json
import math
import os
import re
import time
from collections import Counter, defaultdict
from pathlib import Path

import requests

from botsv3_journal import lire_evenements
from ia import demander_gemini

CACHE = Path("cache")
CACHE.mkdir(exist_ok=True)


# ---------------------------------------------------------------- utilitaires

def champ(texte, nom):
    """Renvoie la valeur de  nom=valeur  ou  nom="valeur"  dans une ligne de log."""
    m = re.search(r"\b" + nom + r'="([^"]*)"', texte)
    if not m:
        m = re.search(r"\b" + nom + r"=(\S*)", texte)
    if m:
        return m.group(1).strip()
    return ""


def extraire_version(texte):
    """'Git version 2.18.0' -> '2.18.0'"""
    m = re.search(r"\d+\.\d+[\w.]*", texte)
    if m:
        return m.group(0).rstrip(".")
    return ""


def ip_privee(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def ip_publique(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# ------------------------------------------------- 1. agent de découverte

# Paquets Linux dont on garde la version
PAQUETS_SERVEUR = ["httpd", "httpd24", "apache2", "nginx", "openssh-server", "openssh", "openssl",
                   "mysql-server", "mariadb-server", "sudo", "bash", "php", "tomcat8", "sendmail", "kernel"]

COMPTES_SYSTEME = ["system", "local service", "network service", "anonymous logon", "root", "login", "reboot", "-", ""]

SEUIL_SERVICE = 20   # nombre minimum de connexions pour compter un port / une relation


def nouvel_actif():
    return {"evenements": 0, "sourcetypes": set(), "os": "", "ips": set(), "ip_publique": "",
            "utilisateurs": set(), "logiciels": {}, "ports_ecoute": set(),
            "sources_internet": set(), "constats": set()}


def agent_decouverte():
    """Parcourt les événements BOTS v3 et construit l'inventaire des actifs."""
    cache = CACHE / "decouverte.json"
    if cache.exists():
        return json.loads(cache.read_text(encoding="utf-8"))

    actifs = defaultdict(nouvel_actif)  
    comptes_cloud = {}     
    flux = Counter()       
    ips_vues = defaultdict(Counter)       
    bannieres = defaultdict(Counter)      

    for host, source, st, raw in lire_evenements():
        a = actifs[host]
        a["evenements"] += 1
        a["sourcetypes"].add(st)

        # --- Système d'exploitation
        if st == "WinHostMon" and raw.startswith("Type=OperatingSystem"):
            a["os"] = champ(raw, "OS") + " (build " + champ(raw, "BuildNumber") + ")"

        elif st == "Unix:Version":
            a["os"] = "Linux " + champ(raw, "os_release")

        # --- Logiciels installés (Windows)
        elif st == "Script:InstalledApps":
            for appli in raw.split("\n\n"):          
                nom = champ(appli, "DisplayName")
                version = champ(appli, "DisplayVersion") or extraire_version(nom)
                if nom and version:
                    a["logiciels"][nom] = version

        # --- Paquets installés (Linux)
        elif st == "package":
            if not a["os"]:
                a["os"] = "Ubuntu Linux" if "ubuntu" in raw else "Amazon Linux"
            for ligne in raw.splitlines()[1:]:
                colonnes = ligne.split()
                if len(colonnes) >= 2 and colonnes[0] in PAQUETS_SERVEUR:
                    version = extraire_version(colonnes[1])
                    if version:
                        a["logiciels"][colonnes[0]] = version

        # --- Ports en écoute
        elif st in ("Script:ListeningPorts", "Unix:ListeningPorts"):
            port = champ(raw, "dest_port")
            if champ(raw, "dest_ip") in ("0.0.0.0", "*", "::") and port.isdigit():
                a["ports_ecoute"].add(int(port))

        # --- Adresses IP
        elif st == "Script:GetEndpointInfo":
            a["ips"].add(champ(raw, "local_ip"))
            a["ip_publique"] = champ(raw, "public_ip")

        elif st == "interfaces":
            for ligne in raw.splitlines()[1:]:
                colonnes = ligne.split()
                if len(colonnes) > 2 and colonnes[0] != "lo" and "." in colonnes[2]:
                    a["ips"].add(colonnes[2].split("/")[0])

        # --- Comptes utilisateurs
        elif st == "WinEventLog:Security" and "EventCode=4624" in raw:
            noms = [n.strip() for n in re.findall(r"Account Name:\s*([^\r\n]+)", raw)]
            if len(noms) >= 2 and not noms[1].endswith("$") and not noms[1].startswith(("DWM-", "UMFD-")):
                a["utilisateurs"].add(noms[1])

        elif st == "osquery:results":
            m = re.search(r'"username":"([^"]+)"', raw)
            if m:
                a["utilisateurs"].add(m.group(1))
            if "UAC_Disabled" in raw and '"data":"0"' in raw:
                a["constats"].add("UAC désactivé (EnableLUA=0)")

        elif st == "Unix:UserAccounts":
            if champ(raw, "shell").endswith("sh"):
                a["utilisateurs"].add(champ(raw, "user"))

        elif st == "linux_secure":
            m = re.search(r"sshd.* from (\d+\.\d+\.\d+\.\d+)", raw)
            if m and ip_publique(m.group(1)):
                a["ports_ecoute"].add(22)
                a["sources_internet"].add(m.group(1))
                a["constats"].add("SSH accessible depuis Internet")
            m = re.search(r"Accepted \w+ for (\S+)", raw)
            if m:
                a["utilisateurs"].add(m.group(1))

        elif st == "ms:aad:signin":
            e = json.loads(raw)
            nom = e["userPrincipalName"]
            if nom not in comptes_cloud:
                comptes_cloud[nom] = {"applications": set(), "mfa": False}
            comptes_cloud[nom]["applications"].add(e.get("appDisplayName") or "?")
            if e.get("mfaRequired"):
                comptes_cloud[nom]["mfa"] = True

        # --- Pare-feu : connexions venant d'Internet bloquées
        elif st == "cisco:asa":
            m = re.search(r"denied.* from (\d+\.\d+\.\d+\.\d+)", raw)
            if m and ip_publique(m.group(1)):
                a["sources_internet"].add(m.group(1))

        # --- Trafic réseau
        elif st in ("stream:tcp", "stream:http", "stream:mysql", "stream:smb"):
            e = json.loads(raw)
            src, dst, port = e.get("src_ip"), e.get("dest_ip"), e.get("dest_port")
            if src and dst and port:
                flux[(src, dst, int(port))] += 1
                for ip in (src, dst):
                    if ip_privee(ip):
                        ips_vues[host][ip] += 1
            m = re.match(r"([A-Za-z][\w\-]*)/(\d+\.\d+[\w.]*)", str(e.get("server") or ""))
            if m and dst and ip_privee(dst):
                bannieres[dst][(m.group(1), m.group(2))] += 1

    for host, a in actifs.items():
        if not a["ips"] and ips_vues[host]:
            a["ips"].add(ips_vues[host].most_common(1)[0][0])

    ip_vers_host = {}
    for host, a in actifs.items():
        for ip in a["ips"]:
            ip_vers_host[ip] = host

    for (src, dst, port), n in flux.items():
        if dst.endswith(".255") or dst.startswith("169.254."):
            continue
        if dst not in ip_vers_host and ip_privee(dst) and port < 10000 and n >= SEUIL_SERVICE:
            ip_vers_host[dst] = dst
            actifs[dst]["ips"].add(dst)

    for ip, versions in bannieres.items():
        if ip in ip_vers_host and not actifs[ip_vers_host[ip]]["logiciels"]:
            for (nom, version), n in versions.items():
                if n >= SEUIL_SERVICE:
                    actifs[ip_vers_host[ip]]["logiciels"][nom] = version

    # Ports de service, exposition à Internet et relations entre actifs
    relations = Counter()
    for (src, dst, port), n in flux.items():
        if dst not in ip_vers_host:
            continue
        cible = ip_vers_host[dst]
        if ip_publique(src):
            actifs[cible]["sources_internet"].add(src)
        if n >= SEUIL_SERVICE and port < 10000:     
            actifs[cible]["ports_ecoute"].add(port)
            source = ip_vers_host.get(src)
            if source and source != cible:
                relations[(source, cible, port)] += n

    # Mise en forme du résultat
    inventaire = []
    for host in sorted(actifs):
        a = actifs[host]
        if re.fullmatch(r"ip-\d+-\d+-\d+-\d+", host):
            ip = host[3:].replace("-", ".")
            if ip in ip_vers_host and ip_vers_host[ip] != host:
                continue
            a["ips"].add(ip)
        utilisateurs = [u for u in a["utilisateurs"] if u.lower() not in COMPTES_SYSTEME]
        inventaire.append({
            "host": host,
            "os": a["os"],
            "ips": sorted(a["ips"]),
            "ip_publique": a["ip_publique"],
            "utilisateurs": sorted(utilisateurs),
            "logiciels": a["logiciels"],
            "ports_ecoute": sorted(a["ports_ecoute"]),
            "nb_sources_internet": len(a["sources_internet"]),
            "constats": sorted(a["constats"]),
            "evenements": a["evenements"],
            "sourcetypes": sorted(a["sourcetypes"]),
        })

    liste_comptes = [{"compte": nom, "applications": sorted(c["applications"]), "mfa": c["mfa"]}
                     for nom, c in sorted(comptes_cloud.items())]
    liste_relations = [{"source": s, "cible": c, "port": p, "connexions": n}
                       for (s, c, p), n in relations.most_common()]

    resultat = {"actifs": inventaire, "comptes_cloud": liste_comptes, "relations": liste_relations}
    cache.write_text(json.dumps(resultat, indent=2, ensure_ascii=False), encoding="utf-8")
    return resultat


# ---------------------------------------------- 2. agent de classification

PORTS_SENSIBLES = [21, 22, 23, 445, 1433, 3306, 3389, 5900]


def resume_actif(a):
    """Ce que l'on montre à l'IA pour un actif (sans les listes trop longues)."""
    return {"host": a["host"], "os": a["os"], "ips": a["ips"], "ip_publique": a["ip_publique"],
            "ports_ecoute": a["ports_ecoute"], "nb_sources_internet": a["nb_sources_internet"],
            "nb_utilisateurs": len(a["utilisateurs"]), "logiciels": a["logiciels"],
            "constats": a["constats"], "evenements": a["evenements"], "sourcetypes": a["sourcetypes"]}


def agent_classification(inventaire):
    """Criticité (1 à 5) = moyenne de 4 notes sur 5 :
    fréquence d'utilisation (logs émis + connexions reçues) et exposition réseau
    (connexions venant d'Internet), calculées à partir des logs,
    type d'actif, rôle métier et sensibilité des données (jugés par Gemini)."""
    actifs = inventaire["actifs"]
    avis = demander_gemini(
        "Tu es analyste SOC. Voici les actifs découverts dans les logs Splunk BOTS v3 de l'entreprise "
        "fictive Frothly. Pour CHAQUE actif, déduis de son nom, de son OS, de ses ports, "
        "de ses logiciels et de ses sourcetypes :\n"
        "- type : nature de l'actif en français (ex. 'Poste de travail Windows', 'Serveur web', "
        "'Serveur base de données', 'Équipement réseau (pare-feu)', 'Serveur SIEM (Splunk)', "
        "'Service cloud AWS', 'Service SaaS', 'Serveur interne (découvert par le trafic)'...)\n"
        "- role : importance pour le métier, entier de 1 à 5\n"
        "- donnees : sensibilité des données manipulées, entier de 1 à 5\n"
        "- justification : une phrase\n"
        'Réponds en JSON : [{"host": ..., "type": ..., "role": ..., "donnees": ..., "justification": ...}]\n\n'
        + json.dumps([resume_actif(a) for a in actifs], ensure_ascii=False))
    avis = {x["host"]: x for x in avis}

 
    connexions_recues = Counter()
    for r in inventaire["relations"]:
        connexions_recues[r["cible"]] += r["connexions"]
    activite = {a["host"]: a["evenements"] + connexions_recues[a["host"]] for a in actifs}
    max_activite = max(activite.values())

    resultats = []
    for a in actifs:
        # Fréquence : échelle logarithmique car l'activité va de 0 à plusieurs centaines de milliers
        frequence = 1 + round(4 * math.log(1 + activite[a["host"]]) / math.log(1 + max_activite))

        port_sensible = any(p in PORTS_SENSIBLES for p in a["ports_ecoute"])
        if a["nb_sources_internet"] > 0:
            exposition = 5 if port_sensible else 4
        elif len(a["ports_ecoute"]) > 5:
            exposition = 3
        elif a["ports_ecoute"]:
            exposition = 2
        else:
            exposition = 1

        x = avis.get(a["host"], {})
        role = min(5, max(1, int(x.get("role", 3))))
        donnees = min(5, max(1, int(x.get("donnees", 3))))
        resultats.append({
            "host": a["host"],
            "type": x.get("type", "Inconnu"),
            "criteres": {"frequence": frequence, "exposition": exposition, "role": role, "donnees": donnees},
            "criticite": round((frequence + exposition + role + donnees) / 4),
            "justification_ia": x.get("justification", ""),
        })
    return resultats


# ---------------------------------- 3. agent d'intelligence des vulnérabilités

def normaliser_cpe(cpe):
    """Accepte le format court (cpe:2.3:a:apache:http_server:2.2.34) comme le format complet
    (cpe:2.3:a:apache:http_server:2.2.34:*:*:*:*:*:*:*) et renvoie la forme courte.
    Refuse ce qui n'est pas un CPE, et un CPE sans version (« * » ou « - ») qui ramènerait
    les CVE de toutes les versions du produit."""
    if not isinstance(cpe, str):
        return None
    parties = cpe.strip().split(":")
    if len(parties) < 6 or parties[:2] != ["cpe", "2.3"] or parties[2] not in ("a", "o", "h"):
        return None
    if any(p in ("", "*", "-") for p in parties[3:6]):
        return None
    while len(parties) > 6 and parties[-1] in ("*", "-", ""):
        parties.pop()
    return ":".join(parties)


def trouver_cpe(inventaire):
    """Gemini traduit chaque logiciel (et chaque OS) détecté en identifiant CPE 2.3 du NIST NVD.
    Renvoie {host: {"httpd 2.2.34": "cpe:2.3:a:apache:http_server:2.2.34", ...}}."""
    libelles = set()
    for a in inventaire["actifs"]:
        libelles.update(f"{nom} {version}" for nom, version in a["logiciels"].items())
        if a["os"]:
            libelles.add(a["os"])

    reponse = demander_gemini(
        "Tu es expert en gestion des vulnérabilités. Pour chaque logiciel ou système d'exploitation "
        "ci-dessous (relevé dans des logs d'août 2018), donne l'identifiant CPE 2.3 exact du NIST NVD "
        "(cpe:2.3:partie:éditeur:produit:version), avec une version que la NVD connaît :\n"
        "- normalise la version (ex. OpenSSH 7.4p1 -> 7.4 ; Symantec Endpoint Protection 14.2.760.0000 -> 14.2)\n"
        "- pour Windows 10, convertis le numéro de build en version commerciale (ex. build 17134 -> 1803)\n"
        "- échappe les caractères spéciaux comme le veut la norme CPE (ex. notepad\\+\\+)\n"
        "- mets null pour ce qui n'a pas de CVE utiles (runtimes, pilotes, composants, version inconnue)\n"
        "- deux libellés du même produit et de la même version (ex. éditions Pro et Enterprise de Windows) "
        "reçoivent le même CPE\n"
        'Réponds en JSON : {"<libellé exact reçu>": "<cpe ou null>", ...}\n\n'
        + json.dumps(sorted(libelles), ensure_ascii=False))

    valides = {}
    for lib, cpe in reponse.items():
        cpe = normaliser_cpe(cpe)
        if lib in libelles and cpe:
            valides[lib] = cpe
    print(f"   {len(valides)} logiciels / OS traduits en CPE sur {len(libelles)}")
    resultat = {}
    for a in inventaire["actifs"]:
        cpes = {}
        for lib in [f"{n} {v}" for n, v in a["logiciels"].items()] + [a["os"]]:
            if lib in valides and valides[lib] not in cpes.values():
                cpes[lib] = valides[lib]
        resultat[a["host"]] = cpes
    return resultat


def interroger_nvd(cpe):
    """Toutes les CVE qui touchent ce CPE (API NVD 2.0). Le résultat est gardé dans cache/."""
    fichier = CACHE / ("nvd_" + re.sub(r"[^a-zA-Z0-9.]", "_", cpe) + ".json")
    if fichier.exists():
        return json.loads(fichier.read_text(encoding="utf-8"))

    cle_api = os.environ.get("NVD_API_KEY")
    entetes = {"apiKey": cle_api} if cle_api else {}
    cves = []
    debut = 0
    while True:
        time.sleep(0.7 if cle_api else 6.5)
        r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                         params={"virtualMatchString": cpe, "startIndex": debut, "resultsPerPage": 2000},
                         headers=entetes, timeout=60)
        r.raise_for_status()
        page = r.json()

        for v in page["vulnerabilities"]:
            cve = v["cve"]
            cvss = 0.0
            for version_cvss in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if cve.get("metrics", {}).get(version_cvss):
                    cvss = cve["metrics"][version_cvss][0]["cvssData"]["baseScore"]
                    break
            description = ""
            for d in cve["descriptions"]:
                if d["lang"] == "en":
                    description = d["value"][:200]
            cves.append({"cve": cve["id"], "cvss": cvss, "description": description})

        debut += page["resultsPerPage"]
        if debut >= page["totalResults"]:
            break

    fichier.write_text(json.dumps(cves, ensure_ascii=False), encoding="utf-8")
    return cves


def charger_kev():
    """Catalogue CISA des vulnérabilités activement exploitées (KEV) : {cve: infos}."""
    fichier = CACHE / "cisa_kev.json"
    if not fichier.exists():
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        fichier.write_bytes(requests.get(url, timeout=60).content)
    catalogue = json.loads(fichier.read_text(encoding="utf-8"))
    return {v["cveID"]: v for v in catalogue["vulnerabilities"]}


def charger_epss(cves):
    """Probabilité d'exploitation dans les 30 jours (FIRST EPSS) pour une liste de CVE."""
    fichier = CACHE / "epss.json"
    scores = {}
    if fichier.exists():
        scores = json.loads(fichier.read_text())

    manquantes = [c for c in cves if c not in scores]
    if manquantes:
        r = requests.get("https://api.first.org/data/v1/epss", params={"cve": ",".join(manquantes)}, timeout=60)
        r.raise_for_status()
        for c in manquantes:
            scores[c] = 0.0
        for ligne in r.json()["data"]:
            scores[ligne["cve"]] = float(ligne["epss"])
        fichier.write_text(json.dumps(scores))
    return scores


def agent_vulnerabilites(inventaire):
    """Pour chaque logiciel : CVE + CVSS (NVD), CVE exploitées (CISA KEV), probabilité (EPSS)."""
    kev = charger_kev()
    cpe_par_actif = trouver_cpe(inventaire)
    fiches = {}     

    for actif in inventaire["actifs"]:
        for logiciel, cpe in cpe_par_actif[actif["host"]].items():
            if logiciel in fiches:
                continue
            print("   NVD :", cpe)
            try:
                cves = interroger_nvd(cpe)
            except requests.HTTPError as e:      # CPE proposé par l'IA mais refusé par la NVD
                print("      ignoré :", e)
                continue
            cves.sort(key=lambda c: c["cvss"], reverse=True)
            top10 = cves[:10]
            epss = charger_epss([c["cve"] for c in top10])   # EPSS sur les 10 CVE les plus graves

            cves_kev = []
            for c in cves:
                if c["cve"] in kev:
                    infos = kev[c["cve"]]
                    cves_kev.append({**c, "ransomware": infos["knownRansomwareCampaignUse"] == "Known",
                                     "action_cisa": infos["requiredAction"]})
            for c in top10:
                c["epss"] = epss[c["cve"]]

            fiches[logiciel] = {
                "logiciel": logiciel,
                "cpe": cpe,
                "nb_cves": len(cves),
                "nb_critiques": len([c for c in cves if c["cvss"] >= 9]),
                "cvss_max": cves[0]["cvss"] if cves else 0.0,
                "epss_max": max([c["epss"] for c in top10], default=0.0),
                "cves_kev": cves_kev,
                "top_cves": top10,
            }

    resultat = []
    for actif in inventaire["actifs"]:
        liste = [fiches[l] for l in cpe_par_actif[actif["host"]] if l in fiches]
        resultat.append({"host": actif["host"], "vulnerabilites": liste})
    return resultat


# ------------------------------------------------ 4. agent d'évaluation du risque

def niveau_risque(score, evalue):
    if not evalue:
        return "Non évalué (aucune version logicielle connue)"
    if score >= 70:
        return "Critique"
    if score >= 40:
        return "Élevé"
    if score >= 20:
        return "Moyen"
    return "Faible"


def agent_risque(classification, vulnerabilites):
    """Risque (0-100) = criticité/5  x  CVSS max/10  x  probabilité d'exploitation.
    Probabilité = 1 si une CVE est dans CISA KEV (déjà exploitée), sinon 0,5 + 0,5 x EPSS max."""
    vulns = {v["host"]: v["vulnerabilites"] for v in vulnerabilites}
    risques = []
    for c in classification:
        fiches = vulns.get(c["host"], [])
        cvss_max = max([f["cvss_max"] for f in fiches], default=0.0)
        epss_max = max([f["epss_max"] for f in fiches], default=0.0)
        nb_kev = sum(len(f["cves_kev"]) for f in fiches)

        if nb_kev > 0:
            probabilite = 1.0
        else:
            probabilite = 0.5 + 0.5 * epss_max

        score = round(100 * (c["criticite"] / 5) * (cvss_max / 10) * probabilite)
        risques.append({
            "host": c["host"],
            "type": c["type"],
            "criticite": c["criticite"],
            "cvss_max": cvss_max,
            "nb_cves": sum(f["nb_cves"] for f in fiches),
            "nb_cves_kev": nb_kev,
            "probabilite": round(probabilite, 2),
            "score": score,
            "niveau": niveau_risque(score, len(fiches) > 0),
        })
    risques.sort(key=lambda r: r["score"], reverse=True)
    return risques


# --------------------------------------------------- 5. agent de remédiation

CATEGORIES = ["Application de correctifs", "Mise à jour de version", "Segmentation réseau",
              "Activation du MFA", "Renforcement des configurations"]


def agent_remediation(inventaire, vulnerabilites, risques):
    """Gemini propose les remédiations à partir des faits établis par les agents précédents.
    Chaque recommandation : {host, categorie, action, priorite (1 = urgent ... 4)}."""
    actifs = {a["host"]: a for a in inventaire["actifs"]}
    vulns = {v["host"]: v["vulnerabilites"] for v in vulnerabilites}
    faits = []
    for r in risques:
        a = actifs[r["host"]]
        faits.append({
            **r,
            "ports_ecoute": a["ports_ecoute"],
            "nb_sources_internet": a["nb_sources_internet"],
            "constats": a["constats"],
            "logiciels_vulnerables": [
                {"logiciel": f["logiciel"], "nb_critiques": f["nb_critiques"], "cvss_max": f["cvss_max"],
                 "cves_kev": [c["cve"] for c in f["cves_kev"][:5]], "nb_cves_kev": len(f["cves_kev"])}
                for f in vulns.get(r["host"], [])],
        })
    sans_mfa = [c for c in inventaire["comptes_cloud"] if not c["mfa"]]

    reponse = demander_gemini(
        "Tu es analyste SOC. À partir des résultats d'analyse ci-dessous (entreprise Frothly, logs d'août 2018), "
        "propose des recommandations de remédiation concrètes et actionnables, en français.\n"
        f"- categorie : une parmi {CATEGORIES}\n"
        "- priorite : 1 (urgent : CVE dans CISA KEV, compte sans MFA, port sensible exposé à Internet) "
        "à 4 (faible)\n"
        "- host : nom exact d'un actif ou d'un compte cloud fourni\n"
        "- pense aux correctifs, aux versions plus maintenues, à la segmentation (bases de données, ports "
        "exposés), au MFA des comptes cloud et au durcissement (constats relevés)\n"
        "- cite les CVE fournies quand c'est utile mais n'en invente aucune\n"
        'Réponds en JSON : [{"host": ..., "categorie": ..., "action": ..., "priorite": ...}]\n\n'
        "ACTIFS :\n" + json.dumps(faits, ensure_ascii=False) + "\n\n"
        "COMPTES CLOUD SANS MFA :\n" + json.dumps(sans_mfa, ensure_ascii=False))

    connus = set(actifs) | {c["compte"] for c in inventaire["comptes_cloud"]}
    recos = [{"host": r["host"], "categorie": r["categorie"], "action": r["action"],
              "priorite": min(4, max(1, int(r["priorite"])))}
             for r in reponse if r.get("host") in connus and r.get("categorie") in CATEGORIES]
    recos.sort(key=lambda r: r["priorite"])
    return recos


def rediger_rapport_ia(risques, recommandations):
    """Synthèse exécutive rédigée par Gemini."""
    return demander_gemini(
        "Tu es un analyste SOC. Rédige en français, en Markdown, une synthèse exécutive (15 lignes max) puis "
        "un plan d'action priorisé, à partir de ces résultats d'analyse. N'invente aucune CVE ni aucun actif. "
        "N'utilise pas de titre de niveau 1 ou 2.\n\n"
        "RISQUES :\n" + json.dumps(risques[:10], ensure_ascii=False) + "\n\n"
        "RECOMMANDATIONS :\n" + json.dumps(recommandations[:40], ensure_ascii=False),
        json_attendu=False)
