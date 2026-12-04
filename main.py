"""Orchestrateur : enchaîne les 5 agents et écrit les livrables dans sorties/.

    python main.py
    streamlit run dashboard.py
"""
import json
import re
from pathlib import Path

from pyvis.network import Network

from agents import (agent_classification, agent_decouverte, agent_remediation, agent_risque,
                    agent_vulnerabilites, rediger_rapport_ia)

SORTIES = Path("sorties")
COULEURS = {"Critique": "#d62728", "Élevé": "#ff7f0e", "Moyen": "#e6c200", "Faible": "#2ca02c"}
OPTIONS_GRAPHE = """{
  "nodes": {"font": {"size": 16, "face": "arial"}, "margin": 8,
            "scaling": {"label": {"enabled": false, "drawThreshold": 0}}},
  "edges": {"smooth": {"type": "continuous"}, "font": {"size": 13, "align": "top"},
            "arrows": {"to": {"scaleFactor": 0.6}}},
  "physics": {"solver": "forceAtlas2Based",
              "forceAtlas2Based": {"gravitationalConstant": -60, "centralGravity": 0.015,
                                   "springLength": 120, "avoidOverlap": 0.6},
              "stabilization": {"iterations": 600, "fit": true}},
  "interaction": {"hover": true, "navigationButtons": true, "tooltipDelay": 150}
}"""

LEGENDE_GRAPHE = """
<div style="font-family:Arial,sans-serif;font-size:14px;padding:8px 4px;color:#1b2a41">
  <b>Cartographie des actifs — BOTS v3</b> &nbsp;·&nbsp;
  <span style="background:#d62728;color:#fff;padding:1px 6px;border-radius:3px">Critique</span>
  <span style="background:#ff7f0e;color:#fff;padding:1px 6px;border-radius:3px">Élevé</span>
  <span style="background:#9e9e9e;color:#fff;padding:1px 6px;border-radius:3px">Non évalué</span>
  &nbsp;rectangles = actifs · ronds = comptes (rouge = sans MFA) · losanges = applications SaaS ·
  flèches étiquetées = flux réseau (port) · survoler un élément pour le détail, molette pour zoomer
</div>"""


def ecrire(nom, donnees):
    (SORTIES / nom).write_text(json.dumps(donnees, indent=2, ensure_ascii=False), encoding="utf-8")


def dessiner_graphe(inventaire, risques):
    """Cartographie des dépendances : actifs, utilisateurs, applications cloud et flux réseau."""
    niveau = {r["host"]: r["niveau"] for r in risques}
    type_actif = {r["host"]: r["type"] for r in risques}
    g = Network(height="760px", width="100%", directed=True, cdn_resources="in_line")
    g.set_options(OPTIONS_GRAPHE)

    for a in inventaire["actifs"]:
        g.add_node(a["host"], label=a["host"], shape="box", color=COULEURS.get(niveau[a["host"]], "#9e9e9e"),
                   font={"color": "#ffffff"},
                   title=f"{type_actif[a['host']]}\n{a['os']}\nIP : {', '.join(a['ips'])}\nRisque : {niveau[a['host']]}")
        for u in a["utilisateurs"]:
            g.add_node(f"user:{u}", label=u, shape="dot", size=10, color="#1f77b4", title="Compte utilisateur")
            g.add_edge(f"user:{u}", a["host"], title="se connecte à", color="#9ecae1")

    for r in inventaire["relations"]:
        g.add_edge(r["source"], r["cible"], label=str(r["port"]), title=f"{r['connexions']} connexions",
                   width=1 + min(r["connexions"], 30000) / 6000)

    for c in inventaire["comptes_cloud"]:
        g.add_node(f"user:{c['compte']}", label=c["compte"], shape="dot", size=10,
                   color="#1f77b4" if c["mfa"] else "#d62728", title="MFA : " + ("oui" if c["mfa"] else "NON"))
        for app in c["applications"]:
            g.add_node(f"app:{app}", label=app, shape="diamond", size=8, color="#9467bd", title="Application SaaS")
            g.add_edge(f"user:{c['compte']}", f"app:{app}", color="#c5b0d5")

    html = g.generate_html()
    html = re.sub(r'<(script|link)[^>]*node_modules[^>]*>(</script>)?', "", html)
    html = html.replace("<body>", "<body>" + LEGENDE_GRAPHE, 1)
    (SORTIES / "graphe_actifs.html").write_text(html, encoding="utf-8")


def ecrire_rapport(risques, recommandations, synthese_ia):
    lignes = ["# Rapport de recommandations — BOTS v3 (Frothly)", ""]
    if synthese_ia:
        lignes += ["## Synthèse rédigée par l'IA (Gemini)", "", synthese_ia, ""]
    lignes += ["## Actifs les plus à risque", "",
               "| Actif | Type | Criticité | CVSS max | CVE (dont KEV) | Score | Niveau |",
               "|---|---|---|---|---|---|---|"]
    for r in risques:
        lignes.append(f"| {r['host']} | {r['type']} | {r['criticite']}/5 | {r['cvss_max']} | "
                      f"{r['nb_cves']} ({r['nb_cves_kev']}) | {r['score']} | {r['niveau']} |")
    lignes += ["", "## Plan de remédiation (par priorité)", ""]
    for p in sorted({r["priorite"] for r in recommandations}):
        lignes += [f"### Priorité {p}", ""]
        lignes += [f"- **{r['host']}** — *{r['categorie']}* : {r['action']}"
                   for r in recommandations if r["priorite"] == p]
        lignes.append("")
    (SORTIES / "rapport_recommandations.md").write_text("\n".join(lignes), encoding="utf-8")


def main():
    SORTIES.mkdir(exist_ok=True)

    print("1/5 Agent de découverte des actifs (lecture des journaux BOTS v3)...")
    inventaire = agent_decouverte()
    ecrire("inventaire.json", inventaire)
    print(f"    {len(inventaire['actifs'])} actifs, {len(inventaire['comptes_cloud'])} comptes cloud, "
          f"{len(inventaire['relations'])} relations")

    print("2/5 Agent de classification...")
    classification = agent_classification(inventaire)
    ecrire("classification.json", classification)

    print("3/5 Agent d'intelligence des vulnérabilités (NVD, CISA KEV, EPSS)...")
    vulnerabilites = agent_vulnerabilites(inventaire)
    ecrire("vulnerabilites.json", vulnerabilites)

    print("4/5 Agent d'évaluation du risque...")
    risques = agent_risque(classification, vulnerabilites)
    ecrire("risques.json", risques)

    print("5/5 Agent de remédiation...")
    recommandations = agent_remediation(inventaire, vulnerabilites, risques)
    ecrire("recommandations.json", recommandations)
    synthese = rediger_rapport_ia(risques, recommandations)
    print("    synthèse rédigée par Gemini")
    ecrire_rapport(risques, recommandations, synthese)

    dessiner_graphe(inventaire, risques)
    print(f"Terminé. Livrables dans {SORTIES}/ — lancer : streamlit run dashboard.py")


if __name__ == "__main__":
    main()
