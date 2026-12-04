"""Tableau de bord des risques :  streamlit run dashboard.py   (après python main.py)"""
import json
from pathlib import Path

import pandas as pd
import streamlit as st

SORTIES = Path("sorties")


def charger(nom):
    return json.loads((SORTIES / nom).read_text(encoding="utf-8"))


st.set_page_config(page_title="SOC multi-agents — BOTS v3", layout="wide")
st.title("Découverte des actifs et gestion des vulnérabilités — BOTS v3")

if not (SORTIES / "risques.json").exists():
    st.warning("Lancez d'abord `python main.py`.")
    st.stop()

inventaire = charger("inventaire.json")
risques = charger("risques.json")
vulnerabilites = charger("vulnerabilites.json")
recommandations = charger("recommandations.json")

df_risques = pd.DataFrame(risques)
c1, c2, c3, c4 = st.columns(4)
c1.metric("Actifs découverts", len(inventaire["actifs"]))
c2.metric("Actifs à risque critique", int((df_risques["niveau"] == "Critique").sum()))
c3.metric("CVE activement exploitées (KEV)", int(df_risques["nb_cves_kev"].sum()))
c4.metric("Comptes cloud sans MFA", sum(not c["mfa"] for c in inventaire["comptes_cloud"]))

onglets = st.tabs(["Risques", "Inventaire", "Cartographie", "Vulnérabilités", "Recommandations"])

with onglets[0]:
    st.bar_chart(df_risques.set_index("host")["score"])
    st.dataframe(df_risques, hide_index=True, width="stretch")

with onglets[1]:
    df = pd.DataFrame(inventaire["actifs"]).drop(columns=["sourcetypes"])
    df["logiciels"] = df["logiciels"].apply(lambda d: ", ".join(f"{k} {v}" for k, v in d.items()))
    st.dataframe(df, hide_index=True, width="stretch")
    st.subheader("Comptes cloud (Azure AD / Office 365)")
    st.dataframe(pd.DataFrame(inventaire["comptes_cloud"]), hide_index=True, width="stretch")

with onglets[2]:
    st.iframe(SORTIES / "graphe_actifs.html", height=860)
    st.caption("Rectangles = actifs (couleur = niveau de risque) · ronds = comptes (rouge = sans MFA) · "
               "losanges = applications SaaS · flèches étiquetées = flux réseau (port)")

with onglets[3]:
    lignes = []
    for v in vulnerabilites:
        for f in v["vulnerabilites"]:
            lignes.append({"host": v["host"], "logiciel": f["logiciel"], "nb_cves": f["nb_cves"],
                           "nb_critiques": f["nb_critiques"], "cvss_max": f["cvss_max"],
                           "epss_max": f["epss_max"], "KEV": ", ".join(c["cve"] for c in f["cves_kev"])})
    st.dataframe(pd.DataFrame(lignes), hide_index=True, width="stretch")

with onglets[4]:
    st.dataframe(pd.DataFrame(recommandations), hide_index=True, width="stretch")
    rapport = (SORTIES / "rapport_recommandations.md").read_text(encoding="utf-8")
    st.download_button("Télécharger le rapport (.md)", rapport, file_name="rapport_recommandations.md")
    st.markdown(rapport)
