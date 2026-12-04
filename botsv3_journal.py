"""Lecture directe des données officielles BOTS v3, sans installer Splunk.

Le jeu de données BOTS v3 est un index Splunk : les événements bruts sont
stockés dans  var/lib/splunk/botsv3/db/<bucket>/rawdata/journal.gz.
Ce fichier est un flux d'"opcodes" binaires :

    0x03 / 0x04 / 0x05  définition d'un host / source / sourcetype (texte)
    0x06, 0x09          autres chaînes / données internes (ignorées)
    0x10 - 0x1f         changement d'état : host, source, sourcetype courants
    0x20 - 0x2f         un événement (en-tête + texte brut)

Les entiers sont codés en "varint" (7 bits par octet, comme protobuf).
"""
import gzip
from pathlib import Path

EMPLACEMENTS_POSSIBLES = [
    Path.home() / "Téléchargements" / "botsv3_app" / "botsv3_data_set",
    Path.home() / "Téléchargements" / "botsv3_data_set",
    Path.home() / "Downloads" / "botsv3_data_set",
    Path("data") / "botsv3_data_set",
]


def trouver_dataset():
    for chemin in EMPLACEMENTS_POSSIBLES:
        if (chemin / "var" / "lib" / "splunk" / "botsv3" / "db").is_dir():
            return chemin
    raise FileNotFoundError(
        "Dataset BOTS v3 introuvable. Téléchargez-le depuis https://github.com/splunk/botsv3 "
        "et extrayez-le dans ~/Téléchargements/botsv3_data_set"
    )


def _varint(data, i):
    valeur = decalage = 0
    while True:
        octet = data[i]
        i += 1
        valeur |= (octet & 0x7F) << decalage
        decalage += 7
        if octet < 0x80:
            return valeur, i


def lire_journal(chemin):
    """Génère (host, source, sourcetype, texte_brut) pour chaque événement d'un journal.gz."""
    data = gzip.open(chemin).read()
    textes = {3: [], 4: [], 5: []}          # hosts, sources, sourcetypes déclarés
    host = source = sourcetype = 0          # index courants (commencent à 1)
    i = 7                                   # en-tête fixe de 7 octets

    while i < len(data):
        op = data[i]
        i += 1
        if op in (3, 4, 5):
            n, i = _varint(data, i)
            textes[op].append(data[i:i + n].decode("utf-8", "replace").split("::", 1)[1])
            i += n
        elif op in (6, 9):
            n, i = _varint(data, i)
            i += n
        elif 0x10 <= op <= 0x1F:
            if op & 8:
                host, i = _varint(data, i)
            if op & 4:
                source, i = _varint(data, i)
            if op & 2:
                sourcetype, i = _varint(data, i)
            if op & 1:
                i += 4
        elif 0x20 <= op <= 0x2F:
            n, i = _varint(data, i)
            bloc, i = data[i:i + n], i + n
            # en-tête de l'événement : varint, 8 octets, 3 varints, puis N paires de varints
            j = _varint(bloc, 0)[1] + 8
            for _ in range(3):
                j = _varint(bloc, j)[1]
            nb_paires, j = _varint(bloc, j)
            for _ in range(2 * nb_paires):
                j = _varint(bloc, j)[1]
            yield (
                textes[3][host - 1],
                textes[4][source - 1],
                textes[5][sourcetype - 1],
                bloc[j:].decode("utf-8", "replace"),
            )
        elif op != 0:
            raise ValueError(f"Opcode inconnu {op:#x} à l'offset {i - 1} dans {chemin}")


def lire_evenements():
    """Parcourt tous les buckets (dossiers db_*) de l'index botsv3."""
    db = trouver_dataset() / "var" / "lib" / "splunk" / "botsv3" / "db"
    for journal in sorted(db.glob("db_*/rawdata/journal.gz")):
        yield from lire_journal(journal)
