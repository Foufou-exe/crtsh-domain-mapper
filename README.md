# Portfolio de Domaines

Un outil simple et efficace pour découvrir et cartographier les domaines liés à une cible spécifique.

## Description

Cet outil permet de constituer un "portfolio" de domaines appartenant probablement au même propriétaire qu'un domaine cible. Il utilise deux méthodes principales :

- Recherche de domaines co-certifiés via crt.sh (certificats SSL/TLS)
- Enrichissement via API WhoisXML pour identifier d'autres domaines du même propriétaire (optionnel)

L'outil normalise les résultats en domaines principaux (eTLD+1) et peut collecter leurs sous-domaines.

## Fonctionnalités

- Collecte de domaines co-certifiés via crt.sh
- Extraction des domaines principaux (eTLD+1)
- Recherche inversée WHOIS via l'API WhoisXML (email, organisation, nom)
- Génération de CSV structurés avec données de provenance
- Expansion pour trouver d'autres domaines du même propriétaire
- Collecte des sous-domaines pour chaque domaine principal

## Prérequis

- Python 3.7+
- Bibliothèques Python : `requests` (obligatoire), `tldextract` (recommandé)
- Clé API WhoisXML (optionnelle, mais recommandée pour des résultats plus complets)

## Installation

```bash
# Clone du dépôt ou téléchargement direct
git clone https://github.com/Foufou-exe/crtsh-domain-mapper.git
cd crtsh-domain-mapper

# Installation des dépendances
pip install requests tldextract
```

Vous pouvez également créer un fichier `.env` à la racine du projet avec votre clé API WhoisXML :

```
WHOISXML_API_KEY=votre_clé_api
```

## Utilisation

Syntaxe de base :

```bash
python main.py example.com -o resultat.csv
```

### Options disponibles

```
usage: main.py [-h] [-o OUT] [-v] [-k WHOISXML_KEY] [--expand-owners] [--owners-out OWNERS_OUT] domain

Liste simple des domaines liés au même propriétaire via crt.sh + WhoisXML (best effort).

positional arguments:
  domain                Domaine cible (ex: example.com)

options:
  -h, --help            Afficher l'aide
  -o OUT, --out OUT     CSV de sortie détaillé (défaut: <domain>_portfolio.csv)
  -v, --verbose         Afficher des logs détaillés
  -k WHOISXML_KEY, --whoisxml-key WHOISXML_KEY
                        Clé API WhoisXML (ou définir WHOISXML_API_KEY dans l'environnement ou .env)
  --expand-owners       Trouver autres domaines principaux du même propriétaire via WhoisXML et récupérer leurs sous-domaines
  --owners-out OWNERS_OUT
                        Fichier CSV additionnel pour écrire domain_principal,subdomain,source (si --expand-owners)
```

### Exemples

Recherche simple avec sortie par défaut :

```bash
python main.py example.com
```

Recherche détaillée avec expansion des propriétaires :

```bash
python main.py example.com -v --expand-owners -k votre_clé_api
```

## Format de sortie

Le CSV principal contient les colonnes suivantes :

- `owner` : Propriétaire identifié (email, organisation ou nom)
- `principal` : Domaine principal (eTLD+1)
- `subdomain` : Sous-domaine ou égal au domaine principal
- `role` : "Principal" ou "Sous-domaine"
- `source` : Sources de découverte (crtsh, whoisxml_email, etc.)

Le CSV d'expansion des propriétaires contient :

- `domain_principal` : Domaine principal
- `subdomain` : Sous-domaine
- `source` : Source de découverte

## Limitations

- La détection se base sur les certificats SSL/TLS et les données WHOIS, ce qui peut être incomplet
- Les limites de l'API WhoisXML s'appliquent en fonction de votre abonnement
- L'outil fonctionne en "best effort" - les résultats peuvent varier selon les domaines
