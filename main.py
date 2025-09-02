"""
Usage:
  python simple_domain_portfolio.py example.com -o portfolio.csv

Dépendances:
  pip install requests
  (optionnel) pip install tldextract

Fonctionnement (utilise uniquement crt.sh) :
- Recherche itérative sur crt.sh (output=json) pour lister des domaines co-certifiés
- Normalisation des domaines, réduction en eTLD+1 si tldextract présent
- CSV : domain,source
"""

import argparse
import csv
import json
import re
import sys
import time
import os
from collections import defaultdict
from urllib.parse import quote_plus

import requests

try:
    import tldextract 
except Exception:
    tldextract = None

UA = "SimpleDomainPortfolio/0.2 (+https://example.local)"
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", re.I)

# nouveau: contrôle global de verbosité et helper de log
VERBOSE = False


def log(msg: str) -> None:
    """Affiche un message si VERBOSE est vrai, préfixé par l'heure."""
    if VERBOSE:
        ts = time.strftime("%H:%M:%S")
        print(f"[{ts}] {msg}")


def etld1(host: str) -> str | None:
    if not host:
        return None
    h = host.strip().lower().strip(".")
    # retirer wildcards au début
    if h.startswith("*."):
        h = h[2:]
    # si tldextract dispo, on réduit en eTLD+1
    if tldextract:
        ex = tldextract.extract(h)
        if not ex.domain or not ex.suffix:
            return None
        return f"{ex.domain}.{ex.suffix}"
    # fallback sans tldextract: on garde tel quel (moins propre)
    return h


def canonicalize_domain(d: str) -> str | None:
    if not d:
        return None
    d = d.strip().lower().strip(".")
    if d.startswith("*."):
        d = d[2:]
    # Supprime les espaces et caractères peu probables
    d = re.sub(r"\s+", "", d)
    if not d or "." not in d:
        return None
    return d


def extract_emails(text: str) -> set[str]:
    if not text:
        return set()
    return {m.group(0).lower() for m in EMAIL_RE.finditer(text)}


def crtsh_query_json(query: str, verbose: bool = False) -> set[str]:
    """Interroge crt.sh en JSON et renvoie un ensemble de domaines (bruts).
    Traite plusieurs champs retournés par crt.sh: name_value (string ou liste),
    common_name et dns_names/dns_name.
    """
    effective_verbose = verbose or VERBOSE
    url = "https://crt.sh/"
    hosts = set()
    params = {"q": query, "output": "json"}
    start = time.perf_counter()
    try:
        if effective_verbose:
            log(f"crt.sh query start: q={query}")
        r = requests.get(url, params=params, headers={"User-Agent": UA}, timeout=60)
        if effective_verbose:
            log(f"crt.sh HTTP {r.status_code} url={r.url}")
        if r.ok and r.text.strip():
            try:
                data = r.json()
            except json.JSONDecodeError:
                data = []
            before = len(hosts)
            for item in data:
                candidates = []
                # name_value peut être une string avec nouvelles lignes ou une liste
                nv = item.get("name_value")
                if nv:
                    if isinstance(nv, list):
                        candidates.extend(nv)
                    elif isinstance(nv, str):
                        # name_value habituellement séparé par retours ligne
                        candidates.extend([s for s in nv.splitlines() if s.strip()])
                # common_name
                common = item.get("common_name") or item.get("common")
                if common and isinstance(common, str):
                    candidates.append(common)
                # dns_names / dns_name peut être liste ou string
                dns_names = item.get("dns_names") or item.get("dns_name")
                if dns_names:
                    if isinstance(dns_names, list):
                        candidates.extend(dns_names)
                    elif isinstance(dns_names, str):
                        # certaines entrées peuvent être séparées par newline ou virgule
                        candidates.extend(
                            [s for s in re.split(r"[\n,]+", dns_names) if s.strip()]
                        )

                for line in candidates:
                    d = canonicalize_domain(line)
                    if d:
                        hosts.add(d)
            after = len(hosts)
            if effective_verbose:
                log(
                    f"crt.sh query finished: found {after - before} new hosts (total this query: {after})"
                )
        time.sleep(1.0)  # être poli avec crt.sh
    except Exception as e:
        if effective_verbose:
            log(f"crt.sh query error: {e}")
    finally:
        if effective_verbose:
            elapsed = time.perf_counter() - start
            log(f"crt.sh query elapsed: {elapsed:.2f}s")
    return hosts


def get_whoisxml_api_key(cli_key: str | None) -> str | None:
    """Retourne la clé API (argument CLI ou variable d'environnement)."""
    return cli_key or os.environ.get("WHOISXML_API_KEY")


def whoisxml_whois_lookup(domain: str, api_key: str, verbose: bool = False) -> dict:
    """Interroge WhoisXML WhoisService pour obtenir registrant (name, organization, email)."""
    if not api_key:
        return {}
    url = "https://www.whoisxmlapi.com/whoisserver/WhoisService"
    params = {"domainName": domain, "apiKey": api_key, "outputFormat": "JSON"}
    try:
        if verbose:
            log(f"whoisxml: whois lookup for {domain}")
        r = requests.get(url, params=params, timeout=30, headers={"User-Agent": UA})
        if verbose:
            log(f"whoisxml HTTP {r.status_code} url={r.url}")
        if not r.ok or not r.text.strip():
            return {}
        jd = r.json()
        wr = jd.get("WhoisRecord") or {}
        registrant = wr.get("registrant") or {}
        return {
            "raw": wr.get("rawText") or json.dumps(wr, default=str),
            "name": registrant.get("name"),
            "org": registrant.get("organization") or registrant.get("org"),
            "email": (
                registrant.get("email") or registrant.get("emailAddress") or None
            ),
        }
    except Exception as e:
        if verbose:
            log(f"whoisxml whois lookup error: {e}")
        return {}


def whoisxml_reverse_search(term: str, api_key: str, verbose: bool = False) -> set:
    """
    Interroge l'API Reverse WHOIS v2 de WhoisXML avec searchTerm.
    Renvoie un ensemble de domaines bruts trouvés (strings).
    """
    results = set()
    if not api_key or not term:
        return results
    url = "https://reverse-whois.whoisxmlapi.com/api/v2"
    params = {"apiKey": api_key, "searchTerm": term, "outputFormat": "JSON"}
    try:
        if verbose:
            log(f"whoisxml reverse search term={term}")
        r = requests.get(url, params=params, timeout=60, headers={"User-Agent": UA})
        if verbose:
            log(f"whoisxml reverse HTTP {r.status_code} url={r.url}")
        if not r.ok:
            return results
        jd = r.json()
        # Plusieurs formats possibles selon l'API / abonnement
        # 1) clé "records" -> liste de dicts avec "domainName"
        if isinstance(jd, dict):
            if "records" in jd and isinstance(jd["records"], list):
                for rec in jd["records"]:
                    if isinstance(rec, dict) and rec.get("domainName"):
                        results.add(rec["domainName"])
                    elif isinstance(rec, str):
                        results.add(rec)
            # 2) data.domainNames
            data = jd.get("data") or jd.get("result") or {}
            if isinstance(data, dict):
                dns = data.get("domainNames") or data.get("domains")
                if isinstance(dns, list):
                    for d in dns:
                        if isinstance(d, str):
                            results.add(d)
            # 3) top-level list of domains
            if isinstance(jd.get("domains"), list):
                for d in jd.get("domains"):
                    if isinstance(d, str):
                        results.add(d)
        # politeness
        time.sleep(1.0)
    except Exception as e:
        if verbose:
            log(f"whoisxml reverse error: {e}")
    return results


def load_dotenv_simple(path: str = ".env") -> None:
    """
    Charge un fichier .env simple (LIGNES: KEY=VALUE) dans os.environ si les variables
    ne sont pas déjà définies. Ignorer commentaires et lignes vides.
    """
    try:
        if not os.path.exists(path):
            return
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k and v and os.environ.get(k) is None:
                    os.environ[k] = v
        if VERBOSE:
            log(f"Loaded .env from {path}")
    except Exception:
        # Ne pas planter si .env illisible
        if VERBOSE:
            log("Could not load .env")


def augment_with_whoisxml(
    domain: str, api_key: str, all_hosts: set, sources_map: dict, verbose: bool = False
) -> None:
    """
    Récupère registrant via WhoisService puis tente des reverse searches (email, org, name).
    Ajoute les domaines trouvés dans all_hosts et marque sources_map.
    Ajoute aussi l'eTLD+1 (etld1) des domaines trouvés pour repérer d'autres 'domaines principaux'.
    """
    if not api_key:
        if verbose:
            log("no whoisxml api key provided, skipping whoisxml augmentation")
        return
    info = whoisxml_whois_lookup(domain, api_key, verbose=verbose)
    if not info:
        if verbose:
            log("whoisxml: no whois info found")
        return

    pivots = []
    if info.get("email"):
        pivots.append(("whoisxml_email", info["email"]))
    if info.get("org"):
        pivots.append(("whoisxml_org", info["org"]))
    if info.get("name"):
        pivots.append(("whoisxml_name", info["name"]))

    for label, term in pivots:
        search_term = term
        if isinstance(term, str) and " " in term:
            search_term = f'"{term}"'
        found = whoisxml_reverse_search(search_term, api_key, verbose=verbose)
        if verbose:
            log(f"whoisxml reverse {label} -> {len(found)} domains")
        for d in found:
            cd = canonicalize_domain(d)
            if not cd:
                continue
            # ajouter le host brut
            all_hosts.add(cd)
            sources_map.setdefault(cd, set()).add(label)
            # ajouter l'eTLD+1 correspondant (ex: montpellier-epsi.fr)
            ed = etld1(cd)
            if ed:
                all_hosts.add(ed)
                # marquer l'etld1 avec un suffixe pour indiquer la provenance reverse
                sources_map.setdefault(ed, set()).add(f"{label}_etld1")


def gather_domains(
    domain: str, whoisxml_key: str | None = None, verbose: bool = False
) -> dict[str, str]:
    """
    Collecte simple via crt.sh + option WhoisXML reverse (si clé fournie).
    Retourne uniquement les domaines "principaux" (eTLD+1), pas les sous-domaines.
    """
    domain = canonicalize_domain(domain) or domain
    all_hosts = set()
    sources_map: dict[str, set[str]] = defaultdict(set)

    log(f"collect simple start: domain={domain}")
    # première requête sans wildcard — on marque ces résultats explicitement
    hosts_initial = crtsh_query_json(domain, verbose=verbose)
    log(f"initial query (no wildcard) -> {len(hosts_initial)} hosts")
    for h in hosts_initial:
        ch = canonicalize_domain(h)
        if ch:
            all_hosts.add(ch)
            sources_map.setdefault(ch, set()).add("crtsh_initial")

    # requête wildcard
    hosts_wild = crtsh_query_json(f"%{domain}%", verbose=verbose)
    log(f"wildcard query -> {len(hosts_wild)} hosts")
    for h in hosts_wild:
        ch = canonicalize_domain(h)
        if ch:
            all_hosts.add(ch)
            sources_map.setdefault(ch, set()).add("crtsh")

    log(f"total unique hosts after crt.sh queries: {len(all_hosts)}")

    # WhoisXML augmentation (optionnelle) — ne pas utiliser '%' pour ces recherches
    api_key = get_whoisxml_api_key(whoisxml_key)
    if api_key:
        log("starting whoisxml augmentation")
        augment_with_whoisxml(domain, api_key, all_hosts, sources_map, verbose=verbose)
        log(f"after whoisxml augmentation: total hosts={len(all_hosts)}")
    else:
        if verbose:
            log("WHOISXML API key not provided; skipping reverse whois")

    # --- AGREGATION SUR LES DOMAINES PRINCIPAUX (eTLD+1) ---
    primary_map: dict[str, set[str]] = defaultdict(set)
    base_host = canonicalize_domain(domain) or domain
    base_etld = etld1(base_host) or base_host
    # inclure le domaine de base
    primary_map[base_etld].add("initial")

    # pour chaque host trouvé, ajouter son eTLD+1 et fusionner sources
    for raw in sorted(all_hosts):
        ch = canonicalize_domain(raw)
        if not ch:
            continue
        ed = etld1(ch)
        if not ed:
            continue
        # fusionner sources depuis le host (ex: crtsh, crtsh_initial, whoisxml_xxx)
        srcs = sources_map.get(ch, set())
        # si sources_map contient déjà l'etld (ajouté par whoisxml avec suffix _etld1), on les remplace/ajoute
        srcs_etld_existing = sources_map.get(ed)
        if srcs_etld_existing:
            srcs = srcs.union(srcs_etld_existing)
        # ajouter au primary_map
        for s in srcs:
            # normaliser les suffixes _etld1 pour lecture si nécessaire
            primary_map[ed].add(s.replace("_etld1", ""))

    # si whoisxml a ajouté des etld directement (sources_map keys), les fusionner aussi
    for key, sset in sources_map.items():
        if key == base_host:
            continue
        # si key ressemble à un eTLD (ex: contient un point et correspond à etld1(key)==key)
        if etld1(key) == key:
            for s in sset:
                primary_map[key].add(s.replace("_etld1", ""))

    # mapping domain -> "source1;source2"
    mapped = {d: ";".join(sorted(v)) for d, v in primary_map.items()}
    return mapped


def write_csv(mapping: dict[str, str], outpath: str) -> None:
    with open(outpath, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["domain", "source"])
        for d in sorted(mapping.keys()):
            w.writerow([d, mapping[d]])


def find_owner_domains(domain: str, api_key: str, verbose: bool = False) -> set[str]:
    """
    Utilise WhoisXML: récupère registrant (email/org/name) pour 'domain' puis
    lance des reverse searches pour retourner un ensemble de domaines principaux (eTLD+1).
    """
    res = set()
    if not api_key:
        if verbose:
            log("find_owner_domains: no API key, skipping")
        return res

    info = whoisxml_whois_lookup(domain, api_key, verbose=verbose)
    if not info:
        if verbose:
            log("find_owner_domains: no whois info")
        return res

    pivots = []
    if info.get("email"):
        pivots.append(info["email"])
    if info.get("org"):
        pivots.append(info["org"])
    if info.get("name"):
        pivots.append(info["name"])

    if verbose:
        log(f"find_owner_domains: pivots={pivots}")

    for term in pivots:
        # formater si nécessaire
        q = term
        if isinstance(term, str) and " " in term:
            q = f'"{term}"'
        found = whoisxml_reverse_search(q, api_key, verbose=verbose)
        if verbose:
            log(f"find_owner_domains: reverse for '{term}' -> {len(found)} raw domains")
        for d in found:
            cd = canonicalize_domain(d)
            if not cd:
                continue
            ed = etld1(cd) or cd
            # ignorer le domaine cible lui-même
            if ed == (etld1(domain) or domain):
                continue
            res.add(ed)
    if verbose:
        log(f"find_owner_domains: owner domains found={len(res)}")
    return res


def fetch_subdomains_for_domains(
    domains: set[str], verbose: bool = False
) -> dict[str, set[str]]:
    """
    Pour chaque domaine principal dans 'domains', récupère ses sous-domaines via crt.sh.
    Retourne mapping principale -> set(subdomain).
    """
    mapping: dict[str, set[str]] = {}
    for d in sorted(domains):
        if verbose:
            log(f"fetch_subdomains_for_domains: fetching for {d}")
        subs = set()
        # requête sans wildcard (parfois utile) et wildcard
        try:
            subs.update(crtsh_query_json(d, verbose=verbose))
            subs.update(crtsh_query_json(f"%{d}%", verbose=verbose))
        except Exception as e:
            if verbose:
                log(f"fetch_subdomains_for_domains: error for {d}: {e}")
        # normaliser les sous-domaines et garder seulement ceux appartenant au domaine d
        normalized = set()
        for s in subs:
            cs = canonicalize_domain(s)
            if not cs:
                continue
            # vérifier que l'etld1 du sous-domaine correspond au domaine principal
            if etld1(cs) == d:
                normalized.add(cs)
        mapping[d] = normalized
        if verbose:
            log(f"fetch_subdomains_for_domains: {d} -> {len(normalized)} subdomains")
    return mapping


def get_owner_label(domain: str, api_key: str | None, verbose: bool = False) -> str:
    """
    Retourne une chaîne décrivant le propriétaire du domaine via WhoisXML (email/org/name).
    Si clé manquante ou info absente, retourne "unknown".
    """
    if not api_key:
        return "unknown"
    info = whoisxml_whois_lookup(domain, api_key, verbose=verbose)
    if not info:
        return "unknown"
    # Priorité: email > org > name
    if info.get("email"):
        return info["email"]
    if info.get("org"):
        return info["org"]
    if info.get("name"):
        return info["name"]
    return "unknown"


def write_full_csv(
    mapping: dict[str, str],
    outpath: str,
    whoisxml_key: str | None = None,
    verbose: bool = False,
) -> None:
    """
    Écrit un CSV détaillé owner,principal,subdomain,role,source
    - principal : domaine principal (eTLD+1)
    - subdomain : pour les sous-domaines (ou égal au principal pour la ligne 'Principal')
    - role : "Principal" ou "Sous-domaine"
    - source : sources (crtsh / whoisxml ...)
    """
    # déterminer la liste des domaines principaux
    principals = sorted(mapping.keys())

    # récupérer owner labels (cache)
    api_key = get_whoisxml_api_key(whoisxml_key)
    owner_cache: dict[str, str] = {}
    for p in principals:
        owner_cache[p] = get_owner_label(p, api_key, verbose=verbose)

    # pour chaque principal, récupérer ses sous-domaines via crt.sh
    submap = fetch_subdomains_for_domains(set(principals), verbose=verbose)

    # écrire CSV détaillé
    with open(outpath, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["owner", "principal", "subdomain", "role", "source"])
        for p in principals:
            owner = owner_cache.get(p, "unknown")
            src = mapping.get(p, "")
            # ligne pour le principal lui-même
            w.writerow([owner, p, p, "Principal", src])
            # lignes pour les sous-domaines
            subs = sorted(submap.get(p, set()))
            for s in subs:
                # source pour sous-domaine : crt.sh (on peut enrichir plus tard)
                w.writerow([owner, p, s, "Sous-domaine", "crtsh"])


def main():
    # charger .env si présent (facile pour l'environnement local)
    load_dotenv_simple(".env")

    ap = argparse.ArgumentParser(
        description="Liste simple des domaines liés au même propriétaire via crt.sh + WhoisXML (best effort)."
    )
    ap.add_argument("domain", help="Domaine cible (ex: example.com)")
    ap.add_argument(
        "-o", "--out", help="CSV de sortie détaillé (défaut: <domain>_portfolio.csv)"
    )
    ap.add_argument(
        "-v", "--verbose", action="store_true", help="Afficher des logs détaillés"
    )
    ap.add_argument(
        "-k",
        "--whoisxml-key",
        help="Clé API WhoisXML (ou définir WHOISXML_API_KEY dans l'environnement or .env)",
    )
    ap.add_argument(
        "--expand-owners",
        action="store_true",
        help="Trouver autres domaines principaux du même propriétaire via WhoisXML et récupérer leurs sous-domaines",
    )
    ap.add_argument(
        "--owners-out",
        help="Fichier CSV additionnel pour écrire domain_principal,subdomain,source (si --expand-owners)",
    )
    args = ap.parse_args()

    # définir la verbosité globale
    global VERBOSE
    VERBOSE = bool(args.verbose)

    domain = args.domain.strip()
    if "." not in domain:
        print("Nom de domaine invalide.", file=sys.stderr)
        sys.exit(1)

    log(f"[i] Analyse: {domain}")
    print(f"[i] Analyse: {domain}") if not VERBOSE else None

    # sortie principale (agrégée eTLD+1 comme précédemment)
    mapping = gather_domains(domain, whoisxml_key=args.whoisxml_key, verbose=VERBOSE)

    # écrire CSV détaillé owner/principal/subdomain/role/source
    outpath = args.out or f"{(etld1(domain) or domain).replace('.', '_')}_portfolio.csv"
    write_full_csv(mapping, outpath, whoisxml_key=args.whoisxml_key, verbose=VERBOSE)
    print(f"[✓] Terminé. {len(mapping)} domaines principaux écrits dans {outpath}")

    # Optionnel: expand owners -> obtenir autres domaines principaux et leurs sous-domaines
    if args.expand_owners:
        api_key = get_whoisxml_api_key(args.whoisxml_key)
        if not api_key:
            print(
                "expand-owners demandé mais clé WhoisXML manquante (--whoisxml-key ou WHOISXML_API_KEY).",
                file=sys.stderr,
            )
            return
        owner_domains = find_owner_domains(domain, api_key, verbose=VERBOSE)
        if not owner_domains:
            print(
                "Aucun autre domaine principal trouvé pour le propriétaire.",
                file=sys.stderr,
            )
            return
        # pour chaque owner domain, récupérer ses sous-domaines
        submap = fetch_subdomains_for_domains(owner_domains, verbose=VERBOSE)
        # écrire CSV owners-out si demandé
        owners_out = (
            args.owners_out
            or f"{(etld1(domain) or domain).replace('.', '_')}_owners_subdomains.csv"
        )
        with open(owners_out, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["domain_principal", "subdomain", "source"])
            for pd in sorted(submap.keys()):
                subs = submap[pd]
                if not subs:
                    w.writerow([pd, "", "whoisxml_owner"])
                for s in sorted(subs):
                    w.writerow([pd, s, "crtsh"])
        print(
            f"[✓] Owners expand: {len(owner_domains)} domaines principaux trouvés, résultats écrits dans {owners_out}"
        )


if __name__ == "__main__":
    main()
