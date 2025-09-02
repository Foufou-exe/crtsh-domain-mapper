# Domain Portfolio

A simple and effective tool to discover and map domains related to a specific target.

## Description

This tool helps build a "portfolio" of domains likely belonging to the same owner as a target domain. It uses two main methods:

- Search for co-certified domains via crt.sh (SSL/TLS certificates)
- Enrichment via WhoisXML API to identify other domains from the same owner (optional)

The tool normalizes results into main domains (eTLD+1) and can collect their subdomains.

## Features

- Collection of co-certified domains via crt.sh
- Extraction of main domains (eTLD+1)
- Reverse WHOIS lookup via WhoisXML API (email, organization, name)
- Generation of structured CSVs with provenance data
- Expansion to find other domains from the same owner
- Collection of subdomains for each main domain

## Prerequisites

- Python 3.7+
- Python libraries: `requests` (required), `tldextract` (recommended)
- WhoisXML API key (optional, but recommended for more complete results)

## Installation

```bash
# Clone the repository or direct download
git clone https://github.com/Foufou-exe/crtsh-domain-mapper.git
cd crtsh-domain-mapper

# Install dependencies
pip install requests tldextract
```

You can also create a `.env` file at the project root with your WhoisXML API key:

```
WHOISXML_API_KEY=your_api_key
```

## Usage

Basic syntax:

```bash
python main.py example.com -o results.csv
```

### Available Options

```
usage: main.py [-h] [-o OUT] [-v] [-k WHOISXML_KEY] [--expand-owners] [--owners-out OWNERS_OUT] domain

Simple list of domains linked to the same owner via crt.sh + WhoisXML (best effort).

positional arguments:
  domain                Target domain (e.g., example.com)

options:
  -h, --help            Show help message
  -o OUT, --out OUT     Detailed output CSV (default: <domain>_portfolio.csv)
  -v, --verbose         Display detailed logs
  -k WHOISXML_KEY, --whoisxml-key WHOISXML_KEY
                        WhoisXML API key (or set WHOISXML_API_KEY in environment or .env)
  --expand-owners       Find other main domains from the same owner via WhoisXML and fetch their subdomains
  --owners-out OWNERS_OUT
                        Additional CSV file to write domain_principal,subdomain,source (if --expand-owners)
```

### Examples

Simple search with default output:

```bash
python main.py example.com
```

Detailed search with owner expansion:

```bash
python main.py example.com -v --expand-owners -k your_api_key
```

## Output Format

The main CSV contains the following columns:

- `owner`: Identified owner (email, organization, or name)
- `principal`: Main domain (eTLD+1)
- `subdomain`: Subdomain or equal to the main domain
- `role`: "Principal" or "Sous-domaine" (Main or Subdomain)
- `source`: Discovery sources (crtsh, whoisxml_email, etc.)

The owner expansion CSV contains:

- `domain_principal`: Main domain
- `subdomain`: Subdomain
- `source`: Discovery source

## Limitations

- Detection is based on SSL/TLS certificates and WHOIS data, which may be incomplete
- WhoisXML API limits apply based on your subscription
- The tool works on a "best effort" basis - results may vary depending on domains

