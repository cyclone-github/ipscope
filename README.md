[![Readme Card](https://github-readme-stats-fast.vercel.app/api/pin/?username=cyclone-github&repo=ipscope&theme=gruvbox)](https://github.com/cyclone-github/ipscope/)

[![GitHub issues](https://img.shields.io/github/issues/cyclone-github/ipscope.svg)](https://github.com/cyclone-github/ipscope/issues)
[![License](https://img.shields.io/github/license/cyclone-github/ipscope.svg)](LICENSE)
[![GitHub release](https://img.shields.io/github/release/cyclone-github/ipscope.svg)](https://github.com/cyclone-github/ipscope/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/cyclone-github/ipscope.svg)](https://pkg.go.dev/github.com/cyclone-github/ipscope)
[![CI](https://github.com/cyclone-github/ipscope/actions/workflows/deps-ci.yml/badge.svg?branch=main)](https://github.com/cyclone-github/ipscope/actions/workflows/deps-ci.yml)

# IPScope - Subdomain Discovery & IP Lookup

A CLI tool written in pure Go for subdomain discovery and IP lookup. Designed for security researchers and network administrators to resolve IP addresses for domains and subdomains. Includes support for reverse proxy and WAF detection.

IPScope was written as a capable, no-fuss alternative to more complex CLI tools commonly used for subdomain discovery and active DNS resolution.

IPScope features a simple CLI that only requires one command-line argument, the target domain, while maintaining a powerful backend and optional command-line arguments for further customization.

Since it's written in Go, there's no need to hunt down outdated or obscure Python / Ruby / Perl dependencies (we've all been there), and since it's written with ease of use in mind, there's no need to figure out complex command-line arguments.

**IPScope just works.**

## Installation

IPScope can be downloaded as a ready-to-use executable or compiled from source code using Go.

### Option 1: Download the latest release (recommended for most users)

Download: https://github.com/cyclone-github/ipscope/releases/latest

### Option 2: Install the latest available version using Go

If you have Go installed, the following command will automatically download, compile and install IPScope.

```bash
go install -trimpath -ldflags="-s -w" github.com/cyclone-github/ipscope@latest
```

### Option 3: Install the latest development version using Go

If you want the newest features and improvements before they are officially released, use the following command to download, compile and install IPScope directly from the repository's main branch.

```bash
go install -trimpath -ldflags="-s -w" github.com/cyclone-github/ipscope@main
```

### Features:

- Subdomain discovery
- Active IPv4 DNS resolution
- Certificate Transparency lookups via crt.sh
- Built-in list of the top 10k common subdomains
- Custom subdomain lists
- Custom DNS server support
- ASN and organization lookup
- IP geolocation information
- Reverse proxy and WAF detection based on IP ranges and organization names
- Automatic retrieval of Cloudflare IPv4 ranges with a built-in fallback list
- Duplicate subdomain filtering
- Human-readable and JSON output
- Output to file or stdout
- Linux and Windows executables
- Pure Go implementation with no third-party Go module dependencies

### Usage Examples:

Of course, don't run IPScope on domains you don't have permission to probe.

| Usage | Command Line |
|---|---|
| Scan a domain using default settings | `./ipscope.bin -url example.org` |
| Use a custom subdomain list | `./ipscope.bin -url example.org -sub subdomains.txt` |
| Use a custom DNS server | `./ipscope.bin -url example.org -dns 8.8.8.8` |
| Output results in JSON format | `./ipscope.bin -url example.org -json` |
| Use a custom subdomain list and DNS server with JSON output | `./ipscope.bin -url example.org -sub subdomains.txt -dns 8.8.8.8 -json` |
| Save JSON output to a file | `./ipscope.bin -url example.org -sub subdomains.txt -dns 8.8.8.8 -json -o output.txt` |
| Display version information | `./ipscope.bin -version` |
| Display help menu | `./ipscope.bin -help` |

### Example Output:

#### Default scan

```bash
./ipscope.bin -url example.org
```

```
                   _
  ____ _   _  ____| | ___  ____  _____
 / ___) | | |/ ___) |/ _ \|  _ \| ___ |
( (___| |_| ( (___| | |_| | | | | ____|
 \____)\__  |\____)\_)___/|_| |_|_____)
      (____/

Cyclone's IPScope v0.2.4; 2025-01-08
https://github.com/cyclone-github/ipscope

Processing URL: example.org using DNS: 1.1.1.1

  TLD  example.org                93.184.215.14     AS15133 Edgecast Inc.            Dźwirzyno, West Pomerania, PL (Reverse Proxy or WAF Detected)
  TLD  www.example.org            93.184.215.14     AS15133 Edgecast Inc.            Dźwirzyno, West Pomerania, PL (Reverse Proxy or WAF Detected)
```

#### Custom subdomain list, DNS server and JSON output

```bash
./ipscope.bin -url example.org -sub subdomains.txt -dns 8.8.8.8 -json
```

```
                   _
  ____ _   _  ____| | ___  ____  _____
 / ___) | | |/ ___) |/ _ \|  _ \| ___ |
( (___| |_| ( (___| | |_| | | | | ____|
 \____)\__  |\____)\_)___/|_| |_|_____)
      (____/

Cyclone's IPScope v0.2.4; 2025-01-08
https://github.com/cyclone-github/ipscope

Processing URL: example.org using DNS: 8.8.8.8

{"label":"TLD","domain":"www.example.org","ip":"93.184.215.14","asn":"AS15133 Edgecast Inc.","city":"Dźwirzyno","region":"West Pomerania","country":"PL","proxy":true}
{"label":"TLD","domain":"example.org","ip":"93.184.215.14","asn":"AS15133 Edgecast Inc.","city":"Dźwirzyno","region":"West Pomerania","country":"PL","proxy":true}
```

#### Redirect JSON output to a file

```bash
./ipscope.bin -url example.org -sub subdomains.txt -dns 8.8.8.8 -json -o output.txt
```

```
                   _
  ____ _   _  ____| | ___  ____  _____
 / ___) | | |/ ___) |/ _ \|  _ \| ___ |
( (___| |_| ( (___| | |_| | | | | ____|
 \____)\__  |\____)\_)___/|_| |_|_____)
      (____/

Cyclone's IPScope v0.2.4; 2025-01-08
https://github.com/cyclone-github/ipscope

Processing URL: example.org using DNS: 8.8.8.8

Output redirected to file: output.txt
```

The examples above are historical output. DNS records, ASN information and IP geolocation may change over time.

### Supported Options:

| Flag | Description |
|---|---|
| -url | Target domain to scan (required) |
| -sub | Custom subdomain file (defaults to built-in list) |
| -dns | Custom DNS server (default: 1.1.1.1) |
| -json | Outputs results in JSON format |
| -o | Redirects stdout to a file (appends if the file already exists) |
| -help | Displays help menu |
| -version | Displays version information |

### DNS Server Configuration:

The `-dns` flag is useful for testing how a domain resolves with a specific DNS server, including DNS-based filtering services.

| DNS Server | IP Address |
|---|---|
| Cloudflare | 1.1.1.1 |
| Google Public DNS | 8.8.8.8 |
| Cloudflare Families | 1.1.1.3 |
| OpenDNS | 208.67.222.222 |

It's also great for testing locally hosted DNS servers like Pi-hole or pfSense.

If neither the `-dns` nor `-sub` flags are given, IPScope defaults to 1.1.1.1 and a built-in list of the top 10k common subdomains.

### Subdomain Discovery:

IPScope queries Certificate Transparency records via crt.sh and performs active DNS resolution using either its built-in subdomain list or a custom list.

The tool can also be used with a custom subdomain list via the `-sub` flag to verify if known subdomains are resolving correctly through services like Cloudflare, or to check if they are leaking their host IP.

### Output Format:

IPScope output contains the following fields:

| Field | Description |
|---|---|
| label | Domain classification (TLD or SUB) |
| domain | Resolved domain or subdomain |
| ip | Resolved IPv4 address |
| asn | Autonomous System Number and organization |
| city | IP geolocation city |
| region | IP geolocation region |
| country | IP geolocation country code |
| proxy | Reverse proxy or WAF detection result |

The `-json` flag formats stdout as newline-delimited JSON (one JSON object per result), while the `-o` flag redirects stdout to a file.

Banner, status and error messages are written to stderr, keeping stdout available for processing results with other CLI tools.

### Notes:

- IPScope currently resolves IPv4 addresses.
- Reverse proxy and WAF detection is based on known Cloudflare IP ranges and organization names. Detection is indicative and does not guarantee that a WAF or reverse proxy is present.
- IPScope queries crt.sh for Certificate Transparency records, IPinfo for ASN and geolocation information, and Cloudflare for its IPv4 ranges.
- External service availability and rate limits may affect scan times.

### Compile from source:

If you want the latest features and improvements, you can compile IPScope directly from source code.

Requirements:

- Git
- Go (see [go.mod](go.mod) for the minimum required Go version)

Clone the repository:

```bash
git clone https://github.com/cyclone-github/ipscope.git
cd ipscope
```

Compile the binary:

```bash
go build -trimpath -ldflags="-s -w" .
```

To compile and install the binary to your Go binary directory:

```bash
go install -trimpath -ldflags="-s -w" .
```

Compile from source code how-to:

- https://github.com/cyclone-github/scripts/blob/main/intro_to_go.txt

### Changelog:

- https://github.com/cyclone-github/ipscope/blob/main/CHANGELOG.md

### Related Projects:

- [spider](https://github.com/cyclone-github/spider) - Web crawler and local wordlist processor
- [scripts](https://github.com/cyclone-github/scripts) - Collection of system administration and security scripts
- [wordlist](https://github.com/cyclone-github/wordlist) - Cyclone's wordlist collection

### References:

- Certificate Transparency search: https://crt.sh/
- IPinfo: https://ipinfo.io/
- Cloudflare IP ranges: https://www.cloudflare.com/ips/

### License:

GNU General Public License v2.0.

See [LICENSE](LICENSE) for licensing information.

If you found IPScope to be helpful, please consider giving this repository a star!
