# 🔭 recon-orchestrator

A Bash pipeline that automates the **reconnaissance phase of authorized web and API penetration tests**. It chains the ProjectDiscovery suite and related tools into resumable phases, from subdomain enumeration to a Markdown report, one domain or a whole scope list at a time.

> ⚠️ **For authorized testing only.** Several phases send active traffic: port scans, directory brute forcing and Nuclei. Only run it against targets you have **explicit written permission** to test. The script refuses to start without confirmation.

---

## ✨ What it does

| Phase | Tools | Output |
|---|---|---|
| `passive` | subfinder, amass (passive), gau / waybackurls | subdomains, historical URLs |
| `resolve` | dnsx | resolved hosts |
| `probe` | httpx | live web hosts (status, title, tech) |
| `ports` | naabu (+ nmap `-sV -sC`) | open ports and services |
| `crawl` | katana | endpoints and parameters |
| `jsapi` | curl + jsluice / Python regex | API paths extracted from JS bundles |
| `content` | ffuf or gobuster | hidden directories and files |
| `websocket` | curl, websocat | WebSocket / Socket.IO / SockJS endpoints |
| `jwt` | curl, (opt-in) hashcat | JWTs found and flagged (`alg=none`, HS*, `kid`/`jku`/`x5u`, missing `exp`) |
| `nuclei` | nuclei | template-based findings, filtered by severity |
| `shots` | gowitness | screenshots |
| `report` | n/a | `summary.md` per domain + `scope-summary.md` rollup |

**Design choices:**
- **Scope-safe:** an in-scope list and an out-of-scope list, matched as domain suffixes, so `example.com` covers `api.example.com` but never `notexample.com`.
- **Authorization gate:** without `--i-am-authorized`, the script lists the targets and asks you to type `YES`.
- **Resumable:** phases whose output already exists are skipped, so an interrupted run continues where it stopped.
- **Graceful degradation:** a missing tool skips its phase instead of breaking the run. `--check` shows what's installed.
- **Parallel:** `-j N` processes N domains at once, each with its own log.
- **Paste-friendly input:** scope lists can contain commas, spaces, comments, URLs or `*.` wildcards. Everything is normalized and validated.

---

## 🚀 Usage

```bash
# check which tools are installed
./recon-orchestrator.sh --check

# single domain
./recon-orchestrator.sh -d example.com --i-am-authorized

# a client scope list with in/out-of-scope rules, 4 domains in parallel
./recon-orchestrator.sh -l scope.txt --scope scope.txt --outscope outscope.txt -j 4 --i-am-authorized

# only the passive and light phases
./recon-orchestrator.sh -d example.com --phases passive,resolve,probe

# show what would run without sending traffic
./recon-orchestrator.sh -d example.com --dry-run --i-am-authorized
```

Results go to `~/recon/<timestamp>/<domain>/` (change it with `-o`). See [`examples/`](examples/) for scope and config files.

**Useful flags:**
- `--rate` and `--threads` set speed limits.
- `--ports top-1000|full|80,443,8000-8100` sets the port range.
- `--nuclei-severity` filters Nuclei findings by severity.
- `--katana-js` turns on JS crawling for SPAs.
- `--jwt-wordlist <file>` enables opt-in offline HS* secret cracking with hashcat.
- `--timeout 30m` sets a per-step timeout.

Run `--help` for the full list.

---

## 📦 Requirements

- **bash 4+.** Kali and most Linux distros already have it. On macOS, run `brew install bash coreutils`.
- **Core tools:** `subfinder dnsx httpx naabu nmap katana nuclei ffuf curl python3`
- **Optional:** `amass gau waybackurls jsluice gobuster gowitness websocat jq hashcat`
- **Wordlists:** [SecLists](https://github.com/danielmiessler/SecLists), defaulting to `/usr/share/seclists`.

Most of the Go tools install with `go install` or `pdtm` (ProjectDiscovery's tool manager).

---

## 🔐 Security of the tool itself

The script builds some commands with `bash -c`, so I hardened its input handling:
- Targets must be valid hostnames or IPs. Anything with shell metacharacters (`a.com';id;'`) or path tricks (`..`) is rejected before use.
- Numeric options (`--rate`, `--threads`, `-j`, `--katana-depth`), `--ports`, `--nuclei-severity` and `--timeout` are validated.
- `--nuclei-extra` and `-c <config>` are passed through or sourced as-is **by design**. They are operator input, so only use config files you trust.
- Reports can contain sensitive data, such as harvested JWTs. Keep the output directory out of version control (see `.gitignore`).

---

## 📄 License

MIT. Use it responsibly and only within an agreed scope.
