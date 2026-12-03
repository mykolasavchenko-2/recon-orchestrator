#!/usr/bin/env bash
#
# recon-orchestrator.sh — automated reconnaissance for AUTHORIZED pentests
# ---------------------------------------------------------------------------
# Phased passive + active recon pipeline wrapping the ProjectDiscovery suite
# and friends. Idempotent, resumable, scope-safe, parallelisable, and it
# degrades gracefully when a tool isn't installed.
#
# Phases (toggle individually with --phases):
#   passive    subfinder + amass (passive) + gau/waybackurls -> subdomains, urls
#   resolve    dnsx                                           -> resolved hosts
#   probe      httpx                                          -> live web hosts
#   ports      naabu (+ optional nmap -sV -sC)                -> open ports/services
#   crawl      katana                                         -> endpoints/params
#   jsapi      JS chunk download + jsluice/python extraction  -> API paths
#   content    ffuf or gobuster                               -> hidden dirs/files
#   websocket  curl handshake + websocat upgrade              -> WS/Socket.IO
#   jwt        harvest + decode + flag (+ opt-in hashcat)     -> JWT findings
#   nuclei     nuclei (severity-filtered)                     -> vuln findings
#   shots      gowitness                                      -> screenshots
#   report     aggregate everything                           -> summary.md
#
# USAGE
#   ./recon-orchestrator.sh -d example.com --i-am-authorized
#   ./recon-orchestrator.sh -D "a.com, b.com c.com" --i-am-authorized   # paste bulk
#   ./recon-orchestrator.sh -l scope.txt --i-am-authorized              # from file
#   pbpaste | ./recon-orchestrator.sh -l - --i-am-authorized            # from stdin
#   ./recon-orchestrator.sh -l scope.txt --parallel 4 --i-am-authorized
#   ./recon-orchestrator.sh -d example.com --phases passive,resolve,probe
#   ./recon-orchestrator.sh --check          # show tool availability & versions
#
# Each domain gets its own report at <outdir>/<domain>/summary.md, plus a
# scope-wide rollup at <outdir>/scope-summary.md linking them all.
#
# Author: Mykola Savchenko   License: MIT
# Requires: bash 4+ (macOS: `brew install bash coreutils`)
# ---------------------------------------------------------------------------

# No `set -e`: recon tools exit non-zero routinely (no results, partial fails)
# and that must not abort the run. Failures are handled per-phase. Keep the
# other two.
set -uo pipefail

if [[ -z "${BASH_VERSINFO:-}" || "${BASH_VERSINFO[0]}" -lt 4 ]]; then
  echo "[x] bash 4+ required (macOS ships 3.2: brew install bash, then run with that bash)" >&2
  exit 1
fi

# ============================================================================
# Defaults (override via flags or a config file sourced with -c)
# ============================================================================
VERSION="1.1"
DOMAIN=""
DOMAINS_FILE=""
DOMAINS_INLINE=""             # domains pasted inline: -D "a.com, b.com c.com"
OUTDIR_BASE="${RECON_OUTDIR:-$HOME/recon}"
SCOPE_FILE=""                 # in-scope patterns (one per line, grep -f)
OUTSCOPE_FILE=""              # out-of-scope patterns to strip
ALL_PHASES="passive,resolve,probe,ports,crawl,jsapi,content,websocket,jwt,nuclei,shots,report"
PHASES="$ALL_PHASES"
PARALLEL=1                    # number of domains to process concurrently
JWT_WORDLIST=""               # opt-in: hashcat wordlist for HS256 secret cracking
RATE=150                      # global req/s hint passed to tools that accept it
THREADS=40                    # concurrency for content discovery
NUCLEI_SEVERITY="low,medium,high,critical"
NUCLEI_EXTRA=""               # e.g. -tags cve,exposure  or  -eid ...
KATANA_DEPTH=2                # keep tight for SPA targets to avoid blowups
KATANA_JS_CRAWL=false         # -jc can explode on Vite/React SPAs; opt-in
PORTS="top-1000"              # naabu: top-1000 | full | comma list
DO_NMAP=true                  # run nmap -sV -sC over naabu-discovered ports
WORDLIST_DIR="/usr/share/seclists"
WORDLIST_DIRS="$WORDLIST_DIR/Discovery/Web-Content/raft-large-directories.txt"
CONTENT_TOOL="ffuf"           # ffuf | gobuster
AUTHORIZED=false
DRY_RUN=false
RESUME=true                   # skip a phase's step if its output already exists
TIMEOUT_PER_HOST=""           # optional `timeout` wrapper, e.g. 30m
CONFIG_FILE=""

TS="$(date +%Y%m%d-%H%M%S)"

# ============================================================================
# Pretty logging
# ============================================================================
if [[ -t 1 ]]; then
  C_RED=$'\e[31m'; C_GRN=$'\e[32m'; C_YEL=$'\e[33m'; C_BLU=$'\e[34m'
  C_CYN=$'\e[36m'; C_BLD=$'\e[1m'; C_RST=$'\e[0m'
else
  C_RED=""; C_GRN=""; C_YEL=""; C_BLU=""; C_CYN=""; C_BLD=""; C_RST=""
fi
_log()  { printf '%s[%s]%s %s\n' "$2" "$1" "$C_RST" "$3"; }
info()  { _log "*" "$C_BLU" "$*"; }
ok()    { _log "+" "$C_GRN" "$*"; }
warn()  { _log "!" "$C_YEL" "$*" >&2; }
err()   { _log "x" "$C_RED" "$*" >&2; }
phase() { printf '\n%s%s== %s ==%s\n' "$C_BLD" "$C_CYN" "$*" "$C_RST"; }
die()   { err "$*"; exit 1; }

# ============================================================================
# Usage
# ============================================================================
usage() {
  sed -n '3,35p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

# ============================================================================
# Arg parsing
# ============================================================================
while [[ $# -gt 0 ]]; do
  case "$1" in
    -d|--domain)        DOMAIN="$2"; shift 2 ;;
    -l|--list)          DOMAINS_FILE="$2"; shift 2 ;;
    -D|--domains)       DOMAINS_INLINE="$2"; shift 2 ;;
    -o|--outdir)        OUTDIR_BASE="$2"; shift 2 ;;
    -c|--config)        CONFIG_FILE="$2"; shift 2 ;;
    --scope)            SCOPE_FILE="$2"; shift 2 ;;
    --outscope)         OUTSCOPE_FILE="$2"; shift 2 ;;
    --phases)           PHASES="$2"; shift 2 ;;
    -j|--parallel)      PARALLEL="$2"; shift 2 ;;
    --jwt-wordlist)     JWT_WORDLIST="$2"; shift 2 ;;
    --rate)             RATE="$2"; shift 2 ;;
    --threads)          THREADS="$2"; shift 2 ;;
    --ports)            PORTS="$2"; shift 2 ;;
    --no-nmap)          DO_NMAP=false; shift ;;
    --nuclei-severity)  NUCLEI_SEVERITY="$2"; shift 2 ;;
    --nuclei-extra)     NUCLEI_EXTRA="$2"; shift 2 ;;
    --katana-depth)     KATANA_DEPTH="$2"; shift 2 ;;
    --katana-js)        KATANA_JS_CRAWL=true; shift ;;
    --content-tool)     CONTENT_TOOL="$2"; shift 2 ;;
    --wordlist)         WORDLIST_DIRS="$2"; shift 2 ;;
    --timeout)          TIMEOUT_PER_HOST="$2"; shift 2 ;;
    --no-resume)        RESUME=false; shift ;;
    --i-am-authorized)  AUTHORIZED=true; shift ;;
    --dry-run)          DRY_RUN=true; shift ;;
    --check)            PHASES="__check__"; shift ;;
    -h|--help)          usage 0 ;;
    *) die "Unknown argument: $1 (see --help)" ;;
  esac
done

if [[ -n "$CONFIG_FILE" ]]; then
  [[ -f "$CONFIG_FILE" ]] || die "Config file not found: $CONFIG_FILE"
  # shellcheck disable=SC1090
  source "$CONFIG_FILE"
  info "Loaded config: $CONFIG_FILE"
fi

# ============================================================================
# Input validation — several values end up inside `bash -c` strings, so they
# must never contain shell metacharacters.
# ============================================================================
is_uint() { [[ "$1" =~ ^[0-9]+$ ]]; }
for _v in RATE THREADS PARALLEL KATANA_DEPTH; do
  is_uint "${!_v}" || die "$_v must be a positive integer (got: ${!_v})"
done
[[ "$PORTS" =~ ^(top-1000|full|[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*)$ ]] \
  || die "--ports must be top-1000, full, or a list like 80,443,8000-8100"
[[ "$NUCLEI_SEVERITY" =~ ^[a-z]+(,[a-z]+)*$ ]] || die "invalid --nuclei-severity: $NUCLEI_SEVERITY"
[[ -z "$TIMEOUT_PER_HOST" || "$TIMEOUT_PER_HOST" =~ ^[0-9]+[smhd]?$ ]] || die "invalid --timeout: $TIMEOUT_PER_HOST"
# NOTE: --nuclei-extra is passed through verbatim by design (operator-supplied flags).

# valid_target: hostname or IPv4 only (letters, digits, '-', '.').
# Rejects anything that could break out of the quoted `bash -c` strings below
# or escape the output directory (e.g. "a.com';id;'" or "..").
valid_target() {
  [[ "$1" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]]
}

# ============================================================================
# Tool inventory
# ============================================================================
declare -A TOOLS=(
  [subfinder]="passive subdomain enum"
  [amass]="passive subdomain enum"
  [gau]="url collection (wayback/otx/commoncrawl)"
  [waybackurls]="url collection (fallback for gau)"
  [dnsx]="dns resolution"
  [httpx]="http probing"
  [naabu]="port scanning"
  [nmap]="service/version detection"
  [katana]="crawling"
  [jsluice]="API/URL extraction from JS (optional, preferred)"
  [python3]="JS endpoint regex fallback for jsapi"
  [ffuf]="content discovery"
  [gobuster]="content discovery (alt)"
  [nuclei]="vulnerability templates"
  [gowitness]="screenshots"
  [curl]="http/ws probing (websocket + jwt phases)"
  [websocat]="raw WebSocket upgrade check (optional)"
  [jq]="json parsing for jwt/ws (optional)"
  [hashcat]="offline JWT secret cracking (optional, opt-in)"
  [anew]="dedupe/append (optional helper)"
)
have() { command -v "$1" >/dev/null 2>&1; }

# Portable helpers (GNU on Linux, coreutils/BSD fallbacks on macOS)
TIMEOUT_CMD="$(command -v timeout || command -v gtimeout || true)"
_sha1() { if have sha1sum; then sha1sum; else shasum -a 1; fi; }

# version_of: best-effort version string for a tool (handles the various
# -version / --version / version / -V conventions across the toolchain).
version_of() {
  local t="$1" out=""
  case "$t" in
    ffuf)             out=$(ffuf -V 2>&1) ;;
    gobuster)         out=$(gobuster version 2>&1) ;;
    nmap)             out=$(nmap --version 2>&1) ;;
    gowitness)        out=$(gowitness version 2>&1 || gowitness --version 2>&1) ;;
    jq|curl|hashcat)  out=$("$t" --version 2>&1) ;;
    websocat)         out=$(websocat --version 2>&1) ;;
    jsluice)          out=$(jsluice --version 2>&1 || jsluice version 2>&1) ;;
    python3)          out=$(python3 --version 2>&1) ;;
    waybackurls|anew) out="installed" ;;
    *)                out=$("$t" -version 2>&1 || "$t" --version 2>&1) ;;
  esac
  local v; v=$(printf '%s' "$out" | grep -aoiE 'v?[0-9]+(\.[0-9]+){1,3}' | head -1)
  printf '%s' "${v:-installed}"
}

# Recommended minimums / notes for the version-sensitive tools.
declare -A RECO=(
  [naabu]="v2.1+ needed for the -nmap-cli hand-off (ports phase)"
  [gowitness]="v3+ uses 'gowitness scan file'; v2 uses 'gowitness file -f'"
  [nuclei]="v3+ recommended (templates + DAST)"
  [katana]="v1.0+ recommended"
  [subfinder]="v2.6+ recommended"
  [httpx]="v1.3+ recommended"
)

check_tools() {
  phase "Tool availability & versions"
  printf '  %-12s %-9s %-10s %s\n' "TOOL" "STATUS" "VERSION" "NOTES"
  printf '  %-12s %-9s %-10s %s\n' "----" "------" "-------" "-----"
  local missing=() t ver note
  for t in subfinder amass gau waybackurls dnsx httpx naabu nmap katana jsluice \
           python3 ffuf gobuster nuclei gowitness curl websocat jq hashcat anew; do
    note="${RECO[$t]:-${TOOLS[$t]:-}}"
    if have "$t"; then
      ver="$(version_of "$t")"
      printf '  %s%-12s%s %s%-9s%s %-10s %s\n' \
        "$C_GRN" "$t" "$C_RST" "$C_GRN" "ok" "$C_RST" "$ver" "$note"
    else
      printf '  %s%-12s%s %s%-9s%s %-10s %s\n' \
        "$C_RED" "$t" "$C_RST" "$C_RED" "MISSING" "$C_RST" "-" "$note"
      missing+=("$t")
    fi
  done
  echo
  if [[ ${#missing[@]} -gt 0 ]]; then
    warn "Missing: ${missing[*]}"
    warn "Core pipeline needs: subfinder dnsx httpx naabu nmap katana nuclei ffuf curl python3"
    warn "Optional: jsluice websocat jq hashcat gowitness gau anew (phases degrade gracefully)"
  else
    ok "All recognised tools present."
  fi
}

# ============================================================================
# Helpers
# ============================================================================
# run: echo + execute a command, honour --dry-run, wrap in timeout if set.
run() {
  if $DRY_RUN; then
    printf '  %s[dry-run]%s %s\n' "$C_YEL" "$C_RST" "$*"
    return 0
  fi
  info "\$ $*"
  if [[ -n "$TIMEOUT_PER_HOST" && -n "$TIMEOUT_CMD" ]]; then
    "$TIMEOUT_CMD" "$TIMEOUT_PER_HOST" "$@"
  else
    "$@"
  fi
}

# skip_if_done: resume support. arg1 = output file; returns 0 (skip) if the
# file exists, is non-empty, and resume is enabled.
skip_if_done() {
  $RESUME || return 1
  [[ -s "$1" ]] || return 1
  ok "resume: $(basename "$1") already exists ($(wc -l <"$1") lines) — skipping"
  return 0
}

# _scope_regex: turn plain scope entries (example.com, *.example.com) into
# anchored regexes, so "example.com" matches example.com and its subdomains
# but NOT notexample.com or example.com.evil.net (plain substring matching did).
_scope_regex() {
  sed -E 's/#.*$//; s/^[[:space:]]+//; s/[[:space:]]+$//; /^$/d; s/^\*\.//' "$1" \
    | tr 'A-Z' 'a-z' \
    | sed -E 's/[.]/\\./g; s/^/(^|\\.)/; s/$/$/'
}

# apply_scope: filter a host/subdomain file through in-scope then out-of-scope.
apply_scope() {
  local infile="$1" outfile="$2"
  cp "$infile" "$outfile"
  if [[ -n "$SCOPE_FILE" && -s "$SCOPE_FILE" ]]; then
    grep -iE -f <(_scope_regex "$SCOPE_FILE") "$outfile" > "$outfile.tmp" 2>/dev/null || true
    mv "$outfile.tmp" "$outfile"
  fi
  if [[ -n "$OUTSCOPE_FILE" && -s "$OUTSCOPE_FILE" ]]; then
    grep -viE -f <(_scope_regex "$OUTSCOPE_FILE") "$outfile" > "$outfile.tmp" 2>/dev/null || true
    mv "$outfile.tmp" "$outfile"
  fi
  sort -u "$outfile" -o "$outfile"
}

want_phase() { [[ ",$PHASES," == *",$1,"* ]]; }

# normalize_targets: read a blob on stdin and emit one clean domain per line.
# Handles full-line and inline (#) comments, comma / space / newline
# separators, pasted URLs (strips scheme + path + port), stray whitespace,
# mixed case, and duplicates. Lets you paste a client's scope list verbatim.
normalize_targets() {
  sed -E 's/#.*$//' \
    | tr ',' '\n' \
    | tr -s ' \t' '\n' \
    | sed -E 's#^[a-zA-Z][a-zA-Z0-9+.-]*://##; s#/.*$##; s/:[0-9]+$//' \
    | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' \
    | tr 'A-Z' 'a-z' \
    | sed -E 's/^\*\.//' \
    | grep -Ev '^[[:space:]]*$' \
    | awk '!seen[$0]++'
}

# _b64url_decode: decode a base64url segment (JWT header/payload) to stdout.
_b64url_decode() {
  local s="${1//-/+}"; s="${s//_//}"
  case $(( ${#s} % 4 )) in 2) s+="==" ;; 3) s+="=" ;; esac
  printf '%s' "$s" | base64 -d 2>/dev/null
}

# extract_js_endpoints: read every .js under $1 and print candidate endpoints
# (absolute URLs, quoted absolute paths, and fetch/axios call targets). Uses
# python3 for reliable regex across minified chunks; jsluice (if present) is
# run separately in the jsapi phase and its output merged in.
extract_js_endpoints() {
  python3 - "$1" <<'PY'
import os, re, sys
d = sys.argv[1]
pat_url  = re.compile(r'https?://[^\s"\'`<>()]+')
pat_path = re.compile(r'["\'`](/[A-Za-z0-9_.\-/{}:$~]{2,})["\'`]')
pat_call = re.compile(r'(?:fetch|axios(?:\.\w+)?|\.(?:get|post|put|delete|patch))\s*\(\s*["\'`]([^"\'`]+)["\'`]')
out = set()
for root, _, files in os.walk(d):
    for f in files:
        if not f.endswith('.js'):
            continue
        try:
            t = open(os.path.join(root, f), encoding='utf-8', errors='ignore').read()
        except Exception:
            continue
        out.update(pat_url.findall(t))
        out.update(pat_path.findall(t))
        out.update(pat_call.findall(t))
for e in sorted(out):
    print(e)
PY
}

# ============================================================================
# Phase implementations (operate on the current target's $D directory)
# ============================================================================
phase_passive() {
  want_phase passive || return 0
  phase "PASSIVE — subdomain & URL enumeration"
  local subs="$D/subdomains.txt"; : > "$D/.passive_parts"

  if have subfinder; then
    local f="$D/subfinder.txt"
    skip_if_done "$f" || run subfinder -d "$TARGET" -all -silent -o "$f"
    echo "$f" >> "$D/.passive_parts"
  else warn "subfinder missing — skipping"; fi

  if have amass; then
    local f="$D/amass.txt"
    skip_if_done "$f" || run amass enum -passive -d "$TARGET" -timeout 10 -o "$f"
    echo "$f" >> "$D/.passive_parts"
  else warn "amass missing — skipping"; fi

  # Merge + dedupe subdomains, then apply scope.
  # Guard against a bare `cat` (hangs on stdin) when no part files exist.
  : > "$subs.raw"
  while IFS= read -r part; do
    [[ -s "$part" ]] && cat "$part" >> "$subs.raw"
  done < "$D/.passive_parts"
  grep -Ev '^\s*$' "$subs.raw" | sort -u > "$subs.raw.tmp" && mv "$subs.raw.tmp" "$subs.raw"
  # Always seed the apex AND www: passive sources often miss www, and on many
  # sites the apex 301-redirects to www where the real app lives. Both go
  # through apply_scope below, so an out-of-scope seed is still stripped.
  echo "$TARGET"      >> "$subs.raw"
  echo "www.$TARGET"  >> "$subs.raw"
  apply_scope "$subs.raw" "$subs"
  ok "subdomains (in-scope): $(wc -l <"$subs")"

  local urls="$D/urls.txt"
  if have gau; then
    skip_if_done "$urls" || run bash -c "gau --subs '$TARGET' 2>/dev/null | sort -u > '$urls'"
  elif have waybackurls; then
    skip_if_done "$urls" || run bash -c "echo '$TARGET' | waybackurls | sort -u > '$urls'"
  else
    warn "gau/waybackurls missing — no passive URL collection"
  fi
  [[ -s "$urls" ]] && ok "passive urls: $(wc -l <"$urls")"
}

phase_resolve() {
  want_phase resolve || return 0
  phase "RESOLVE — DNS resolution"
  have dnsx || { warn "dnsx missing — skipping resolve"; return 0; }
  local in="$D/subdomains.txt" out="$D/resolved.txt"
  [[ -s "$in" ]] || { warn "no subdomains to resolve"; return 0; }
  skip_if_done "$out" || run bash -c "dnsx -silent -a -resp -l '$in' | sort -u > '$out'"
  # host-only list for downstream tools (hostnames, not the resolved IPs)
  awk '{print $1}' "$out" | sort -u > "$D/resolved-hosts.txt"
  ok "resolved hosts: $(wc -l <"$D/resolved-hosts.txt")"
}

phase_probe() {
  want_phase probe || return 0
  phase "PROBE — live HTTP(S) services"
  have httpx || { warn "httpx missing — skipping probe"; return 0; }
  local in="$D/resolved-hosts.txt"
  [[ -s "$in" ]] || in="$D/subdomains.txt"
  [[ -s "$in" ]] || { warn "nothing to probe"; return 0; }

  # Safety net: resolve (dnsx -a) can drop apex/www (AAAA-only, CDN CNAME, or a
  # resolver hiccup), which silently starves every downstream phase. httpx does
  # its own DNS, so always feed it apex+www when they survived scope filtering
  # (i.e. are in subdomains.txt), unioned with the resolved set.
  local probe_in="$D/.probe-input.txt"
  { cat "$in"
    grep -ixF -e "$TARGET" -e "www.$TARGET" "$D/subdomains.txt" 2>/dev/null || true
  } | grep -Ev '^\s*$' | sort -u > "$probe_in"
  [[ -s "$probe_in" ]] && in="$probe_in"

  local out="$D/httpx.txt" live="$D/live.txt"
  skip_if_done "$out" || run bash -c \
    "httpx -silent -l '$in' -rate-limit '$RATE' \
       -status-code -title -tech-detect -web-server -follow-redirects \
       -o '$out'"
  awk '{print $1}' "$out" 2>/dev/null | sort -u > "$live"
  ok "live web hosts: $(wc -l <"$live")"
}

phase_ports() {
  want_phase ports || return 0
  phase "PORTS — port & service discovery"
  have naabu || { warn "naabu missing — skipping ports"; return 0; }
  local in="$D/resolved-hosts.txt"
  [[ -s "$in" ]] || in="$D/subdomains.txt"
  [[ -s "$in" ]] || { warn "no hosts for port scan"; return 0; }

  local pflag
  case "$PORTS" in
    top-1000) pflag="-top-ports 1000" ;;
    full)     pflag="-p -" ;;
    *)        pflag="-p $PORTS" ;;
  esac

  local pout="$D/naabu.txt"
  if ! skip_if_done "$pout"; then
    if $DO_NMAP && have nmap; then
      run bash -c "naabu -silent -l '$in' $pflag -rate '$RATE' \
        -nmap-cli 'nmap -sV -sC -oA \"$D/nmap\"' -o '$pout'"
    else
      run bash -c "naabu -silent -l '$in' $pflag -rate '$RATE' -o '$pout'"
    fi
  fi
  [[ -s "$pout" ]] && ok "open ports found: $(wc -l <"$pout")"
}

phase_crawl() {
  want_phase crawl || return 0
  phase "CRAWL — endpoint & parameter discovery"
  have katana || { warn "katana missing — skipping crawl"; return 0; }
  local in="$D/live.txt"
  [[ -s "$in" ]] || { warn "no live hosts to crawl (run probe first)"; return 0; }
  local out="$D/katana.txt"
  local jc=""; $KATANA_JS_CRAWL && jc="-jc"
  # Depth kept low by default: Vite/React SPAs generate enormous crawl trees.
  skip_if_done "$out" || run bash -c \
    "katana -silent -list '$in' -d '$KATANA_DEPTH' $jc \
       -rate-limit '$RATE' -o '$out'"
  [[ -s "$out" ]] && ok "crawled endpoints: $(wc -l <"$out")"
}

phase_jsapi() {
  want_phase jsapi || return 0
  phase "JSAPI — API path extraction from JS chunks"
  have curl || { warn "curl missing — skipping jsapi"; return 0; }
  local live="$D/live.txt"
  local jsurls="$D/js-urls.txt" jsdir="$D/js"
  local apis="$D/api-paths.txt" allp="$D/js-endpoints-all.txt"
  mkdir -p "$jsdir"; : > "$jsurls"; : > "$apis"; : > "$allp"

  # 1) Collect JS file URLs: from crawl + passive output, plus <script src>
  #    on each live host's root (catches Vite/webpack chunk manifests).
  {
    grep -aoiE 'https?://[^"'"'"' )]+\.js([?#][^"'"'"' )]*)?' \
      "$D/katana.txt" "$D/urls.txt" 2>/dev/null || true
    if [[ -s "$live" ]] && ! $DRY_RUN; then
      local u src
      while IFS= read -r u; do
        [[ -z "$u" ]] && continue
        while IFS= read -r src; do
          case "$src" in
            http*) echo "$src" ;;
            //*)   echo "https:$src" ;;
            /*)    echo "${u%/}$src" ;;
            *)     echo "${u%/}/$src" ;;
          esac
        done < <(curl -sk --max-time 8 -A 'recon-orchestrator' "$u" 2>/dev/null \
                   | grep -aoiE 'src=["'"'"']?[^"'"'"' >]+\.js' \
                   | sed -E 's/^src=["'"'"']?//')
      done < "$live"
    fi
  } | sort -u > "$jsurls"

  local jn; jn=$( [[ -s "$jsurls" ]] && wc -l <"$jsurls" || echo 0 )
  info "JS files discovered: $jn"
  if [[ "$jn" -eq 0 ]]; then
    warn "no JS files found (for aggressive SPAs try --katana-js)"; return 0
  fi
  if $DRY_RUN; then info "would download $jn JS chunk(s) and extract endpoints"; return 0; fi

  # 2) Download the chunks into <target>/js/
  local u fn
  while IFS= read -r u; do
    [[ -z "$u" ]] && continue
    fn="$jsdir/$(printf '%s' "$u" | _sha1 | cut -c1-12).js"
    if [[ -s "$fn" ]] && $RESUME; then continue; fi
    curl -sk --max-time 15 -A 'recon-orchestrator' "$u" -o "$fn" 2>/dev/null
  done < "$jsurls"
  ok "downloaded $(find "$jsdir" -name '*.js' | wc -l) JS chunk(s) -> js/"

  # 3) Extract endpoints — jsluice (preferred) + python regex (fallback/supplement)
  if have jsluice; then
    find "$jsdir" -name '*.js' -print0 \
      | xargs -0 -r -I{} jsluice urls {} 2>/dev/null \
      | grep -aoE '"url"[[:space:]]*:[[:space:]]*"[^"]+"' \
      | sed -E 's/.*"url"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/' >> "$allp" || true
  fi
  if have python3; then
    extract_js_endpoints "$jsdir" >> "$allp" 2>/dev/null || true
  fi
  sort -u "$allp" -o "$allp" 2>/dev/null || true

  # 4) Classify the likely-API subset (REST-ish, versioned, graphql, rpc, admin).
  grep -aiE '(^|/)((api|rest|graphql|gql|rpc|internal|admin|oauth|v[0-9]+)(/|\?|$))' \
    "$allp" 2>/dev/null | sort -u > "$apis" || true

  local total apin
  total=$( [[ -s "$allp" ]] && wc -l <"$allp" || echo 0 )
  apin=$(  [[ -s "$apis" ]] && wc -l <"$apis" || echo 0 )
  ok "endpoints: $total total, $apin likely-API -> api-paths.txt (all -> js-endpoints-all.txt)"
}

phase_content() {
  want_phase content || return 0
  phase "CONTENT — directory/file brute forcing ($CONTENT_TOOL)"
  local in="$D/live.txt"
  [[ -s "$in" ]] || { warn "no live hosts for content discovery"; return 0; }
  [[ -s "$WORDLIST_DIRS" ]] || { warn "wordlist not found: $WORDLIST_DIRS — skipping"; return 0; }
  mkdir -p "$D/content"

  local i=0
  while IFS= read -r url; do
    [[ -z "$url" ]] && continue
    i=$((i+1))
    local safe; safe="$(echo "$url" | sed 's#[^a-zA-Z0-9]#_#g')"
    local cout="$D/content/${safe}.txt"
    skip_if_done "$cout" && continue
    if [[ "$CONTENT_TOOL" == "gobuster" ]] && have gobuster; then
      run gobuster dir -q -u "$url" -w "$WORDLIST_DIRS" \
        -t "$THREADS" --no-error -o "$cout"
    elif have ffuf; then
      # -ac auto-calibrates the wildcard/soft-404 filter
      run ffuf -s -u "${url%/}/FUZZ" -w "$WORDLIST_DIRS" \
        -ac -t "$THREADS" -rate "$RATE" -o "$cout" -of csv
    else
      warn "neither ffuf nor gobuster available — skipping content"; return 0
    fi
  done < "$in"
  ok "content discovery complete for $i host(s) — see $D/content/"
}

phase_websocket() {
  want_phase websocket || return 0
  phase "WEBSOCKET — WebSocket / Socket.IO discovery"
  have curl || { warn "curl missing — skipping websocket"; return 0; }
  local in="$D/live.txt"
  [[ -s "$in" ]] || { warn "no live hosts (run probe first) — skipping websocket"; return 0; }
  local out="$D/websockets.txt" eps="$D/websocket-endpoints.txt"
  : > "$out"; : > "$eps"

  # 1) Client-side hints: mine crawl output, passive URLs, and JS chunks.
  if [[ -s "$D/katana.txt" || -s "$D/urls.txt" || -d "$D/js" ]]; then
    { cat "$D/katana.txt" "$D/urls.txt" 2>/dev/null
      find "$D/js" -name '*.js' -exec cat {} + 2>/dev/null; } \
      | grep -aoiE 'wss?://[a-z0-9._~:/?#@!$&()*+,;=%-]+|/socket\.io/?|/sockjs[a-z0-9/_-]*|/websocket|/cable([/?]|$)' \
      | sort -u >> "$eps" 2>/dev/null || true
  fi

  # 2) Active probing of common WS / Socket.IO handshake paths.
  local paths=( "/socket.io/?EIO=4&transport=polling" \
                "/socket.io/?EIO=3&transport=polling" \
                "/ws" "/websocket" "/cable" "/sockjs-node/info?t=0" )
  local base p resp eio ping
  while IFS= read -r base; do
    [[ -z "$base" ]] && continue
    base="${base%/}"
    for p in "${paths[@]}"; do
      if $DRY_RUN; then info "curl -sk '$base$p'"; continue; fi
      resp="$(curl -sk --max-time 8 -A 'recon-orchestrator' "$base$p" 2>/dev/null | head -c 400)"
      [[ -z "$resp" ]] && continue
      # Engine.IO "open" packet carries a sid; leading 0{ (EIO4) or N:0{ (EIO3 polling)
      if [[ "$resp" == *'"sid"'* && ( "$resp" == 0\{* || "$resp" == *':0{'* ) ]]; then
        eio="4"; [[ "$p" == *EIO=3* ]] && eio="3"
        ping="$(printf '%s' "$resp" | grep -aoE '"pingInterval":[0-9]+' | head -1)"
        printf '[socket.io] %s%s  (EIO=%s %s)\n' "$base" "$p" "$eio" "$ping" | tee -a "$out"
        echo "$base$p" >> "$eps"
      elif [[ "$p" == /sockjs-node/* && "$resp" == *'"websocket"'* ]]; then
        printf '[sockjs] %s%s\n' "$base" "$p" | tee -a "$out"
        echo "$base$p" >> "$eps"
      fi
    done
  done < "$in"

  # 3) Confirm a real WS upgrade with websocat where we have an absolute URL.
  if have websocat && [[ -s "$eps" ]]; then
    local ep wss
    while IFS= read -r ep; do
      [[ "$ep" == http*://* ]] || continue      # skip relative hints
      wss="${ep/http:/ws:}"; wss="${wss/https:/wss:}"
      if $DRY_RUN; then info "websocat -1 '$wss'"; continue; fi
      [[ -n "$TIMEOUT_CMD" ]] || { warn "timeout/gtimeout missing — skipping websocat checks"; break; }
      if "$TIMEOUT_CMD" 8 websocat -1 "$wss" </dev/null >/dev/null 2>&1; then
        printf '[ws-upgrade OK] %s\n' "$wss" | tee -a "$out"
      fi
    done < <(sort -u "$eps")
  fi

  sort -u "$eps" -o "$eps" 2>/dev/null || true
  local n; n=$( [[ -s "$eps" ]] && wc -l <"$eps" || echo 0 )
  ok "websocket/socket.io endpoints: $n  (details: websockets.txt)"
}

phase_jwt() {
  want_phase jwt || return 0
  phase "JWT — token discovery & analysis"
  have curl || { warn "curl missing — skipping jwt"; return 0; }
  local live="$D/live.txt"
  local toks="$D/jwt-tokens.txt" rep="$D/jwt-analysis.txt"
  : > "$toks"; : > "$rep"
  local re='eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*'

  # 1) Harvest JWT-shaped strings from artifacts already on disk (incl. JS chunks).
  grep -rhoaE "$re" \
      "$D/urls.txt" "$D/katana.txt" "$D/httpx.txt" "$D/content" "$D/js" 2>/dev/null \
    | sort -u >> "$toks" || true

  # 2) Active, lightweight capture: one request per live host, scrape headers
  #    (Set-Cookie / Authorization frequently carry session JWTs).
  if [[ -s "$live" ]] && ! $DRY_RUN; then
    local base hdrs
    while IFS= read -r base; do
      [[ -z "$base" ]] && continue
      hdrs="$(curl -skD - -o /dev/null --max-time 8 -A 'recon-orchestrator' "$base" 2>/dev/null)"
      printf '%s' "$hdrs" | grep -aoE "$re" >> "$toks" 2>/dev/null || true
    done < "$live"
  elif $DRY_RUN; then
    info "curl -skD- across live hosts to harvest Set-Cookie / Authorization JWTs"
  fi

  sort -u "$toks" -o "$toks" 2>/dev/null || true
  local count; count=$( [[ -s "$toks" ]] && wc -l <"$toks" || echo 0 )
  if [[ "$count" -eq 0 ]]; then ok "no JWTs found in recon data"; return 0; fi
  info "unique JWTs found: $count — decoding & flagging"

  # 3) Decode header+payload (no signature check) and flag risky configs.
  local flagged=0 tok h p halg hkid hjku hx5u pexp now
  now="$(date +%s)"
  while IFS= read -r tok; do
    [[ -z "$tok" ]] && continue
    h="$(_b64url_decode "${tok%%.*}")"
    p="$(_b64url_decode "$(printf '%s' "$tok" | cut -d. -f2)")"
    [[ -z "$h" ]] && continue
    {
      echo "=== ${tok:0:28}... (${#tok} chars) ==="
      echo "  header : $h"
      echo "  payload: $p"
    } >> "$rep"
    halg="$(printf '%s' "$h" | grep -aoiE '"alg"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1)"
    hkid="$(printf '%s' "$h" | grep -aoiE '"kid"' | head -1)"
    hjku="$(printf '%s' "$h" | grep -aoiE '"jku"' | head -1)"
    hx5u="$(printf '%s' "$h" | grep -aoiE '"x5u"' | head -1)"
    pexp="$(printf '%s' "$p" | grep -aoE '"exp"[[:space:]]*:[[:space:]]*[0-9]+' | grep -aoE '[0-9]+' | tail -1)"
    local notes=()
    case "${halg,,}" in
      *'"none"'*)              notes+=("CRITICAL: alg=none — verify the server rejects unsigned tokens") ;;
      *hs256*|*hs384*|*hs512*) notes+=("symmetric alg (HMAC) — test weak-secret cracking and RS→HS key confusion") ;;
    esac
    [[ -n "$hkid" ]] && notes+=("kid present — test path traversal / SQLi / cmd-injection via kid")
    [[ -n "$hjku" ]] && notes+=("jku present — test SSRF via attacker-hosted JWKS")
    [[ -n "$hx5u" ]] && notes+=("x5u present — test SSRF via attacker-hosted cert chain")
    if [[ -z "$pexp" ]]; then
      notes+=("no exp claim — token may never expire")
    elif [[ "$pexp" -lt "$now" ]]; then
      notes+=("expired ($(date -u -d "@$pexp" '+%Y-%m-%d' 2>/dev/null || echo "$pexp")) — structure still useful")
    fi
    if [[ ${#notes[@]} -gt 0 ]]; then
      flagged=$((flagged+1))
      echo "  flags  :" >> "$rep"
      printf '    - %s\n' "${notes[@]}" >> "$rep"
    fi
    echo >> "$rep"

    # 4) Opt-in offline secret cracking (HS* only, requires --jwt-wordlist + hashcat).
    if [[ -n "$JWT_WORDLIST" ]] && have hashcat && [[ "${halg,,}" == *hs* ]]; then
      [[ -f "$JWT_WORDLIST" ]] || { warn "jwt wordlist not found: $JWT_WORDLIST"; continue; }
      info "hashcat: HS secret crack attempt on ${tok:0:24}..."
      printf '%s\n' "$tok" > "$D/.jwt_hash"
      hashcat -m 16500 -a 0 "$D/.jwt_hash" "$JWT_WORDLIST" --quiet \
        -o "$D/jwt-cracked.txt" >/dev/null 2>&1 || true
      [[ -s "$D/jwt-cracked.txt" ]] && warn "JWT secret recovered — see jwt-cracked.txt"
      rm -f "$D/.jwt_hash"
    fi
  done < "$toks"

  ok "JWT analysis: $count token(s), $flagged flagged (details: jwt-analysis.txt)"
}

phase_nuclei() {
  want_phase nuclei || return 0
  phase "NUCLEI — templated vulnerability scan"
  have nuclei || { warn "nuclei missing — skipping"; return 0; }
  local in="$D/live.txt"
  [[ -s "$in" ]] || { warn "no live hosts for nuclei"; return 0; }
  local out="$D/nuclei.txt" jsonl="$D/nuclei.jsonl"
  # keep templates fresh but don't hard-fail if offline
  run nuclei -update-templates -silent >/dev/null 2>&1 || true
  skip_if_done "$out" || run bash -c \
    "nuclei -l '$in' -severity '$NUCLEI_SEVERITY' $NUCLEI_EXTRA \
       -rate-limit '$RATE' -stats -o '$out' -jsonl-export '$jsonl'"
  [[ -s "$out" ]] && ok "nuclei findings: $(wc -l <"$out")" || info "no nuclei findings"
}

phase_shots() {
  want_phase shots || return 0
  phase "SHOTS — screenshots"
  have gowitness || { warn "gowitness missing — skipping screenshots"; return 0; }
  local in="$D/live.txt"
  [[ -s "$in" ]] || { warn "no live hosts to screenshot"; return 0; }
  mkdir -p "$D/screenshots"
  # gowitness v3 syntax, with a v2 fallback.
  run bash -c "gowitness scan file -f '$in' \
      --screenshot-path '$D/screenshots' --write-db 2>/dev/null" \
    || run bash -c "gowitness file -f '$in' -P '$D/screenshots' 2>/dev/null" \
    || warn "gowitness invocation failed (version mismatch?)"
  ok "screenshots -> $D/screenshots/"
}

phase_report() {
  want_phase report || return 0
  phase "REPORT — aggregating results"
  local rpt="$D/summary.md"
  {
    echo "# Recon summary — $TARGET"
    echo
    echo "- Generated: $(date -u '+%Y-%m-%d %H:%M:%SZ')"
    echo "- Output dir: \`$D\`"
    echo "- Phases run: \`$PHASES\`"
    echo
    _count() { [[ -s "$1" ]] && wc -l <"$1" || echo 0; }
    echo "## Counts"
    echo
    echo "| Artifact | Count | File |"
    echo "|---|---:|---|"
    echo "| Subdomains (in-scope) | $(_count "$D/subdomains.txt") | subdomains.txt |"
    echo "| Resolved hosts | $(_count "$D/resolved-hosts.txt") | resolved-hosts.txt |"
    echo "| Live web hosts | $(_count "$D/live.txt") | live.txt |"
    echo "| Open ports | $(_count "$D/naabu.txt") | naabu.txt |"
    echo "| Crawled endpoints | $(_count "$D/katana.txt") | katana.txt |"
    echo "| JS files | $(_count "$D/js-urls.txt") | js-urls.txt |"
    echo "| API paths (likely) | $(_count "$D/api-paths.txt") | api-paths.txt |"
    echo "| Passive URLs | $(_count "$D/urls.txt") | urls.txt |"
    echo "| WebSocket endpoints | $(_count "$D/websocket-endpoints.txt") | websocket-endpoints.txt |"
    echo "| JWTs found | $(_count "$D/jwt-tokens.txt") | jwt-tokens.txt |"
    echo "| Nuclei findings | $(_count "$D/nuclei.txt") | nuclei.txt |"
    echo
    if [[ -s "$D/api-paths.txt" ]]; then
      echo "## Likely API paths (from JS)"
      echo '```'
      head -n 300 "$D/api-paths.txt"
      echo '```'
      echo
    fi
    if [[ -s "$D/websockets.txt" ]]; then
      echo "## WebSocket / Socket.IO"
      echo '```'
      cat "$D/websockets.txt"
      echo '```'
      echo
    fi
    if [[ -s "$D/jwt-analysis.txt" ]]; then
      echo "## JWT analysis"
      echo '```'
      cat "$D/jwt-analysis.txt"
      echo '```'
      echo
    fi
    if [[ -s "$D/nuclei.txt" ]]; then
      echo "## Nuclei findings"
      echo '```'
      cat "$D/nuclei.txt"
      echo '```'
      echo
    fi
    if [[ -s "$D/httpx.txt" ]]; then
      echo "## Live hosts (httpx)"
      echo '```'
      head -n 200 "$D/httpx.txt"
      echo '```'
    fi
  } > "$rpt"
  ok "report written: $rpt"
}

# ============================================================================
# Per-target driver
# ============================================================================
run_target() {
  TARGET="$1"
  D="$OUTDIR/$TARGET"
  mkdir -p "$D"
  phase "TARGET: $TARGET  ->  $D"
  phase_passive
  phase_resolve
  phase_probe
  phase_ports
  phase_crawl
  phase_jsapi
  phase_content
  phase_websocket
  phase_jwt
  phase_nuclei
  phase_shots
  phase_report
  ok "Done: $TARGET"
}

# Worker wrapper for parallel runs: isolates each domain's output into its own
# log file so concurrent runs don't interleave into unreadable mush.
run_target_worker() {
  local t="$1" d="$OUTDIR/$1"
  mkdir -p "$d"
  printf '%s[>]%s start %s  (log: %s/recon.log)\n' "$C_CYN" "$C_RST" "$t" "$t"
  run_target "$t" > "$d/recon.log" 2>&1
  printf '%s[<]%s done  %s\n' "$C_GRN" "$C_RST" "$t"
}

# run_scope: process every target, sequentially or PARALLEL-at-a-time.
run_scope() {
  if [[ "$PARALLEL" -gt 1 && ${#targets[@]} -gt 1 ]]; then
    info "Parallel: ${#targets[@]} domains, $PARALLEL at a time — per-domain logs in <domain>/recon.log"
    # Export state + functions so each xargs child (a fresh bash) can run a target.
    export OUTDIR PHASES RATE THREADS NUCLEI_SEVERITY NUCLEI_EXTRA KATANA_DEPTH \
           KATANA_JS_CRAWL PORTS DO_NMAP WORDLIST_DIRS CONTENT_TOOL SCOPE_FILE \
           OUTSCOPE_FILE RESUME DRY_RUN TIMEOUT_PER_HOST TIMEOUT_CMD JWT_WORDLIST TS \
           C_RED C_GRN C_YEL C_BLU C_CYN C_BLD C_RST
    export -f run_target run_target_worker \
           phase_passive phase_resolve phase_probe phase_ports phase_crawl \
           phase_jsapi phase_content phase_websocket phase_jwt phase_nuclei \
           phase_shots phase_report run skip_if_done apply_scope want_phase \
           have _log info ok warn err phase die _b64url_decode extract_js_endpoints \
           _sha1 _scope_regex
    printf '%s\n' "${targets[@]}" \
      | xargs -P "$PARALLEL" -I{} bash -c 'run_target_worker "$@"' _ {}
  else
    local t
    for t in "${targets[@]}"; do run_target "$t"; done
  fi
}

# ============================================================================
# Main
# ============================================================================
main() {
  if [[ "$PHASES" == "__check__" ]]; then
    check_tools
    exit 0
  fi

  # Build target list from every source, then normalize + dedupe together:
  #   -D "a.com, b.com"      inline paste (commas/spaces/newlines all fine)
  #   -l file  |  -l -       a file, or - to read the list from stdin
  #   -d a.com               a single domain
  #   cat list | script ...  piped stdin when no other source is given
  local raw=""
  [[ -n "$DOMAINS_INLINE" ]] && raw+="$DOMAINS_INLINE"$'\n'
  if [[ -n "$DOMAINS_FILE" ]]; then
    if [[ "$DOMAINS_FILE" == "-" ]]; then
      raw+="$(cat)"$'\n'
    else
      [[ -f "$DOMAINS_FILE" ]] || die "List file not found: $DOMAINS_FILE"
      raw+="$(cat "$DOMAINS_FILE")"$'\n'
    fi
  fi
  [[ -n "$DOMAIN" ]] && raw+="$DOMAIN"$'\n'

  # Nothing explicit? If something is piped in, use it; else error out.
  if [[ -z "${raw//[$'\n\t ']/}" ]]; then
    if [[ ! -t 0 ]]; then
      raw="$(cat)"
    else
      die "No targets. Use -d <domain>, -D \"a.com b.com\", -l <file|->, or pipe a list. See --help."
    fi
  fi

  local -a targets=() _cand=()
  mapfile -t _cand < <(printf '%s\n' "$raw" | normalize_targets)
  local _t
  for _t in "${_cand[@]}"; do
    if valid_target "$_t"; then targets+=("$_t"); else warn "skipping invalid target: $_t"; fi
  done
  [[ ${#targets[@]} -gt 0 ]] || die "Target list is empty after normalization/validation."
  info "Scope: ${#targets[@]} domain(s) — ${targets[*]}"

  # Authorization gate — this is the difference between a pentest and a crime.
  if ! $AUTHORIZED; then
    phase "AUTHORIZATION REQUIRED"
    echo "Targets:"; printf '  - %s\n' "${targets[@]}"
    [[ -n "$SCOPE_FILE" ]]    && echo "Scope file:    $SCOPE_FILE"
    [[ -n "$OUTSCOPE_FILE" ]] && echo "Out-of-scope:  $OUTSCOPE_FILE"
    echo
    echo "This runs ACTIVE scanning (port scans, brute forcing, nuclei) against"
    echo "the targets above. Only proceed with explicit written authorization."
    read -r -p "Type YES to confirm you are authorized to test these targets: " ans
    [[ "$ans" == "YES" ]] || die "Authorization not confirmed. Aborting."
  fi

  OUTDIR="$OUTDIR_BASE/$TS"
  mkdir -p "$OUTDIR"
  info "recon-orchestrator v$VERSION"
  info "Run directory: $OUTDIR"
  info "Phases: $PHASES | rate=$RATE threads=$THREADS parallel=$PARALLEL resume=$RESUME"

  local start; start=$(date +%s)
  run_scope
  local end; end=$(date +%s)

  # Scope-level rollup: one index linking every per-domain report, with totals.
  if [[ ${#targets[@]} -gt 1 ]] || want_phase report; then
    local idx="$OUTDIR/scope-summary.md"
    {
      echo "# Scope summary"
      echo
      echo "- Generated: $(date -u '+%Y-%m-%d %H:%M:%SZ')"
      echo "- Domains in scope: ${#targets[@]}"
      echo "- Run directory: \`$OUTDIR\`"
      echo
      echo "| Domain | Subdomains | Live | Open ports | API | WS | JWT | Nuclei | Report |"
      echo "|---|---:|---:|---:|---:|---:|---:|---:|---|"
      local t dd s l p a w j n S=0 L=0 P=0 A=0 W=0 J=0 N=0
      for t in "${targets[@]}"; do
        dd="$OUTDIR/$t"
        s=$( [[ -s "$dd/subdomains.txt" ]]          && wc -l <"$dd/subdomains.txt"          || echo 0 )
        l=$( [[ -s "$dd/live.txt" ]]                && wc -l <"$dd/live.txt"                || echo 0 )
        p=$( [[ -s "$dd/naabu.txt" ]]               && wc -l <"$dd/naabu.txt"               || echo 0 )
        a=$( [[ -s "$dd/api-paths.txt" ]]           && wc -l <"$dd/api-paths.txt"           || echo 0 )
        w=$( [[ -s "$dd/websocket-endpoints.txt" ]] && wc -l <"$dd/websocket-endpoints.txt" || echo 0 )
        j=$( [[ -s "$dd/jwt-tokens.txt" ]]          && wc -l <"$dd/jwt-tokens.txt"          || echo 0 )
        n=$( [[ -s "$dd/nuclei.txt" ]]              && wc -l <"$dd/nuclei.txt"              || echo 0 )
        S=$((S+s)); L=$((L+l)); P=$((P+p)); A=$((A+a)); W=$((W+w)); J=$((J+j)); N=$((N+n))
        echo "| $t | $s | $l | $p | $a | $w | $j | $n | [report]($t/summary.md) |"
      done
      echo "| **Total** | **$S** | **$L** | **$P** | **$A** | **$W** | **$J** | **$N** | |"
    } > "$idx"
    ok "scope index: $idx"
  fi

  phase "COMPLETE"
  ok "All targets processed in $(( (end - start) / 60 ))m $(( (end - start) % 60 ))s"
  ok "Results under: $OUTDIR"
}

main "$@"
