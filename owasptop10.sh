#!/bin/bash
# =============================================================================
# OWASP Top 10 Scanner — Kali Linux
# Usage: sudo ./owasp_scan.sh <target> [output_dir]
# Example: sudo ./owasp_scan.sh 172.16.50.101
#          sudo ./owasp_scan.sh helpdeskservice.softalliance.com /opt/scans
#
# IMPORTANT: Only run against targets you have written authorization to test.
# =============================================================================

set -euo pipefail

# ─── Arguments ────────────────────────────────────────────────────────────────
TARGET="${1:-}"
OUTPUT_DIR="${2:-/opt/owasp_scans}"

if [[ -z "$TARGET" ]]; then
  echo "[!] Usage: $0 <target_ip_or_domain> [output_dir]"
  exit 1
fi

TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
SCAN_DIR="${OUTPUT_DIR}/${TARGET}_${TIMESTAMP}"
LOG="${SCAN_DIR}/scan.log"

# ─── Colors ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GRN='\033[0;32m'
YLW='\033[1;33m'
BLU='\033[0;34m'
CYN='\033[0;36m'
NC='\033[0m'

# ─── Helpers ──────────────────────────────────────────────────────────────────
log()  { echo -e "${BLU}[*]${NC} $*" | tee -a "$LOG"; }
ok()   { echo -e "${GRN}[+]${NC} $*" | tee -a "$LOG"; }
warn() { echo -e "${YLW}[!]${NC} $*" | tee -a "$LOG"; }
fail() { echo -e "${RED}[-]${NC} $*" | tee -a "$LOG"; }
hdr()  { echo -e "\n${CYN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}" | tee -a "$LOG"
         echo -e "${CYN}  $*${NC}" | tee -a "$LOG"
         echo -e "${CYN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}" | tee -a "$LOG"; }

check_tool() {
  if ! command -v "$1" &>/dev/null; then
    warn "Tool not found: $1 — skipping this phase. Install with: sudo apt install -y $2"
    return 1
  fi
  return 0
}

# ─── Setup ────────────────────────────────────────────────────────────────────
mkdir -p "$SCAN_DIR"
touch "$LOG"

echo -e "${CYN}"
cat << 'BANNER'
  ___  _    _  ___   ___ ____    _____ ___  ____  _  ___
 / _ \| |  | |/ _ \ / __|  _ \  |_   _/ _ \|  _ \/ |/ _ \
| | | | |/\| | |_| |\__ \ |_) |   | || | | | |_) | | | | |
| |_| \  /\  /  _  | ___/  __/    | || |_| |  __/| | |_| |
 \___/ \/  \/_/ |_| |____|_|      |_| \___/|_|   |_|\___/

BANNER
echo -e "${NC}"
echo -e "  Target  : ${YLW}${TARGET}${NC}"
echo -e "  Output  : ${YLW}${SCAN_DIR}${NC}"
echo -e "  Started : $(date)\n"

# ─── Authorization Gate ───────────────────────────────────────────────────────
echo -e "${RED}[!] LEGAL NOTICE${NC}"
echo "    You are about to run active scans against: $TARGET"
echo "    Only proceed if you have written authorization."
echo ""
read -rp "    Type 'YES I HAVE AUTHORIZATION' to continue: " CONFIRM
if [[ "$CONFIRM" != "YES I HAVE AUTHORIZATION" ]]; then
  echo "Aborted."
  exit 1
fi

# ─── Phase 0: Tool Check ──────────────────────────────────────────────────────
hdr "PHASE 0 — Dependency Check"
REQUIRED_TOOLS=("nmap:nmap" "whatweb:whatweb" "nikto:nikto" "sqlmap:sqlmap"
                "gobuster:gobuster" "sslscan:sslscan" "hydra:hydra" "curl:curl")

MISSING=()
for entry in "${REQUIRED_TOOLS[@]}"; do
  tool="${entry%%:*}"
  pkg="${entry##*:}"
  if command -v "$tool" &>/dev/null; then
    ok "$tool found"
  else
    warn "$tool NOT found (install: sudo apt install -y $pkg)"
    MISSING+=("$pkg")
  fi
done

if [[ ${#MISSING[@]} -gt 0 ]]; then
  echo ""
  warn "Missing tools: ${MISSING[*]}"
  read -rp "    Install missing tools now? [y/N]: " INSTALL_CONFIRM
  if [[ "$INSTALL_CONFIRM" =~ ^[Yy]$ ]]; then
    sudo apt install -y "${MISSING[@]}"
  else
    warn "Continuing without missing tools — affected phases will be skipped."
  fi
fi

# ─── Phase 1: Recon ───────────────────────────────────────────────────────────
hdr "PHASE 1 — Reconnaissance (A06: Outdated Components)"
log "Running nmap service/version scan..."

if check_tool nmap nmap; then
  nmap -sV -sC -p 80,443,8080,8443,8000,3000 "$TARGET" \
    -oN "${SCAN_DIR}/nmap_recon.txt" 2>>"$LOG" && ok "nmap complete → nmap_recon.txt"
fi

if check_tool whatweb whatweb; then
  log "Running whatweb tech-stack fingerprint..."
  whatweb -v "http://${TARGET}" > "${SCAN_DIR}/whatweb.txt" 2>>"$LOG"
  whatweb -v "https://${TARGET}" >> "${SCAN_DIR}/whatweb.txt" 2>>"$LOG" || true
  ok "whatweb complete → whatweb.txt"
fi

# ─── Phase 2: Forced Browsing (A01: Broken Access Control) ───────────────────
hdr "PHASE 2 — Forced Browsing / Directory Enum (A01: Broken Access Control)"

if check_tool gobuster gobuster; then
  WORDLIST="/usr/share/wordlists/dirb/common.txt"
  [[ ! -f "$WORDLIST" ]] && WORDLIST="/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt"

  if [[ -f "$WORDLIST" ]]; then
    log "Running gobuster with $WORDLIST..."
    gobuster dir \
      -u "http://${TARGET}" \
      -w "$WORDLIST" \
      -o "${SCAN_DIR}/gobuster.txt" \
      -t 20 \
      --no-error \
      2>>"$LOG" && ok "gobuster complete → gobuster.txt"
  else
    warn "No wordlist found. Install: sudo apt install -y wordlists && gunzip /usr/share/wordlists/rockyou.txt.gz"
  fi
fi

# ─── Phase 3: TLS/Crypto (A02: Cryptographic Failures) ───────────────────────
hdr "PHASE 3 — TLS & Crypto (A02: Cryptographic Failures)"

if check_tool sslscan sslscan; then
  log "Running sslscan..."
  sslscan "${TARGET}" > "${SCAN_DIR}/sslscan.txt" 2>>"$LOG" && ok "sslscan complete → sslscan.txt"
fi

log "Running nmap SSL cipher enumeration..."
if check_tool nmap nmap; then
  nmap --script ssl-enum-ciphers -p 443 "$TARGET" \
    -oN "${SCAN_DIR}/nmap_ssl.txt" 2>>"$LOG" && ok "SSL cipher scan complete → nmap_ssl.txt"
fi

log "Checking HTTP security headers..."
HEADERS_FILE="${SCAN_DIR}/http_headers.txt"
{
  echo "=== HTTP Headers for http://${TARGET} ==="
  curl -sk -I "http://${TARGET}" 2>/dev/null
  echo ""
  echo "=== HTTP Headers for https://${TARGET} ==="
  curl -sk -I "https://${TARGET}" 2>/dev/null
} > "$HEADERS_FILE"

# Parse missing security headers
echo "" >> "$HEADERS_FILE"
echo "=== Missing Security Header Check ===" >> "$HEADERS_FILE"
for HEADER in "Strict-Transport-Security" "X-Frame-Options" "X-Content-Type-Options" \
              "Content-Security-Policy" "Referrer-Policy" "Permissions-Policy"; do
  if ! grep -qi "$HEADER" "$HEADERS_FILE"; then
    echo "[MISSING] $HEADER" >> "$HEADERS_FILE"
    warn "Missing header: $HEADER"
  else
    echo "[PRESENT] $HEADER" >> "$HEADERS_FILE"
  fi
done
ok "Header check complete → http_headers.txt"

# ─── Phase 4: Injection (A03) ─────────────────────────────────────────────────
hdr "PHASE 4 — Injection: SQLi, XSS, CMDi (A03: Injection)"

if check_tool sqlmap sqlmap; then
  log "Running sqlmap on common endpoints..."

  # Collect all URLs found by gobuster and probe them
  SQLI_URLS=()
  if [[ -f "${SCAN_DIR}/gobuster.txt" ]]; then
    while IFS= read -r line; do
      STATUS=$(echo "$line" | grep -oP 'Status: \K\d+' || true)
      PATH_PART=$(echo "$line" | awk '{print $1}')
      if [[ "$STATUS" == "200" || "$STATUS" == "301" || "$STATUS" == "302" ]]; then
        SQLI_URLS+=("http://${TARGET}${PATH_PART}")
      fi
    done < "${SCAN_DIR}/gobuster.txt"
  fi

  # Always probe the root
  SQLI_URLS+=("http://${TARGET}/?id=1" "http://${TARGET}/index.php?id=1")

  for URL in "${SQLI_URLS[@]:0:5}"; do   # Cap at 5 URLs for speed
    log "SQLi probing: $URL"
    sqlmap -u "$URL" \
      --batch \
      --level=2 \
      --risk=1 \
      --output-dir="${SCAN_DIR}/sqlmap" \
      --forms \
      --crawl=2 \
      2>>"$LOG" || true
  done
  ok "sqlmap complete → sqlmap/"
fi

# ─── Phase 5: Misconfig (A05) ─────────────────────────────────────────────────
hdr "PHASE 5 — Security Misconfiguration (A05)"

if check_tool nikto nikto; then
  log "Running nikto full scan (this may take a few minutes)..."
  nikto -h "http://${TARGET}" \
    -output "${SCAN_DIR}/nikto.txt" \
    -Format txt \
    2>>"$LOG" && ok "nikto complete → nikto.txt"
fi

log "Checking dangerous HTTP methods..."
METHODS_FILE="${SCAN_DIR}/http_methods.txt"
for METHOD in PUT DELETE TRACE CONNECT PATCH; do
  RESPONSE=$(curl -sk -o /dev/null -w "%{http_code}" -X "$METHOD" "http://${TARGET}/" 2>/dev/null)
  echo "${METHOD}: HTTP ${RESPONSE}" >> "$METHODS_FILE"
  if [[ "$RESPONSE" != "405" && "$RESPONSE" != "501" && "$RESPONSE" != "400" ]]; then
    warn "Potentially enabled: $METHOD (HTTP $RESPONSE)"
  fi
done
ok "HTTP method check complete → http_methods.txt"

# ─── Phase 6: Outdated Components (A06) ───────────────────────────────────────
hdr "PHASE 6 — Vulnerable & Outdated Components (A06)"

if check_tool nmap nmap; then
  log "Running nmap vuln scripts..."
  nmap --script vuln "$TARGET" \
    -oN "${SCAN_DIR}/nmap_vuln.txt" \
    2>>"$LOG" && ok "nmap vuln scan complete → nmap_vuln.txt"
fi

# ─── Phase 7: Auth Failures (A07) ─────────────────────────────────────────────
hdr "PHASE 7 — Authentication Failures (A07)"

log "Checking for login pages and common default creds..."
LOGIN_PROBE_FILE="${SCAN_DIR}/auth_probe.txt"
for PATH_GUESS in /login /admin /wp-login.php /administrator /auth /signin /user/login; do
  CODE=$(curl -sk -o /dev/null -w "%{http_code}" "http://${TARGET}${PATH_GUESS}" 2>/dev/null)
  echo "${PATH_GUESS}: HTTP ${CODE}" >> "$LOGIN_PROBE_FILE"
  if [[ "$CODE" == "200" || "$CODE" == "302" ]]; then
    warn "Login page found: http://${TARGET}${PATH_GUESS} (HTTP $CODE)"
  fi
done
ok "Login page probe complete → auth_probe.txt"

log "Checking for missing account lockout (basic probe — 5 attempts)..."
LOCKOUT_FILE="${SCAN_DIR}/lockout_probe.txt"
for i in {1..5}; do
  CODE=$(curl -sk -o /dev/null -w "%{http_code}" \
    -X POST "http://${TARGET}/login" \
    -d "username=admin&password=wrongpass${i}" 2>/dev/null)
  echo "Attempt $i: HTTP $CODE" >> "$LOCKOUT_FILE"
done
ok "Lockout probe complete → lockout_probe.txt"

warn "For full brute-force testing (hydra), run manually:"
warn "  hydra -l admin -P /usr/share/wordlists/rockyou.txt ${TARGET} http-post-form '/login:username=^USER^&password=^PASS^:Invalid'"

# ─── Phase 8: SRI Check (A08) ─────────────────────────────────────────────────
hdr "PHASE 8 — Software & Data Integrity (A08)"

log "Checking for external scripts missing Subresource Integrity (SRI)..."
SRI_FILE="${SCAN_DIR}/sri_check.txt"
curl -sk "http://${TARGET}" 2>/dev/null \
  | grep -Ei '<script[^>]+src=' \
  | grep -v 'integrity=' \
  > "$SRI_FILE" || true

COUNT=$(wc -l < "$SRI_FILE")
if [[ "$COUNT" -gt 0 ]]; then
  warn "$COUNT external script(s) found without SRI attribute → sri_check.txt"
else
  ok "No external scripts missing SRI found"
fi

# ─── Phase 9: Logging (A09) ───────────────────────────────────────────────────
hdr "PHASE 9 — Logging & Monitoring (A09) — Assessment Required"

cat << 'EOF' | tee -a "$LOG"

  [MANUAL] This phase cannot be automated from the attacker side.
  Action items:
    1. Trigger a deliberate 401/403 → check your Wazuh dashboard for the alert
    2. Attempt an SQLi probe → verify Wazuh rule 31103/31106 fires
    3. Confirm logs are shipping to your SIEM (Wazuh agent status)
    4. Verify log retention policy meets your policy (e.g., 90 days)
    5. Check that Wazuh active response or TheHive case is auto-created

EOF

# ─── Phase 10: SSRF (A10) ─────────────────────────────────────────────────────
hdr "PHASE 10 — Server-Side Request Forgery (A10)"

log "Probing common SSRF parameter patterns..."
SSRF_FILE="${SCAN_DIR}/ssrf_probe.txt"
SSRF_PARAMS=("url" "redirect" "fetch" "src" "href" "dest" "target" "uri" "path" "proxy")
SSRF_PAYLOADS=("http://127.0.0.1:22" "http://169.254.169.254/latest/meta-data/" "http://192.168.1.1")

for PARAM in "${SSRF_PARAMS[@]}"; do
  for PAYLOAD in "${SSRF_PAYLOADS[@]}"; do
    ENCODED=$(python3 -c "import urllib.parse; print(urllib.parse.quote('${PAYLOAD}'))")
    CODE=$(curl -sk -o /dev/null -w "%{http_code}" \
      "http://${TARGET}/?${PARAM}=${ENCODED}" \
      --max-time 5 2>/dev/null)
    echo "?${PARAM}=${PAYLOAD} → HTTP ${CODE}" >> "$SSRF_FILE"
    if [[ "$CODE" == "200" ]]; then
      warn "Potential SSRF: ?${PARAM}=${PAYLOAD} returned HTTP 200"
    fi
  done
done
ok "SSRF probe complete → ssrf_probe.txt"

# ─── Summary Report ───────────────────────────────────────────────────────────
hdr "SCAN COMPLETE — Summary"

SUMMARY="${SCAN_DIR}/SUMMARY.txt"
{
  echo "========================================================"
  echo " OWASP Top 10 Scan Summary"
  echo " Target  : ${TARGET}"
  echo " Date    : $(date)"
  echo " Output  : ${SCAN_DIR}"
  echo "========================================================"
  echo ""
  echo "Files generated:"
  ls -lh "$SCAN_DIR"
  echo ""
  echo "Key findings (warnings from this run):"
  grep "\[!\]" "$LOG" | sed 's/\x1b\[[0-9;]*m//g' | sort -u
  echo ""
  echo "Next steps:"
  echo "  1. Review nikto.txt and nmap_vuln.txt for CVEs"
  echo "  2. Review sqlmap/ folder for confirmed injection points"
  echo "  3. Check http_headers.txt for missing security headers"
  echo "  4. Cross-reference findings with your Wazuh SIEM alerts"
  echo "  5. Import findings into TheHive as cases"
  echo "========================================================"
} | tee "$SUMMARY"

echo ""
ok "All output saved to: ${SCAN_DIR}"
echo ""