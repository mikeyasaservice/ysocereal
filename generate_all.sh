#!/bin/bash
# Generate ALL Detection Rules - One Command!
# For threat hunters who want everything ready to go

# Use environment variable or default to ./rules
BASE_DIR="${OUTPUT_DIR:-./rules}"

echo "========================================================"
echo "YsoCereal - Complete Detection Pack Generator"
echo "========================================================"
echo ""
echo "Output directory: $BASE_DIR"
echo ""
echo "This will generate detection rules for:"
echo "  * All critical CVEs (Log4Shell, Spring4Shell, etc.)"
echo "  * Web shells and backdoors"
echo "  * Cloud/container attacks"
echo "  * Common ransomware patterns"
echo "  * Supply chain attacks"
echo ""
echo "Output formats: YARA, Snort, Sigma, Splunk, Elastic, Zeek"
echo ""
echo "Generating comprehensive rule set..."

# Create organized output structure
mkdir -p "$BASE_DIR/critical_cves"
mkdir -p "$BASE_DIR/webshells"
mkdir -p "$BASE_DIR/cloud_attacks"
mkdir -p "$BASE_DIR/ransomware"
mkdir -p "$BASE_DIR/supply_chain"

# Critical CVEs
echo "[*] Generating Critical CVE detection rules..."
./target/release/ysocereal -q generate \
    -k '${jndi:,ldap://,rmi://,dns://,class.module.classLoader,System.Diagnostics.Process' \
    -t "JNDIObj,spring,NETViewState,JavaObj" \
    -e "base64,hex,url,gzip_base64" \
    -o "yara,snort,sigma" \
    -d "$BASE_DIR/critical_cves"

# Web Shells
echo "[*] Generating Web Shell detection rules..."
./target/release/ysocereal -q generate \
    -k "cmd.exe,powershell.exe,/bin/bash,/bin/sh,eval,system,exec,passthru,whoami,net user" \
    -t "JavaObj,PHPObj,NETViewState,NETObject,PythonPickle" \
    -e "base64,hex,raw" \
    -o "yara,snort,sigma,splunk" \
    -d "$BASE_DIR/webshells"

# Cloud/Container Attacks
echo "[*] Generating Cloud/Container attack rules..."
./target/release/ysocereal -q generate \
    -k "curl,wget,nc,bash,kubectl,docker,serviceAccount,privileged" \
    -t "yaml,struts" \
    -e "raw,base64" \
    -o "yara,elastic,sigma" \
    -d "$BASE_DIR/cloud_attacks"

# Ransomware Indicators
echo "[*] Generating Ransomware detection rules..."
./target/release/ysocereal -q generate \
    -k "vssadmin,shadowcopy,bcdedit,wbadmin,cipher,fsutil,bitcoin,monero,.onion" \
    -t "JavaObj,NETViewState,PHPObj,PythonPickle" \
    -e "base64,hex,gzip_base64" \
    -o "yara,snort,splunk" \
    -d "$BASE_DIR/ransomware"

# Supply Chain
echo "[*] Generating Supply Chain attack rules..."
./target/release/ysocereal -q generate \
    -k "eval,exec,__import__,os.system,subprocess,Runtime.getRuntime" \
    -t "JavaObj,PythonPickle,yaml,ruby_marshal" \
    -e "base64,raw" \
    -o "yara,sigma,zeek" \
    -d "$BASE_DIR/supply_chain"

echo ""
echo "========================================================"
echo "[+] COMPLETE! Detection rules generated in $BASE_DIR/"
echo "========================================================"
echo ""
echo "Generated rule sets:"
echo "  * $BASE_DIR/critical_cves/   - Log4Shell, Spring4Shell, etc."
echo "  * $BASE_DIR/webshells/       - Web shell detection"
echo "  * $BASE_DIR/cloud_attacks/   - K8s, Docker, CI/CD"
echo "  * $BASE_DIR/ransomware/      - Ransomware indicators"
echo "  * $BASE_DIR/supply_chain/    - Supply chain attacks"
echo ""
echo "Next steps:"
echo "  1. Review rules for your environment"
echo "  2. Import .yar files to YARA scanners"
echo "  3. Import .rules files to Snort/Suricata"
echo "  4. Import .yml files to Sigma/SIEM"
echo "  5. Import .spl files to Splunk"
echo ""
echo "WARNING: Test in non-production first!"