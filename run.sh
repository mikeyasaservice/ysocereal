#!/bin/bash

# Colors for better UX
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m' # No Color

echo ""
echo -e "${BOLD}YsoCereal - Deserialization Attack Detection${NC}"
echo ""

# Check if binary exists
if [ ! -f "./target/release/ysocereal" ]; then
    echo -e "${YELLOW}First time setup detected. Building YsoCereal...${NC}"
    cargo build --release
    if [ $? -ne 0 ]; then
        echo -e "${RED}Error: Failed to build. Please ensure Rust is installed.${NC}"
        echo "Install Rust: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
        exit 1
    fi
    echo -e "${GREEN}[+] Build complete${NC}"
    echo ""
fi

echo -e "${BOLD}How would you like to use YsoCereal?${NC}"
echo ""
echo -e "${GREEN}1)${NC} ${BOLD}Interactive Mode${NC} (Recommended for beginners)"
echo "   Step-by-step guide to build specific detection rules"
echo "   Perfect if you know what you're looking for"
echo ""
echo -e "${BLUE}2)${NC} ${BOLD}Generate Everything${NC} (Quick & comprehensive)"
echo "   Creates ALL detection rules in one shot"
echo "   Perfect for immediate deployment"
echo ""
echo -e "${CYAN}3)${NC} ${BOLD}Show Examples${NC}"
echo "   See command examples for manual use"
echo ""
echo -e "${YELLOW}4)${NC} ${BOLD}Exit${NC}"
echo ""

read -p "Enter your choice [1-4]: " choice

case $choice in
    1)
        echo ""
        echo -e "${GREEN}Launching Interactive Mode...${NC}"
        echo "Follow the prompts to build your custom detection rules."
        echo ""
        sleep 1
        ./target/release/ysocereal interactive
        ;;
        
    2)
        echo ""
        echo -e "${BLUE}Generating Complete Detection Pack...${NC}"
        echo ""
        echo "This will create detection rules for:"
        echo "  * All critical CVEs"
        echo "  * Web shells and backdoors"
        echo "  * Cloud/container attacks"
        echo "  * Ransomware patterns"
        echo "  * Supply chain attacks"
        echo ""
        
        # Ask for custom output path
        echo -e "${YELLOW}Output Directory${NC} (press Enter for default: ./rules/)"
        read -p "Path: " output_path
        
        if [ -z "$output_path" ]; then
            output_path="./rules"
        fi
        
        # Create directory if it doesn't exist
        mkdir -p "$output_path"
        
        echo ""
        echo "Rules will be saved to: $output_path"
        read -p "Continue? [Y/n]: " confirm
        
        if [[ $confirm != "n" && $confirm != "N" ]]; then
            echo ""
            OUTPUT_DIR="$output_path" ./generate_all.sh
        else
            echo "Cancelled."
        fi
        ;;
        
    3)
        echo ""
        echo -e "${CYAN}${BOLD}Example Commands:${NC}"
        echo ""
        echo "# Detect Log4Shell (CVE-2021-44228):"
        echo -e "${GREEN}./target/release/ysocereal generate -k '\${jndi:,ldap://,rmi://' -t JNDIObj -e base64 -o yara${NC}"
        echo ""
        echo "# Detect Web Shells:"
        echo -e "${GREEN}./target/release/ysocereal generate -k 'cmd.exe,powershell.exe' -t 'JavaObj,PHPObj' -e base64,hex -o snort${NC}"
        echo ""
        echo "# Detect YAML attacks (Kubernetes):"
        echo -e "${GREEN}./target/release/ysocereal generate -k 'curl,wget,bash' -t yaml -e raw,base64 -o sigma${NC}"
        echo ""
        echo "# List all available components:"
        echo -e "${GREEN}./target/release/ysocereal list all${NC}"
        echo ""
        echo "# Get help:"
        echo -e "${GREEN}./target/release/ysocereal --help${NC}"
        echo ""
        echo -e "${YELLOW}Press Enter to return to menu...${NC}"
        read
        exec "$0"
        ;;
        
    4)
        echo ""
        echo -e "${YELLOW}Happy hunting!${NC}"
        exit 0
        ;;
        
    *)
        echo ""
        echo -e "${RED}Invalid choice. Please run ./run.sh again.${NC}"
        exit 1
        ;;
esac

echo ""
echo -e "${GREEN}------------------------------------------------------------${NC}"
echo ""

# Post-generation help
if [[ $choice == "1" || $choice == "2" ]]; then
    echo -e "${YELLOW}What's Next?${NC}"
    echo ""
    echo -e "1. ${BOLD}Review the generated rules${NC} in the ./rules/ directory"
    echo ""
    echo -e "2. ${BOLD}Deploy to your security tools:${NC}"
    echo "   * YARA:           Copy *.yar files to your YARA rules directory"
    echo "   * Snort/Suricata: Copy *.rules files to /etc/snort/rules/"
    echo "   * Splunk:         Import *.spl files as saved searches"
    echo "   * Elastic:        Import *.json files as detection rules"
    echo "   * Sigma:          Convert *.yml files for your SIEM"
    echo ""
    echo -e "3. ${BOLD}Test first!${NC} Always validate rules in a test environment"
    echo ""
    echo -e "${GREEN}Need to generate more rules? Just run: ${BOLD}./run.sh${NC}"
fi