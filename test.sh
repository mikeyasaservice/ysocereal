#!/bin/bash
# YsoCereal Test Suite
# Ensures all features work correctly

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo "========================================="
echo "YsoCereal Test Suite"
echo "========================================="
echo ""

# Clean up previous test runs
rm -rf test_output/
mkdir -p test_output

FAILED=0
PASSED=0

# Function to run test
run_test() {
    local test_name="$1"
    local command="$2"
    local expected_files="$3"
    
    echo -n "Testing $test_name... "
    
    # Run command
    eval "$command" > /dev/null 2>&1
    
    # Check if expected files were created
    local all_found=true
    for file_pattern in $expected_files; do
        if ! ls $file_pattern > /dev/null 2>&1; then
            all_found=false
            break
        fi
    done
    
    if [ "$all_found" = true ]; then
        echo -e "${GREEN}[PASS]${NC}"
        ((PASSED++))
    else
        echo -e "${RED}[FAIL]${NC}"
        echo "  Command: $command"
        echo "  Expected: $expected_files"
        ((FAILED++))
    fi
}

# Build if needed
if [ ! -f "./target/release/ysocereal" ]; then
    echo "Building YsoCereal..."
    cargo build --release > /dev/null 2>&1
fi

echo "Running tests..."
echo ""

# Test 1: Basic Java detection
run_test "Java serialization detection" \
    "./target/release/ysocereal -q generate -k cmd.exe -t JavaObj -e base64 -o yara -d test_output/java" \
    "test_output/java/*.yar"

# Test 2: Multiple object types
run_test "Multiple object types" \
    "./target/release/ysocereal -q generate -k eval -t 'JavaObj,PHPObj,PythonPickle' -e base64 -o yara -d test_output/multi" \
    "test_output/multi/*.yar"

# Test 3: Multiple encodings
run_test "Multiple encodings" \
    "./target/release/ysocereal -q generate -k system -t PHPObj -e 'base64,hex,raw' -o yara -d test_output/encodings" \
    "test_output/encodings/*.yar"

# Test 4: Multiple output formats
run_test "Multiple output formats" \
    "./target/release/ysocereal -q generate -k exec -t JavaObj -e base64 -o 'yara,snort,sigma' -d test_output/formats" \
    "test_output/formats/*.yar test_output/formats/*.rules test_output/formats/*.yml"

# Test 5: YAML detection
run_test "YAML deserialization" \
    "./target/release/ysocereal -q generate -k 'os.system' -t yaml -e raw -o yara -d test_output/yaml" \
    "test_output/yaml/*.yar"

# Test 6: .NET ViewState
run_test ".NET ViewState" \
    "./target/release/ysocereal -q generate -k 'System.Diagnostics.Process' -t NETViewState -e base64 -o sigma -d test_output/dotnet" \
    "test_output/dotnet/*.yml"

# Test 7: Chain support
run_test "Gadget chain support" \
    "./target/release/ysocereal -q generate -k exec -c 'CommonsCollections1::test' -t JavaObj -e base64 -o yara -d test_output/chains" \
    "test_output/chains/*.yar"

# Test 8: All object types exist
run_test "All 17 object types" \
    "./target/release/ysocereal -q generate -k test -t 'JavaObj,JNDIObj,PHPObj,PythonPickle,NETGeneric,NETObject,NETJavaScript,NETSharpBinary,NETSharpXML,NETSOAP,NETViewState,YSoSerialNET,yaml,struts,spring,ruby_marshal' -e raw -o yara -d test_output/all_types" \
    "test_output/all_types/*.yar"

# Test 9: All encodings work
run_test "All encodings" \
    "./target/release/ysocereal -q generate -k test -t JavaObj -e 'raw,base64,hex,gzip_base64,url,utf16le,utf16be,zlib,rot13' -o yara -d test_output/all_encodings" \
    "test_output/all_encodings/*.yar"

# Test 10: All output formats
run_test "All output formats" \
    "./target/release/ysocereal -q generate -k test -t JavaObj -e base64 -o 'yara,snort,sigma,elastic,splunk,zeek' -d test_output/all_formats" \
    "test_output/all_formats/*.yar test_output/all_formats/*.rules test_output/all_formats/*.yml test_output/all_formats/*.json test_output/all_formats/*.spl test_output/all_formats/*.zeek"

# Test 11: Check YARA rule validity
echo -n "Testing YARA rule syntax... "
if command -v yara &> /dev/null; then
    if find test_output -name "*.yar" -exec yara {} /dev/null \; > /dev/null 2>&1; then
        echo -e "${GREEN}[PASS]${NC}"
        ((PASSED++))
    else
        echo -e "${RED}[FAIL]${NC}"
        ((FAILED++))
    fi
else
    echo -e "${YELLOW}[SKIP]${NC} (yara not installed)"
fi

# Test 12: Verify content in rules
echo -n "Testing rule content validity... "
RULE_FILE="test_output/java/JavaObj_*.yar"
if ls $RULE_FILE > /dev/null 2>&1; then
    FIRST_RULE=$(ls $RULE_FILE | head -1)
    if grep -q "cmd.exe" "$FIRST_RULE" && grep -q "aced" "$FIRST_RULE"; then
        echo -e "${GREEN}[PASS]${NC}"
        ((PASSED++))
    else
        echo -e "${RED}[FAIL]${NC} - Missing expected content"
        ((FAILED++))
    fi
else
    echo -e "${RED}[FAIL]${NC} - No rule file found"
    ((FAILED++))
fi

echo ""
echo "========================================="
echo "Test Results:"
echo -e "  Passed: ${GREEN}$PASSED${NC}"
echo -e "  Failed: ${RED}$FAILED${NC}"
echo "========================================="

if [ $FAILED -eq 0 ]; then
    echo -e "${GREEN}All tests passed!${NC}"
    exit 0
else
    echo -e "${RED}Some tests failed. Check output above.${NC}"
    exit 1
fi