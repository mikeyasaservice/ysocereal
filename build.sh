#!/bin/bash
# Build script for YsoCereal

set -e

echo "🦀 Building YsoCereal..."

# Build main binary
echo "Building main binary..."
cargo build --release

# Build all plugins
echo "Building plugins..."
for plugin in plugins/*/; do
    if [ -f "$plugin/Cargo.toml" ]; then
        echo "  Building $(basename $plugin)..."
        (cd "$plugin" && cargo build --release 2>/dev/null || true)
    fi
done

# Copy plugin libraries to plugins directory
echo "Installing plugins..."
mkdir -p target/release/plugins
find plugins -name "*.so" -o -name "*.dylib" -o -name "*.dll" | while read lib; do
    cp "$lib" target/release/plugins/ 2>/dev/null || true
done

echo "✅ Build complete!"
echo ""
echo "Run with: ./target/release/ysocereal --help"
echo ""
echo "Examples:"
echo "  ./target/release/ysocereal generate -k cmd.exe -t JavaObj -o yara"
echo "  ./target/release/ysocereal generate -c 'CommonsCollections1' -t JavaObj -o snort"
echo "  ./target/release/ysocereal list all"