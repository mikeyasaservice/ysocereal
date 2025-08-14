# YsoCereal 🦀

**Modern, Extensible Deserialization Attack Detection in Rust**

YsoCereal is a high-performance, plugin-based rule generator for detecting deserialization attacks. Built as the spiritual successor to HeySerial, it leverages Rust's safety and performance with automatic parallelization via Tokio and Rayon.

## 🚀 Features

- **Plugin Architecture**: Each object type is a separate plugin for easy extension
- **Parallel by Default**: Automatic parallelization with Tokio + Rayon
- **Type Safety**: Rust's type system prevents entire classes of bugs
- **Hot Reloading**: Plugins can be reloaded without restarting
- **Multiple Formats**: YARA, Sigma, Snort, and more
- **Composable Encoders**: Chain encodings like `base64 -> gzip -> base64`
- **Zero-Copy Performance**: Optimized for speed and memory efficiency

## 📦 Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/heyserial.git
cd heyserial/ysocereal

# Build with optimizations
cargo build --release

# Install globally (optional)
cargo install --path .
```

## 🎯 Quick Start

```bash
# Generate YARA rules for YAML deserialization attacks
ysocereal generate -k "os.system,eval" -t yaml -f yara

# Generate Sigma rules for Spring4Shell with multiple encodings
ysocereal generate -k "class.module.classLoader" -t spring -e base64,hex,gzip_base64 -f sigma

# List all available components
ysocereal list all

# Generate rules for multiple attack types
ysocereal generate -k "cmd.exe,powershell" -t yaml,struts,spring -f yara,snort,sigma
```

## 🔧 Usage

### Basic Command Structure

```bash
ysocereal generate [OPTIONS]
```

### Options

- `-k, --keywords <KEYWORDS>`: Keywords to detect (comma-separated)
- `-t, --types <TYPES>`: Object types to detect (comma-separated)
- `-e, --encodings <ENCODINGS>`: Encodings to apply (default: base64,raw)
- `-f, --formats <FORMATS>`: Output formats (default: yara)
- `-d, --output-dir <DIR>`: Output directory (default: ./rules)
- `-s, --severity <LEVEL>`: Rule severity (low/medium/high/critical)
- `-j, --workers <N>`: Number of parallel workers
- `-v, --verbose`: Enable verbose output

### Examples

#### Detect YAML Deserialization
```bash
ysocereal generate \
  -k "subprocess.Popen,os.system,eval,exec" \
  -t yaml \
  -e base64,gzip_base64,hex \
  -f yara,sigma,snort \
  -d ./yaml-rules
```

#### Hunt for Apache Struts OGNL
```bash
ysocereal generate \
  -k "@java.lang.Runtime@getRuntime" \
  -t struts \
  -e url,base64 \
  -f yara \
  --severity critical
```

#### Comprehensive Enterprise Scan
```bash
ysocereal generate \
  -k "cmd.exe,powershell.exe,/bin/sh,/bin/bash,calc.exe" \
  -t yaml,struts,spring,ruby_marshal,activemq,fastjson \
  -e base64,hex,gzip_base64,url \
  -f yara,sigma,splunk \
  -j 16 \
  -d ./enterprise-rules
```

## 🔌 Plugin Development

Create custom object type detectors:

```rust
// plugins/custom/src/lib.rs
use ysocereal_core::{ObjectType, Pattern, declare_plugin};

pub struct CustomDetector;

impl ObjectType for CustomDetector {
    fn id(&self) -> &str { "custom" }
    fn name(&self) -> &str { "Custom Deserialization" }
    
    fn patterns(&self) -> Vec<Pattern> {
        vec![
            Pattern::new(b"MAGIC".to_vec(), "Magic bytes"),
        ]
    }
}

declare_plugin!(CustomDetector);
```

Build and install:
```bash
cd plugins/custom
cargo build --release
cp target/release/libcustom.so ../../plugins/
```

## 📊 Performance

YsoCereal leverages Rust's zero-cost abstractions and automatic parallelization:

- **10-100x faster** than Python implementation
- **Memory safe** with no garbage collection pauses
- **Parallel rule generation** across all CPU cores
- **Async I/O** for file operations

## 🏗️ Architecture

```
ysocereal/
├── src/
│   ├── core/          # Core traits and engine
│   ├── plugins/       # Plugin loader system
│   ├── encoders/      # Encoding implementations
│   ├── outputs/       # Output format generators
│   └── main.rs        # CLI entry point
├── plugins/           # Individual detector plugins
│   ├── yaml/
│   ├── struts/
│   └── spring/
└── Cargo.toml         # Workspace configuration
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Add your plugin/encoder/output format
4. Write tests
5. Submit a pull request

## 📝 License

Apache 2.0 - Maintaining compatibility with original HeySerial

## 🙏 Credits

- Original HeySerial by Alyssa Rahman (@ramen0x3f)
- Built with Rust and love for the security community

## 🚧 Roadmap

- [ ] Interactive TUI mode
- [ ] WASM compilation for browser use
- [ ] gRPC API for microservices
- [ ] Machine learning-based pattern discovery
- [ ] Integration with MISP/STIX/TAXII

---

**Ready to hunt deserialization attacks at scale? Get started with YsoCereal today!** 🚀