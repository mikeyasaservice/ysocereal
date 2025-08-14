//! YsoCereal - Extensible Deserialization Attack Detection
//! 
//! A high-performance, plugin-based rule generator for detecting
//! deserialization attacks across multiple formats and encodings.

pub mod core;
pub mod plugins;
pub mod encoders;
pub mod outputs;
pub mod builtin_types;
pub mod interactive;

pub use core::{
    DetectionRule,
    ObjectType,
    Encoder,
    OutputFormat,
    RuleEngine,
    Pattern,
};

pub use plugins::PluginManager;
pub use encoders::EncoderChain;
pub use outputs::OutputGenerator;

/// Library version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Result type for YsoCereal operations
pub type Result<T> = anyhow::Result<T>;

/// Initialize the YsoCereal system with default configuration
pub async fn init() -> Result<()> {
    // Initialize plugin system
    plugins::initialize().await?;
    
    Ok(())
}