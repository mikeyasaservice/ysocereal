//! Raw encoding (no encoding, passthrough)

use anyhow::Result;
use crate::core::Encoder;

/// Raw encoder - passes data through unchanged
pub struct RawEncoder;

impl Encoder for RawEncoder {
    fn id(&self) -> &str {
        "raw"
    }
    
    fn name(&self) -> &str {
        "Raw (No Encoding)"
    }
    
    fn encode(&self, data: &[u8]) -> Result<Vec<u8>> {
        Ok(data.to_vec())
    }
}

impl std::fmt::Debug for RawEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawEncoder").finish()
    }
}