//! Zeek network security monitor signature format

use anyhow::Result;
use crate::core::{OutputFormat, DetectionRule};

pub struct ZeekOutput;

impl OutputFormat for ZeekOutput {
    fn id(&self) -> &str {
        "zeek"
    }
    
    fn name(&self) -> &str {
        "Zeek"
    }
    
    fn file_extension(&self) -> &str {
        "sig"
    }
    
    fn generate(&self, rule: &DetectionRule) -> Result<String> {
        let mut sig = String::new();
        
        // Signature header
        sig.push_str(&format!("signature {} {{\n", rule.id.replace("-", "_")));
        
        // IP protocol
        sig.push_str("    ip-proto == tcp\n");
        
        // Common web ports
        sig.push_str("    dst-port == 80,443,8080,8443\n");
        
        // Payload patterns
        if !rule.logic.patterns.is_empty() {
            let pattern = &rule.logic.patterns[0];
            let hex_pattern = hex::encode(&pattern.bytes);
            sig.push_str(&format!("    payload /.*{}.*/\n", hex_pattern));
        }
        
        // Event generation
        sig.push_str(&format!("    event \"{}\"\n", rule.description));
        
        // Metadata
        sig.push_str(&format!("    # Severity: {:?}\n", rule.severity));
        if !rule.references.is_empty() {
            sig.push_str(&format!("    # References: {}\n", rule.references.join(", ")));
        }
        
        sig.push_str("}\n");
        
        Ok(sig)
    }
}

impl std::fmt::Debug for ZeekOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZeekOutput").finish()
    }
}