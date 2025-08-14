//! Ruby Marshal serialization detection

use ysocereal::{ObjectType, Pattern, DetectionLogic, Encoder, declare_plugin};
use anyhow::Result;
use std::collections::HashMap;

pub struct RubyMarshalDetector;

impl RubyMarshalDetector {
    pub fn new() -> Self {
        Self
    }
}

impl ObjectType for RubyMarshalDetector {
    fn id(&self) -> &str {
        "RubyMarshal"
    }
    
    fn name(&self) -> &str {
        "Ruby Marshal Serialization"
    }
    
    fn description(&self) -> &str {
        "Detects Ruby Marshal.dump/load exploitation"
    }
    
    fn patterns(&self) -> Vec<Pattern> {
        vec![
            Pattern::new(
                vec![0x04, 0x08],  // Ruby Marshal version 4.8
                "Ruby Marshal header"
            ).with_confidence(1.0),
            
            Pattern::new(
                b"\x04\x08o".to_vec(),  // Object marker
                "Ruby Marshal object"
            ).with_confidence(0.95),
            
            Pattern::new(
                b"\x04\x08I".to_vec(),  // Instance variable
                "Ruby Marshal instance"
            ).with_confidence(0.9),
            
            Pattern::new(
                b":Marshal".to_vec(),
                "Marshal module reference"
            ).with_confidence(0.8),
            
            Pattern::new(
                b"Kernel\x06".to_vec(),
                "Kernel module"
            ).with_confidence(0.95),
        ]
    }
    
    fn keywords(&self) -> Vec<String> {
        vec![
            "eval".to_string(),
            "system".to_string(),
            "exec".to_string(),
            "spawn".to_string(),
            "IO.popen".to_string(),
            "backticks".to_string(),
            "Kernel.exec".to_string(),
            "Marshal.load".to_string(),
            "Marshal.dump".to_string(),
        ]
    }
    
    fn generate_detection(&self, keywords: &[String], encoders: &[Box<dyn Encoder>]) -> Result<DetectionLogic> {
        let mut encoded_patterns = HashMap::new();
        
        for encoder in encoders {
            let mut encoder_patterns = Vec::new();
            for pattern in self.patterns() {
                let encoded = encoder.encode(&pattern.bytes)?;
                encoder_patterns.push(Pattern::new(
                    encoded,
                    format!("{} ({})", pattern.description, encoder.name())
                ).with_confidence(pattern.confidence * 0.9));
            }
            encoded_patterns.insert(encoder.id().to_string(), encoder_patterns);
        }
        
        let mut all_keywords = self.keywords();
        all_keywords.extend(keywords.iter().cloned());
        
        Ok(DetectionLogic {
            patterns: self.patterns(),
            keywords: all_keywords,
            encoded_patterns,
            metadata: HashMap::from([
                ("category".to_string(), "deserialization".to_string()),
                ("platform".to_string(), "ruby".to_string()),
                ("attack".to_string(), "marshal_rce".to_string()),
            ]),
        })
    }
}

impl std::fmt::Debug for RubyMarshalDetector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RubyMarshalDetector").field("id", &self.id()).finish()
    }
}

declare_plugin!(RubyMarshalDetector);