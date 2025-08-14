//! PHP object injection detection

use ysocereal::{ObjectType, Pattern, DetectionLogic, Encoder, declare_plugin};
use anyhow::Result;
use std::collections::HashMap;

pub struct PHPObjectDetector;

impl PHPObjectDetector {
    pub fn new() -> Self {
        Self
    }
}

impl ObjectType for PHPObjectDetector {
    fn id(&self) -> &str {
        "PHPObj"
    }
    
    fn name(&self) -> &str {
        "PHP Object Injection"
    }
    
    fn description(&self) -> &str {
        "Detects PHP serialized objects and exploitation patterns"
    }
    
    fn patterns(&self) -> Vec<Pattern> {
        vec![
            Pattern::new(
                b"O:".to_vec(),
                "PHP object serialization"
            ).with_confidence(0.9),
            
            Pattern::new(
                b"a:".to_vec(),
                "PHP array serialization"
            ).with_confidence(0.7),
            
            Pattern::new(
                b"s:".to_vec(),
                "PHP string serialization"
            ).with_confidence(0.6),
            
            Pattern::new(
                b"O:8:\"stdClass\"".to_vec(),
                "PHP stdClass object"
            ).with_confidence(0.95),
            
            Pattern::new(
                b"O:40:\"Illuminate\\Broadcasting\\PendingBroadcast".to_vec(),
                "Laravel RCE gadget"
            ).with_confidence(1.0),
            
            Pattern::new(
                b"O:21:\"JDatabaseDriverMysqli".to_vec(),
                "Joomla RCE gadget"
            ).with_confidence(1.0),
        ]
    }
    
    fn keywords(&self) -> Vec<String> {
        vec![
            "__wakeup".to_string(),
            "__destruct".to_string(),
            "__toString".to_string(),
            "__call".to_string(),
            "unserialize".to_string(),
            "system".to_string(),
            "eval".to_string(),
            "assert".to_string(),
            "passthru".to_string(),
            "shell_exec".to_string(),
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
                ("platform".to_string(), "php".to_string()),
                ("attack".to_string(), "object_injection".to_string()),
            ]),
        })
    }
}

impl std::fmt::Debug for PHPObjectDetector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PHPObjectDetector").field("id", &self.id()).finish()
    }
}

declare_plugin!(PHPObjectDetector);