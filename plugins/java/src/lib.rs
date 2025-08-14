//! Java object deserialization detection

use ysocereal::{ObjectType, Pattern, DetectionLogic, Encoder, declare_plugin};
use anyhow::Result;
use std::collections::HashMap;

pub struct JavaObjectDetector;

impl JavaObjectDetector {
    pub fn new() -> Self {
        Self
    }
}

impl ObjectType for JavaObjectDetector {
    fn id(&self) -> &str {
        "JavaObj"
    }
    
    fn name(&self) -> &str {
        "Java Object Serialization"
    }
    
    fn description(&self) -> &str {
        "Detects Java serialized objects and common gadget chains"
    }
    
    fn patterns(&self) -> Vec<Pattern> {
        vec![
            Pattern::new(
                vec![0xAC, 0xED, 0x00, 0x05],  // Java serialization magic bytes
                "Java serialization stream magic"
            ).with_confidence(1.0),
            
            Pattern::new(
                vec![0xAC, 0xED],  // Short version for partial matches
                "Java serialization header"
            ).with_confidence(0.8),
            
            // Base64 encoded version: rO0
            Pattern::new(
                b"rO0".to_vec(),
                "Base64 encoded Java object"
            ).with_confidence(0.9),
        ]
    }
    
    fn keywords(&self) -> Vec<String> {
        vec![
            // Common gadget chain classes
            "org.apache.commons.collections".to_string(),
            "org.apache.commons.collections4".to_string(),
            "com.sun.org.apache.xalan".to_string(),
            "java.lang.Runtime".to_string(),
            "java.lang.ProcessBuilder".to_string(),
            "javax.management.BadAttributeValueExpException".to_string(),
            
            // Exploitation indicators
            "readObject".to_string(),
            "writeObject".to_string(),
            "InvokerTransformer".to_string(),
            "ChainedTransformer".to_string(),
            "ConstantTransformer".to_string(),
            
            // Common payloads
            "cmd.exe".to_string(),
            "/bin/sh".to_string(),
            "calc.exe".to_string(),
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
                ("platform".to_string(), "java".to_string()),
                ("cve".to_string(), "CVE-2015-4852,CVE-2015-7450".to_string()),
            ]),
        })
    }
}

impl std::fmt::Debug for JavaObjectDetector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JavaObjectDetector")
            .field("id", &self.id())
            .finish()
    }
}

declare_plugin!(JavaObjectDetector);