//! JNDI injection detection (Log4Shell and others)

use ysocereal::{ObjectType, Pattern, DetectionLogic, Encoder, declare_plugin};
use anyhow::Result;
use std::collections::HashMap;

pub struct JNDIDetector;

impl JNDIDetector {
    pub fn new() -> Self {
        Self
    }
}

impl ObjectType for JNDIDetector {
    fn id(&self) -> &str {
        "JNDIObj"
    }
    
    fn name(&self) -> &str {
        "JNDI Injection"
    }
    
    fn description(&self) -> &str {
        "Detects JNDI injection patterns including Log4Shell (CVE-2021-44228)"
    }
    
    fn patterns(&self) -> Vec<Pattern> {
        vec![
            Pattern::new(
                b"${jndi:".to_vec(),
                "JNDI lookup expression"
            ).with_confidence(1.0),
            
            Pattern::new(
                b"${jndi:ldap://".to_vec(),
                "JNDI LDAP URL"
            ).with_confidence(1.0),
            
            Pattern::new(
                b"${jndi:rmi://".to_vec(),
                "JNDI RMI URL"
            ).with_confidence(1.0),
            
            Pattern::new(
                b"${jndi:dns://".to_vec(),
                "JNDI DNS URL"
            ).with_confidence(1.0),
            
            Pattern::new(
                b"${jndi:iiop://".to_vec(),
                "JNDI IIOP URL"
            ).with_confidence(1.0),
            
            // Obfuscation patterns
            Pattern::new(
                b"${${::-j}${::-n}${::-d}${::-i}:".to_vec(),
                "Obfuscated JNDI"
            ).with_confidence(0.95),
            
            Pattern::new(
                b"${${lower:j}ndi:".to_vec(),
                "Case manipulation bypass"
            ).with_confidence(0.95),
            
            Pattern::new(
                b"${${env:ENV_NAME:-j}ndi:".to_vec(),
                "Environment variable bypass"
            ).with_confidence(0.95),
        ]
    }
    
    fn keywords(&self) -> Vec<String> {
        vec![
            "jndi".to_string(),
            "ldap://".to_string(),
            "rmi://".to_string(),
            "dns://".to_string(),
            "iiop://".to_string(),
            "log4j".to_string(),
            "lookup".to_string(),
            "${".to_string(),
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
                ("category".to_string(), "injection".to_string()),
                ("platform".to_string(), "java".to_string()),
                ("cve".to_string(), "CVE-2021-44228,CVE-2021-45046".to_string()),
                ("attack".to_string(), "log4shell".to_string()),
            ]),
        })
    }
}

impl std::fmt::Debug for JNDIDetector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JNDIDetector").field("id", &self.id()).finish()
    }
}

declare_plugin!(JNDIDetector);