//! YAML deserialization detection plugin

use ysocereal::{
    ObjectType, Pattern, DetectionLogic, Encoder,
    declare_plugin,
};
use anyhow::Result;
use std::collections::HashMap;

/// YAML deserialization detector
pub struct YamlDetector;

impl YamlDetector {
    pub fn new() -> Self {
        Self
    }
}

impl ObjectType for YamlDetector {
    fn id(&self) -> &str {
        "yaml"
    }
    
    fn name(&self) -> &str {
        "YAML Deserialization"
    }
    
    fn description(&self) -> &str {
        "Detects YAML deserialization attacks including PyYAML, SnakeYAML, and Ruby YAML"
    }
    
    fn patterns(&self) -> Vec<Pattern> {
        vec![
            Pattern::new(
                b"!!python/".to_vec(),
                "PyYAML code execution tag"
            ).with_confidence(0.95),
            
            Pattern::new(
                b"!!python/object".to_vec(),
                "PyYAML object instantiation"
            ).with_confidence(1.0),
            
            Pattern::new(
                b"!!javax.script".to_vec(),
                "SnakeYAML ScriptEngineManager exploitation"
            ).with_confidence(0.95),
            
            Pattern::new(
                b"!ruby/".to_vec(),
                "Ruby YAML deserialization"
            ).with_confidence(0.9),
            
            Pattern::new(
                b"tag:yaml.org,2002:python/".to_vec(),
                "Full PyYAML tag format"
            ).with_confidence(0.95),
            
            Pattern::new(
                b"!!com.sun.rowset.JdbcRowSetImpl".to_vec(),
                "SnakeYAML JNDI injection"
            ).with_confidence(1.0),
        ]
    }
    
    fn keywords(&self) -> Vec<String> {
        vec![
            "os.system".to_string(),
            "subprocess".to_string(),
            "eval".to_string(),
            "exec".to_string(),
            "ScriptEngineManager".to_string(),
            "__import__".to_string(),
            "apply".to_string(),
            "getRuntime".to_string(),
            "ProcessBuilder".to_string(),
        ]
    }
    
    fn generate_detection(&self, keywords: &[String], encoders: &[Box<dyn Encoder>]) -> Result<DetectionLogic> {
        let mut encoded_patterns = HashMap::new();
        
        // Encode each pattern with each encoder
        for encoder in encoders {
            let mut encoder_patterns = Vec::new();
            
            for pattern in self.patterns() {
                let encoded = encoder.encode(&pattern.bytes)?;
                encoder_patterns.push(Pattern::new(
                    encoded,
                    format!("{} ({})", pattern.description, encoder.name())
                ).with_confidence(pattern.confidence * 0.9)); // Slightly lower confidence for encoded
            }
            
            encoded_patterns.insert(encoder.id().to_string(), encoder_patterns);
        }
        
        // Combine user keywords with default keywords
        let mut all_keywords = self.keywords();
        all_keywords.extend(keywords.iter().cloned());
        
        Ok(DetectionLogic {
            patterns: self.patterns(),
            keywords: all_keywords,
            encoded_patterns,
            metadata: HashMap::from([
                ("category".to_string(), "deserialization".to_string()),
                ("platform".to_string(), "cross-platform".to_string()),
                ("cve".to_string(), "CVE-2020-14343,CVE-2017-18640".to_string()),
            ]),
        })
    }
}

impl std::fmt::Debug for YamlDetector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YamlDetector")
            .field("id", &self.id())
            .field("name", &self.name())
            .finish()
    }
}

// Export the plugin
declare_plugin!(YamlDetector);