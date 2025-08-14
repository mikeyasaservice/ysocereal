//! Spring4Shell (CVE-2022-22965) detection

use ysocereal::{ObjectType, Pattern, DetectionLogic, Encoder, declare_plugin};
use anyhow::Result;
use std::collections::HashMap;

pub struct Spring4ShellDetector;

impl Spring4ShellDetector {
    pub fn new() -> Self {
        Self
    }
}

impl ObjectType for Spring4ShellDetector {
    fn id(&self) -> &str {
        "Spring4Shell"
    }
    
    fn name(&self) -> &str {
        "Spring4Shell RCE"
    }
    
    fn description(&self) -> &str {
        "Detects Spring4Shell (CVE-2022-22965) exploitation attempts"
    }
    
    fn patterns(&self) -> Vec<Pattern> {
        vec![
            Pattern::new(
                b"class.module.classLoader".to_vec(),
                "Spring4Shell gadget chain"
            ).with_confidence(1.0),
            
            Pattern::new(
                b"class.module.classLoader.URLs".to_vec(),
                "ClassLoader URL manipulation"
            ).with_confidence(1.0),
            
            Pattern::new(
                b"class.module.classLoader.resources.context.parent.pipeline".to_vec(),
                "Tomcat pipeline access"
            ).with_confidence(1.0),
            
            Pattern::new(
                b"class.module.classLoader.DefaultAssertionStatus".to_vec(),
                "ClassLoader property access"
            ).with_confidence(0.95),
            
            Pattern::new(
                b"springframework.web.bind.annotation".to_vec(),
                "Spring Web annotation"
            ).with_confidence(0.7),
        ]
    }
    
    fn keywords(&self) -> Vec<String> {
        vec![
            "getRuntime".to_string(),
            "exec".to_string(),
            "ProcessBuilder".to_string(),
            "classLoader".to_string(),
            "getClass".to_string(),
            "forName".to_string(),
            "newInstance".to_string(),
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
                ("category".to_string(), "rce".to_string()),
                ("platform".to_string(), "java".to_string()),
                ("cve".to_string(), "CVE-2022-22965".to_string()),
                ("framework".to_string(), "spring".to_string()),
            ]),
        })
    }
}

impl std::fmt::Debug for Spring4ShellDetector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Spring4ShellDetector").field("id", &self.id()).finish()
    }
}

declare_plugin!(Spring4ShellDetector);