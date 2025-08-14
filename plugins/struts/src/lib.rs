//! Apache Struts OGNL injection detection

use ysocereal::{ObjectType, Pattern, DetectionLogic, Encoder, declare_plugin};
use anyhow::Result;
use std::collections::HashMap;

pub struct StrutsOGNLDetector;

impl StrutsOGNLDetector {
    pub fn new() -> Self {
        Self
    }
}

impl ObjectType for StrutsOGNLDetector {
    fn id(&self) -> &str {
        "StrutsOGNL"
    }
    
    fn name(&self) -> &str {
        "Apache Struts OGNL Injection"
    }
    
    fn description(&self) -> &str {
        "Detects Apache Struts OGNL expression injection (CVE-2017-5638)"
    }
    
    fn patterns(&self) -> Vec<Pattern> {
        vec![
            Pattern::new(
                b"%{".to_vec(),
                "OGNL expression start"
            ).with_confidence(0.95),
            
            Pattern::new(
                b"${".to_vec(),
                "Expression language marker"
            ).with_confidence(0.8),
            
            Pattern::new(
                b"@java.lang.Runtime@".to_vec(),
                "Runtime class access"
            ).with_confidence(1.0),
            
            Pattern::new(
                b"@java.lang.ProcessBuilder@".to_vec(),
                "ProcessBuilder access"
            ).with_confidence(1.0),
            
            Pattern::new(
                b"#_memberAccess".to_vec(),
                "Member access manipulation"
            ).with_confidence(0.95),
            
            Pattern::new(
                b"allowStaticMethodAccess".to_vec(),
                "Static method access bypass"
            ).with_confidence(0.95),
        ]
    }
    
    fn keywords(&self) -> Vec<String> {
        vec![
            "getRuntime".to_string(),
            "exec".to_string(),
            "ProcessBuilder".to_string(),
            "@java".to_string(),
            "ognl.".to_string(),
            "#context".to_string(),
            "#request".to_string(),
            "multipart/form-data".to_string(),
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
                ("cve".to_string(), "CVE-2017-5638,CVE-2018-11776".to_string()),
                ("attack".to_string(), "rce".to_string()),
            ]),
        })
    }
}

impl std::fmt::Debug for StrutsOGNLDetector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StrutsOGNLDetector")
            .field("id", &self.id())
            .finish()
    }
}

declare_plugin!(StrutsOGNLDetector);