//! Python Pickle deserialization detection

use ysocereal::{ObjectType, Pattern, DetectionLogic, Encoder, declare_plugin};
use anyhow::Result;
use std::collections::HashMap;

pub struct PythonPickleDetector;

impl PythonPickleDetector {
    pub fn new() -> Self {
        Self
    }
}

impl ObjectType for PythonPickleDetector {
    fn id(&self) -> &str {
        "PythonPickle"
    }
    
    fn name(&self) -> &str {
        "Python Pickle Deserialization"
    }
    
    fn description(&self) -> &str {
        "Detects Python pickle exploitation patterns"
    }
    
    fn patterns(&self) -> Vec<Pattern> {
        vec![
            Pattern::new(
                vec![0x80, 0x02],  // Protocol 2
                "Pickle protocol 2"
            ).with_confidence(0.95),
            
            Pattern::new(
                vec![0x80, 0x03],  // Protocol 3
                "Pickle protocol 3"
            ).with_confidence(0.95),
            
            Pattern::new(
                vec![0x80, 0x04],  // Protocol 4
                "Pickle protocol 4"
            ).with_confidence(0.95),
            
            Pattern::new(
                vec![0x80, 0x05],  // Protocol 5
                "Pickle protocol 5"
            ).with_confidence(0.95),
            
            // Base64 encoded versions
            Pattern::new(
                b"gASV".to_vec(),  // Protocol 4 base64
                "Base64 pickle protocol 4"
            ).with_confidence(0.9),
            
            Pattern::new(
                b"gAJ".to_vec(),   // Protocol 2 base64
                "Base64 pickle protocol 2"
            ).with_confidence(0.9),
            
            // Dangerous opcodes
            Pattern::new(
                b"cos\nsystem\n".to_vec(),
                "os.system import"
            ).with_confidence(1.0),
            
            Pattern::new(
                b"csubprocess\n".to_vec(),
                "subprocess module"
            ).with_confidence(0.95),
            
            Pattern::new(
                b"R".to_vec(),  // REDUCE opcode
                "Pickle REDUCE opcode"
            ).with_confidence(0.5),
        ]
    }
    
    fn keywords(&self) -> Vec<String> {
        vec![
            "os.system".to_string(),
            "subprocess.Popen".to_string(),
            "eval".to_string(),
            "exec".to_string(),
            "__import__".to_string(),
            "builtins".to_string(),
            "getattr".to_string(),
            "pickle.loads".to_string(),
            "cPickle.loads".to_string(),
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
                ("platform".to_string(), "python".to_string()),
                ("attack".to_string(), "pickle_rce".to_string()),
            ]),
        })
    }
}

impl std::fmt::Debug for PythonPickleDetector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PythonPickleDetector").field("id", &self.id()).finish()
    }
}

declare_plugin!(PythonPickleDetector);