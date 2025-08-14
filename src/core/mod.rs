//! Core traits and types for YsoCereal

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Debug;

/// Represents a detection pattern for a specific object type
pub trait ObjectType: Send + Sync + Debug {
    /// Unique identifier for this object type
    fn id(&self) -> &str;
    
    /// Human-readable name
    fn name(&self) -> &str;
    
    /// Description of what this detects
    fn description(&self) -> &str;
    
    /// Raw byte patterns that identify this object type
    fn patterns(&self) -> Vec<Pattern>;
    
    /// Keywords commonly associated with exploitation
    fn keywords(&self) -> Vec<String> {
        vec![]
    }
    
    /// Generate detection logic for this object type
    fn generate_detection(&self, keywords: &[String], encoders: &[Box<dyn Encoder>]) -> Result<DetectionLogic>;
}

/// Represents an encoding method
pub trait Encoder: Send + Sync + Debug {
    /// Unique identifier
    fn id(&self) -> &str;
    
    /// Human-readable name
    fn name(&self) -> &str;
    
    /// Encode a byte sequence
    fn encode(&self, data: &[u8]) -> Result<Vec<u8>>;
    
    /// Can this encoder be chained with others?
    fn chainable(&self) -> bool {
        true
    }
}

/// Represents an output format for rules
pub trait OutputFormat: Send + Sync + Debug {
    /// Format identifier (e.g., "yara", "sigma", "snort")
    fn id(&self) -> &str;
    
    /// Human-readable name
    fn name(&self) -> &str;
    
    /// Generate a rule in this format
    fn generate(&self, rule: &DetectionRule) -> Result<String>;
    
    /// File extension for this format
    fn file_extension(&self) -> &str;
}

/// A pattern that can be matched
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pattern {
    /// Raw bytes to match
    pub bytes: Vec<u8>,
    
    /// Optional regex pattern
    pub regex: Option<String>,
    
    /// Pattern description
    pub description: String,
    
    /// Confidence level (0.0 - 1.0)
    pub confidence: f32,
}

impl Pattern {
    pub fn new(bytes: Vec<u8>, description: impl Into<String>) -> Self {
        Self {
            bytes,
            regex: None,
            description: description.into(),
            confidence: 1.0,
        }
    }
    
    pub fn with_regex(mut self, regex: impl Into<String>) -> Self {
        self.regex = Some(regex.into());
        self
    }
    
    pub fn with_confidence(mut self, confidence: f32) -> Self {
        self.confidence = confidence.clamp(0.0, 1.0);
        self
    }
}

/// Detection logic combining patterns and keywords
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionLogic {
    pub patterns: Vec<Pattern>,
    pub keywords: Vec<String>,
    pub encoded_patterns: HashMap<String, Vec<Pattern>>,
    pub metadata: HashMap<String, String>,
}

/// A complete detection rule
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionRule {
    /// Unique rule identifier
    pub id: String,
    
    /// Rule name
    pub name: String,
    
    /// Rule description
    pub description: String,
    
    /// Severity level
    pub severity: Severity,
    
    /// Detection logic
    pub logic: DetectionLogic,
    
    /// Tags for categorization
    pub tags: Vec<String>,
    
    /// References (CVEs, URLs, etc.)
    pub references: Vec<String>,
    
    /// Metadata
    pub metadata: HashMap<String, String>,
}

/// Severity levels for rules
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// Main rule generation engine
pub struct RuleEngine {
    object_types: Vec<Box<dyn ObjectType>>,
    encoders: Vec<Box<dyn Encoder>>,
    output_formats: Vec<Box<dyn OutputFormat>>,
}

impl RuleEngine {
    pub fn new() -> Self {
        Self {
            object_types: Vec::new(),
            encoders: Vec::new(),
            output_formats: Vec::new(),
        }
    }
    
    pub fn register_object_type(&mut self, obj_type: Box<dyn ObjectType>) {
        self.object_types.push(obj_type);
    }
    
    pub fn register_encoder(&mut self, encoder: Box<dyn Encoder>) {
        self.encoders.push(encoder);
    }
    
    pub fn register_output_format(&mut self, format: Box<dyn OutputFormat>) {
        self.output_formats.push(format);
    }
    
    /// Generate rules for given parameters
    pub async fn generate_rules(
        &self,
        keywords: &[String],
        object_type_ids: &[String],
        encoder_ids: &[String],
        output_format_ids: &[String],
    ) -> Result<Vec<(String, String)>> {
        use rayon::prelude::*;
        
        let selected_types: Vec<_> = self.object_types
            .iter()
            .filter(|t| object_type_ids.contains(&t.id().to_string()))
            .collect();
            
        let selected_encoders: Vec<_> = self.encoders
            .iter()
            .filter(|e| encoder_ids.contains(&e.id().to_string()))
            .collect();
            
        let selected_formats: Vec<_> = self.output_formats
            .iter()
            .filter(|f| output_format_ids.contains(&f.id().to_string()))
            .collect();
        
        // Generate rules in parallel
        let rules: Vec<DetectionRule> = selected_types
            .par_iter()
            .map(|obj_type| {
                let logic = obj_type.generate_detection(keywords, &self.encoders)?;
                Ok(DetectionRule {
                    id: format!("{}_{}", obj_type.id(), uuid::Uuid::new_v4()),
                    name: format!("{} Detection", obj_type.name()),
                    description: obj_type.description().to_string(),
                    severity: Severity::High,
                    logic,
                    tags: vec!["deserialization".to_string(), obj_type.id().to_string()],
                    references: vec![],
                    metadata: HashMap::new(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        
        // Generate output in all requested formats
        let mut outputs = Vec::new();
        for rule in &rules {
            for format in &selected_formats {
                let output = format.generate(rule)?;
                let filename = format!("{}_{}.{}", 
                    rule.id, 
                    format.id(), 
                    format.file_extension()
                );
                outputs.push((filename, output));
            }
        }
        
        Ok(outputs)
    }
}

// Re-export uuid for rule ID generation
pub use uuid;

// Chain support
pub mod chains;
pub use chains::{GadgetChain, ChainRegistry};