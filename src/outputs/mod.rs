//! Output format generators for various detection systems

use anyhow::Result;
use crate::core::{OutputFormat, DetectionRule, Severity};
use std::fmt::Debug;

/// YARA output format generator
pub struct YaraOutput;

impl OutputFormat for YaraOutput {
    fn id(&self) -> &str {
        "yara"
    }
    
    fn name(&self) -> &str {
        "YARA"
    }
    
    fn file_extension(&self) -> &str {
        "yar"
    }
    
    fn generate(&self, rule: &DetectionRule) -> Result<String> {
        let mut output = String::new();
        
        // Rule header
        output.push_str(&format!("rule {} {{\n", sanitize_rule_name(&rule.name)));
        
        // Meta section
        output.push_str("    meta:\n");
        output.push_str(&format!("        description = \"{}\"\n", rule.description));
        output.push_str(&format!("        severity = \"{:?}\"\n", rule.severity));
        output.push_str(&format!("        id = \"{}\"\n", rule.id));
        
        for (key, value) in &rule.metadata {
            output.push_str(&format!("        {} = \"{}\"\n", key, value));
        }
        
        if !rule.references.is_empty() {
            output.push_str(&format!("        references = \"{}\"\n", rule.references.join(", ")));
        }
        
        // Strings section
        output.push_str("    strings:\n");
        
        // Add patterns
        for (i, pattern) in rule.logic.patterns.iter().enumerate() {
            let hex_pattern = hex::encode(&pattern.bytes);
            output.push_str(&format!("        $pattern_{} = {{ {} }}\n", i, hex_pattern));
        }
        
        // Add keywords
        for (i, keyword) in rule.logic.keywords.iter().enumerate() {
            output.push_str(&format!("        $keyword_{} = \"{}\"\n", i, keyword));
        }
        
        // Add encoded patterns
        for (encoding, patterns) in &rule.logic.encoded_patterns {
            for (i, pattern) in patterns.iter().enumerate() {
                let hex_pattern = hex::encode(&pattern.bytes);
                output.push_str(&format!("        $encoded_{}_{} = {{ {} }}\n", encoding, i, hex_pattern));
            }
        }
        
        // Condition section
        output.push_str("    condition:\n");
        output.push_str("        any of ($pattern_*) or\n");
        output.push_str("        any of ($encoded_*) and\n");
        output.push_str("        any of ($keyword_*)\n");
        output.push_str("}\n");
        
        Ok(output)
    }
}

impl Debug for YaraOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YaraOutput").finish()
    }
}

/// Sigma output format generator
pub struct SigmaOutput;

impl OutputFormat for SigmaOutput {
    fn id(&self) -> &str {
        "sigma"
    }
    
    fn name(&self) -> &str {
        "Sigma"
    }
    
    fn file_extension(&self) -> &str {
        "yml"
    }
    
    fn generate(&self, rule: &DetectionRule) -> Result<String> {
        use serde_yaml;
        use serde_json::json;
        
        let sigma_rule = json!({
            "title": rule.name,
            "id": rule.id,
            "status": "experimental",
            "description": rule.description,
            "references": rule.references,
            "tags": rule.tags,
            "logsource": {
                "product": "web",
                "service": "application"
            },
            "detection": {
                "keywords": rule.logic.keywords,
                "condition": "keywords"
            },
            "falsepositives": ["Unknown"],
            "level": match rule.severity {
                Severity::Low => "low",
                Severity::Medium => "medium",
                Severity::High => "high",
                Severity::Critical => "critical",
            }
        });
        
        Ok(serde_yaml::to_string(&sigma_rule)?)
    }
}

impl Debug for SigmaOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigmaOutput").finish()
    }
}

/// Snort output format generator
pub struct SnortOutput;

impl OutputFormat for SnortOutput {
    fn id(&self) -> &str {
        "snort"
    }
    
    fn name(&self) -> &str {
        "Snort"
    }
    
    fn file_extension(&self) -> &str {
        "rules"
    }
    
    fn generate(&self, rule: &DetectionRule) -> Result<String> {
        let sid = generate_sid(&rule.id);
        
        let mut output = format!(
            "alert tcp any any -> any any (msg:\"{}\"; ",
            rule.description
        );
        
        // Add content matches for patterns
        for pattern in &rule.logic.patterns {
            let hex_content = hex::encode(&pattern.bytes);
            output.push_str(&format!("content:\"|{}\"; ", hex_content));
        }
        
        // Add keyword detection
        for keyword in &rule.logic.keywords {
            output.push_str(&format!("content:\"{}\"; nocase; ", keyword));
        }
        
        output.push_str(&format!(
            "classtype:attempted-admin; sid:{}; rev:1;)",
            sid
        ));
        
        Ok(output)
    }
}

impl Debug for SnortOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnortOutput").finish()
    }
}

/// Helper function to sanitize rule names for YARA
fn sanitize_rule_name(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_alphanumeric() || c == '_' { c } else { '_' })
        .collect()
}

/// Generate a unique SID from rule ID
fn generate_sid(rule_id: &str) -> u32 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    
    let mut hasher = DefaultHasher::new();
    rule_id.hash(&mut hasher);
    (hasher.finish() % 900000 + 100000) as u32 // Range: 100000-999999
}

/// Get all built-in output formats
pub fn get_builtin_outputs() -> Vec<Box<dyn OutputFormat>> {
    vec![
        Box::new(YaraOutput),
        Box::new(SigmaOutput),
        Box::new(SnortOutput),
        Box::new(ElasticOutput),
        Box::new(SplunkOutput),
        Box::new(ZeekOutput),
    ]
}

/// Main output generator that coordinates all formats
pub struct OutputGenerator {
    formats: Vec<Box<dyn OutputFormat>>,
}

impl OutputGenerator {
    pub fn new() -> Self {
        Self {
            formats: get_builtin_outputs(),
        }
    }
    
    pub fn add_format(&mut self, format: Box<dyn OutputFormat>) {
        self.formats.push(format);
    }
    
    pub fn generate_all(&self, rule: &DetectionRule) -> Result<Vec<(String, String)>> {
        let mut results = Vec::new();
        
        for format in &self.formats {
            let output = format.generate(rule)?;
            let filename = format!("{}_{}.{}", 
                rule.id, 
                format.id(), 
                format.file_extension()
            );
            results.push((filename, output));
        }
        
        Ok(results)
    }
}

// Elasticsearch output format
pub struct ElasticOutput;

impl OutputFormat for ElasticOutput {
    fn id(&self) -> &str {
        "elastic"
    }
    
    fn name(&self) -> &str {
        "Elasticsearch"
    }
    
    fn file_extension(&self) -> &str {
        "json"
    }
    
    fn generate(&self, rule: &DetectionRule) -> Result<String> {
        use serde_json::json;
        
        let query = json!({
            "query": {
                "bool": {
                    "should": rule.logic.keywords.iter().map(|kw| {
                        json!({
                            "match_phrase": {
                                "message": kw
                            }
                        })
                    }).collect::<Vec<_>>(),
                    "minimum_should_match": 1
                }
            },
            "alert": {
                "name": rule.name,
                "description": rule.description,
                "severity": match rule.severity {
                    Severity::Low => "low",
                    Severity::Medium => "medium",
                    Severity::High => "high",
                    Severity::Critical => "critical",
                },
                "tags": rule.tags,
                "id": rule.id
            }
        });
        
        Ok(serde_json::to_string_pretty(&query)?)
    }
}

impl Debug for ElasticOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElasticOutput").finish()
    }
}

// Splunk output format
pub struct SplunkOutput;

impl OutputFormat for SplunkOutput {
    fn id(&self) -> &str {
        "splunk"
    }
    
    fn name(&self) -> &str {
        "Splunk"
    }
    
    fn file_extension(&self) -> &str {
        "spl"
    }
    
    fn generate(&self, rule: &DetectionRule) -> Result<String> {
        let mut search = String::from("search ");
        
        // Add keyword searches
        let keyword_searches: Vec<String> = rule.logic.keywords
            .iter()
            .map(|kw| format!("\"{}*\"", kw))
            .collect();
        
        search.push_str(&keyword_searches.join(" OR "));
        
        // Add pattern searches if available
        if !rule.logic.patterns.is_empty() {
            search.push_str(" | regex \"");
            for pattern in &rule.logic.patterns {
                let hex_pattern = hex::encode(&pattern.bytes);
                search.push_str(&hex_pattern);
            }
            search.push_str("\"");
        }
        
        // Add metadata as comments
        search.push_str(&format!("\n| eval alert_name=\"{}\" ", rule.name));
        search.push_str(&format!("\n| eval alert_description=\"{}\" ", rule.description));
        search.push_str(&format!("\n| eval alert_severity=\"{:?}\" ", rule.severity));
        
        Ok(search)
    }
}

impl Debug for SplunkOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SplunkOutput").finish()
    }
}

// Zeek output format
pub struct ZeekOutput;

impl OutputFormat for ZeekOutput {
    fn id(&self) -> &str {
        "zeek"
    }
    
    fn name(&self) -> &str {
        "Zeek"
    }
    
    fn file_extension(&self) -> &str {
        "zeek"
    }
    
    fn generate(&self, rule: &DetectionRule) -> Result<String> {
        let mut output = String::new();
        
        // Zeek script header
        output.push_str(&format!("# {} - {}\n", rule.name, rule.description));
        output.push_str(&format!("# ID: {}\n", rule.id));
        output.push_str(&format!("# Severity: {:?}\n\n", rule.severity));
        
        output.push_str("module Deserialization;\n\n");
        output.push_str("export {\n");
        output.push_str("    redef enum Notice::Type += {\n");
        output.push_str("        Serialization_Attack\n");
        output.push_str("    };\n");
        output.push_str("}\n\n");
        
        output.push_str("event http_entity_data(c: connection, is_orig: bool, length: count, data: string) {\n");
        
        // Add pattern matching
        for keyword in &rule.logic.keywords {
            output.push_str(&format!("    if ( \"{}\" in data )\n", keyword));
            output.push_str("        NOTICE([\n");
            output.push_str("            $note=Serialization_Attack,\n");
            output.push_str("            $conn=c,\n");
            output.push_str(&format!("            $msg=fmt(\"Possible deserialization attack detected: {}\"),\n", rule.name));
            output.push_str(&format!("            $identifier=\"{}\"\n", rule.id));
            output.push_str("        ]);\n");
        }
        
        output.push_str("}\n");
        
        Ok(output)
    }
}

impl Debug for ZeekOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZeekOutput").finish()
    }
}

// Add serde_yaml to dependencies
pub use serde_yaml;