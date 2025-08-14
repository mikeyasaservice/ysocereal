//! Splunk search query output format

use anyhow::Result;
use crate::core::{OutputFormat, DetectionRule};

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
        let mut query = String::new();
        
        // Build search query
        query.push_str("search ");
        
        // Add keyword searches
        let keyword_searches: Vec<String> = rule.logic.keywords
            .iter()
            .map(|k| format!("\"{}*\"", k))
            .collect();
        
        query.push_str(&keyword_searches.join(" OR "));
        
        // Add metadata as comments
        query.push_str(&format!("\n| eval rule_id=\"{}\" ", rule.id));
        query.push_str(&format!("\n| eval severity=\"{:?}\" ", rule.severity));
        query.push_str(&format!("\n| eval description=\"{}\" ", rule.description));
        
        // Add table output
        query.push_str("\n| table _time, host, source, rule_id, severity, _raw");
        
        Ok(query)
    }
}

impl std::fmt::Debug for SplunkOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SplunkOutput").finish()
    }
}