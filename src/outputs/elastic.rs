//! Elasticsearch query DSL output format

use anyhow::Result;
use crate::core::{OutputFormat, DetectionRule};
use serde_json::json;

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
        let query = json!({
            "query": {
                "bool": {
                    "should": rule.logic.keywords.iter().map(|k| {
                        json!({
                            "match_phrase": {
                                "message": k
                            }
                        })
                    }).collect::<Vec<_>>(),
                    "minimum_should_match": 1
                }
            },
            "_meta": {
                "rule_id": rule.id,
                "name": rule.name,
                "description": rule.description,
                "severity": format!("{:?}", rule.severity),
                "tags": rule.tags
            }
        });
        
        Ok(serde_json::to_string_pretty(&query)?)
    }
}

impl std::fmt::Debug for ElasticOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElasticOutput").finish()
    }
}