//! Gadget chain support for complex exploitation patterns

use anyhow::Result;
use serde::{Deserialize, Serialize};
use crate::core::Pattern;

/// Represents a gadget chain used in deserialization attacks
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GadgetChain {
    /// Chain identifier (e.g., "CommonsCollections1")
    pub id: String,
    
    /// Human-readable name
    pub name: String,
    
    /// Chain components separated by +
    pub components: Vec<String>,
    
    /// Required classes for this chain
    pub required_classes: Vec<String>,
    
    /// Patterns that indicate this chain
    pub patterns: Vec<Pattern>,
}

impl GadgetChain {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            components: Vec::new(),
            required_classes: Vec::new(),
            patterns: Vec::new(),
        }
    }
    
    pub fn add_component(mut self, component: impl Into<String>) -> Self {
        self.components.push(component.into());
        self
    }
    
    pub fn add_required_class(mut self, class: impl Into<String>) -> Self {
        self.required_classes.push(class.into());
        self
    }
    
    pub fn add_pattern(mut self, pattern: Pattern) -> Self {
        self.patterns.push(pattern);
        self
    }
    
    /// Parse chain string like "CommonsCollections1::condition1+condition2"
    pub fn parse(chain_str: &str) -> Result<Self> {
        let parts: Vec<&str> = chain_str.split("::").collect();
        
        let chain_name = parts.get(0)
            .ok_or_else(|| anyhow::anyhow!("Invalid chain format"))?;
        
        let mut chain = Self::new(*chain_name, *chain_name);
        
        if let Some(conditions) = parts.get(1) {
            for condition in conditions.split('+') {
                chain = chain.add_component(condition);
            }
        }
        
        // Add known patterns for common chains
        match *chain_name {
            name if name.starts_with("CommonsCollections") => {
                chain = chain
                    .add_required_class("org.apache.commons.collections.Transformer")
                    .add_required_class("org.apache.commons.collections.functors.InvokerTransformer")
                    .add_pattern(Pattern::new(
                        b"InvokerTransformer".to_vec(),
                        "Commons Collections gadget"
                    ));
            }
            "Spring" => {
                chain = chain
                    .add_required_class("org.springframework.beans.factory.ObjectFactory")
                    .add_pattern(Pattern::new(
                        b"org.springframework".to_vec(),
                        "Spring framework gadget"
                    ));
            }
            "Groovy" => {
                chain = chain
                    .add_required_class("org.codehaus.groovy.runtime.ConvertedClosure")
                    .add_pattern(Pattern::new(
                        b"groovy.lang.Closure".to_vec(),
                        "Groovy gadget"
                    ));
            }
            _ => {}
        }
        
        Ok(chain)
    }
}

/// Collection of known gadget chains
pub struct ChainRegistry {
    chains: Vec<GadgetChain>,
}

impl ChainRegistry {
    pub fn new() -> Self {
        Self {
            chains: Vec::new(),
        }
    }
    
    pub fn with_defaults() -> Self {
        let mut registry = Self::new();
        
        // Add Commons Collections chains
        for i in 1..=7 {
            registry.add_chain(
                GadgetChain::new(
                    format!("CommonsCollections{}", i),
                    format!("Apache Commons Collections {}", i)
                )
                .add_required_class("org.apache.commons.collections.Transformer")
                .add_required_class("org.apache.commons.collections.functors.InvokerTransformer")
            );
        }
        
        // Add other common chains
        registry.add_chain(
            GadgetChain::new("Spring1", "Spring Framework Core")
                .add_required_class("org.springframework.beans.factory.ObjectFactory")
        );
        
        registry.add_chain(
            GadgetChain::new("Groovy1", "Groovy ConvertedClosure")
                .add_required_class("org.codehaus.groovy.runtime.ConvertedClosure")
        );
        
        registry.add_chain(
            GadgetChain::new("JRMPClient", "JRMP Client")
                .add_required_class("sun.rmi.server.UnicastRef")
        );
        
        registry
    }
    
    pub fn add_chain(&mut self, chain: GadgetChain) {
        self.chains.push(chain);
    }
    
    pub fn get_chain(&self, id: &str) -> Option<&GadgetChain> {
        self.chains.iter().find(|c| c.id == id)
    }
    
    pub fn all_chains(&self) -> &[GadgetChain] {
        &self.chains
    }
}