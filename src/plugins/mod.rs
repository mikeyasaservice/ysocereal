//! Plugin system for dynamically loading object type detectors

use anyhow::{Result, Context};
use libloading::{Library, Symbol};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;
use crate::core::ObjectType;
use std::collections::HashMap;
use tracing::{info, warn, debug};

/// Plugin manager handles loading and lifecycle of plugins
pub struct PluginManager {
    plugins: HashMap<String, PluginHandle>,
    plugin_dir: PathBuf,
}

struct PluginHandle {
    library: Library,
    object_type: Box<dyn ObjectType>,
}

impl PluginManager {
    pub fn new(plugin_dir: impl AsRef<Path>) -> Self {
        Self {
            plugins: HashMap::new(),
            plugin_dir: plugin_dir.as_ref().to_path_buf(),
        }
    }
    
    /// Load all plugins from the plugin directory
    pub async fn load_all(&mut self) -> Result<()> {
        if !self.plugin_dir.exists() {
            info!("Plugin directory {:?} does not exist, creating it", self.plugin_dir);
            std::fs::create_dir_all(&self.plugin_dir)?;
            return Ok(());
        }
        
        for entry in WalkDir::new(&self.plugin_dir)
            .max_depth(2)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let path = entry.path();
            
            // Look for .so, .dylib, or .dll files
            if path.is_file() && is_library_file(path) {
                match self.load_plugin(path).await {
                    Ok(id) => info!("Loaded plugin: {}", id),
                    Err(e) => warn!("Failed to load plugin {:?}: {}", path, e),
                }
            }
        }
        
        info!("Loaded {} plugins", self.plugins.len());
        Ok(())
    }
    
    /// Load a single plugin
    async fn load_plugin(&mut self, path: &Path) -> Result<String> {
        debug!("Attempting to load plugin from {:?}", path);
        
        unsafe {
            let library = Library::new(path)
                .with_context(|| format!("Failed to load library from {:?}", path))?;
            
            // Look for the plugin entry point
            let create_fn: Symbol<fn() -> Box<dyn ObjectType>> = library
                .get(b"create_object_type")
                .with_context(|| format!("Plugin {:?} missing create_object_type function", path))?;
            
            let object_type = create_fn();
            let id = object_type.id().to_string();
            
            self.plugins.insert(id.clone(), PluginHandle {
                library,
                object_type,
            });
            
            Ok(id)
        }
    }
    
    /// Get all loaded object types
    pub fn get_object_types(&self) -> Vec<&Box<dyn ObjectType>> {
        self.plugins.values().map(|h| &h.object_type).collect()
    }
    
    /// Get a specific object type by ID
    pub fn get_object_type(&self, id: &str) -> Option<&Box<dyn ObjectType>> {
        self.plugins.get(id).map(|h| &h.object_type)
    }
}

fn is_library_file(path: &Path) -> bool {
    match path.extension().and_then(|s| s.to_str()) {
        Some("so") | Some("dylib") | Some("dll") => true,
        _ => false,
    }
}

/// Initialize the plugin system
pub async fn initialize() -> Result<()> {
    // This will be called from lib.rs init()
    Ok(())
}

/// Macro to help create plugins
#[macro_export]
macro_rules! declare_plugin {
    ($type:ty) => {
        #[no_mangle]
        pub extern "C" fn create_object_type() -> Box<dyn $crate::core::ObjectType> {
            Box::new(<$type>::new())
        }
    };
}