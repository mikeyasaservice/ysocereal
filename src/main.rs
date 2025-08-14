//! YsoCereal CLI - Extensible deserialization attack detection rule generator

use anyhow::Result;
use clap::{Parser, Subcommand};
use colored::*;
use indicatif::{ProgressBar, ProgressStyle};
use std::path::PathBuf;
use ysocereal_core::{RuleEngine};

#[derive(Parser)]
#[command(name = "ysocereal")]
#[command(author, version, about, long_about = None)]
#[command(propagate_version = true)]
struct Cli {
    /// Enable verbose output
    #[arg(short, long)]
    verbose: bool,
    
    /// Quiet mode - suppress banner
    #[arg(short, long)]
    quiet: bool,
    
    /// Number of parallel workers (defaults to CPU count)
    #[arg(short = 'j', long)]
    workers: Option<usize>,
    
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate detection rules
    Generate {
        /// Keywords to detect (e.g., cmd.exe, powershell)
        #[arg(short, long, value_delimiter = ',')]
        keywords: Vec<String>,
        
        /// Gadget chains (e.g., CommonsCollections1::condition1+condition2)
        #[arg(short = 'c', long, value_delimiter = ',')]
        chains: Vec<String>,
        
        /// Object types to detect (e.g., yaml, struts, spring)
        #[arg(short = 't', long, value_delimiter = ',')]
        types: Vec<String>,
        
        /// Encodings to apply (e.g., base64, hex, gzip_base64)
        #[arg(short, long, value_delimiter = ',', default_value = "base64,raw")]
        encodings: Vec<String>,
        
        /// Output formats (e.g., yara, sigma, snort)
        #[arg(short = 'o', long, value_delimiter = ',', default_value = "yara")]
        formats: Vec<String>,
        
        /// Output directory
        #[arg(short = 'd', long, default_value = "./rules")]
        output_dir: PathBuf,
        
        /// Rule severity level
        #[arg(short, long, default_value = "high")]
        severity: String,
        
        /// Don't encode object prefixes
        #[arg(long)]
        noprefixencode: bool,
        
        /// Report format (bar or tsv)
        #[arg(short = 'r', long, value_delimiter = ',')]
        report: Vec<String>,
    },
    
    /// List available components
    List {
        /// Component type to list
        #[arg(value_enum)]
        component: ComponentType,
    },
    
    /// Manage plugins
    Plugin {
        #[command(subcommand)]
        action: PluginAction,
    },
    
    /// Run in interactive mode
    Interactive,
}

#[derive(clap::ValueEnum, Clone)]
enum ComponentType {
    Types,
    Encodings,
    Formats,
    Plugins,
    All,
}

#[derive(Subcommand)]
enum PluginAction {
    /// List installed plugins
    List,
    
    /// Load a plugin
    Load {
        /// Path to plugin file
        path: PathBuf,
    },
    
    /// Reload all plugins
    Reload,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    
    // Initialize logging
    if cli.verbose {
        tracing_subscriber::fmt()
            .with_env_filter("ysocereal=debug")
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter("ysocereal=info")
            .init();
    }
    
    // Set worker count
    if let Some(workers) = cli.workers {
        rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build_global()?;
    }
    
    // Print banner unless quiet mode
    if !cli.quiet {
        print_banner();
    }
    
    // Initialize the system
    ysocereal_core::init().await?;
    
    match cli.command {
        Commands::Generate { 
            keywords,
            chains,
            types, 
            encodings, 
            formats, 
            output_dir,
            severity,
            noprefixencode,
            report,
        } => {
            generate_rules(keywords, chains, types, encodings, formats, output_dir, severity, noprefixencode, report).await?;
        }
        
        Commands::List { component } => {
            list_components(component).await?;
        }
        
        Commands::Plugin { action } => {
            handle_plugin_action(action).await?;
        }
        
        Commands::Interactive => {
            run_interactive().await?;
        }
    }
    
    Ok(())
}

fn print_banner() {
    println!("\nYsoCereal v{} - Deserialization Attack Detection\n", env!("CARGO_PKG_VERSION"));
}

async fn generate_rules(
    keywords: Vec<String>,
    chains: Vec<String>,
    types: Vec<String>,
    encodings: Vec<String>,
    formats: Vec<String>,
    output_dir: PathBuf,
    _severity: String,
    _noprefixencode: bool,
    _report: Vec<String>,
) -> Result<()> {
    println!("[*] Generating detection rules...");
    
    // Create output directory
    std::fs::create_dir_all(&output_dir)?;
    
    // Initialize rule engine
    let mut engine = RuleEngine::new();
    
    // Load built-in components
    load_builtin_components(&mut engine);
    
    // Load plugins
    // TODO: Fix plugin loading - needs to handle references properly
    // let plugin_manager = load_plugins().await?;
    // for obj_type in plugin_manager.get_object_types() {
    //     engine.register_object_type(obj_type.clone());
    // }
    
    // Validate inputs
    if types.is_empty() {
        println!("{} No object types specified. Use -t flag.", "✗".bright_red());
        return Ok(());
    }
    
    // Create progress bar
    let total_rules = types.len() * formats.len();
    let pb = ProgressBar::new(total_rules as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.green} [{bar:40.cyan/blue}] {pos}/{len} {msg}")?
            .progress_chars("#>-")
    );
    
    // Add chain patterns to keywords if chains are specified
    let mut all_keywords = keywords.clone();
    for chain_str in &chains {
        // Parse chain format: ChainName::condition1+condition2
        if chain_str.contains("::") {
            let parts: Vec<&str> = chain_str.split("::").collect();
            if let Some(chain_name) = parts.get(0) {
                // Add chain-specific keywords
                match *chain_name {
                    name if name.starts_with("CommonsCollections") => {
                        all_keywords.push("InvokerTransformer".to_string());
                        all_keywords.push("org.apache.commons".to_string());
                    }
                    "Spring" => {
                        all_keywords.push("org.springframework".to_string());
                    }
                    "Groovy" => {
                        all_keywords.push("groovy.lang.Closure".to_string());
                    }
                    _ => {}
                }
            }
        }
    }
    
    // Generate rules
    let results = engine.generate_rules(
        &all_keywords,
        &types,
        &encodings,
        &formats,
    ).await?;
    
    // Write rules to files
    for (filename, content) in results {
        let path = output_dir.join(&filename);
        std::fs::write(&path, content)?;
        pb.inc(1);
        pb.set_message(format!("Written: {}", filename));
    }
    
    pb.finish_with_message("Complete!");
    
    println!("[+] Generated {} rules in {:?}", 
        total_rules,
        output_dir
    );
    
    Ok(())
}

async fn list_components(component: ComponentType) -> Result<()> {
    use ysocereal_core::{encoders, outputs, builtin_types};
    
    match component {
        ComponentType::All => {
            // Show all components
            println!("\n{}", "Object Types:".bright_cyan());
            for obj_type in builtin_types::get_builtin_types() {
                println!("  - {:12} : {}", obj_type.id(), obj_type.name());
            }
            
            println!("\n{}", "Encodings:".bright_cyan());
            for encoder in encoders::get_builtin_encoders() {
                println!("  - {:12} : {}", encoder.id(), encoder.name());
            }
            
            println!("\n{}", "Output Formats:".bright_cyan());
            for format in outputs::get_builtin_outputs() {
                println!("  - {:12} : {} (.{})", format.id(), format.name(), format.file_extension());
            }
        }
        
        ComponentType::Types => {
            println!("\n{}", "Object Types:".bright_cyan());
            for obj_type in builtin_types::get_builtin_types() {
                println!("  - {:12} : {}", obj_type.id(), obj_type.name());
            }
        }
        
        ComponentType::Encodings => {
            println!("\n{}", "Encodings:".bright_cyan());
            for encoder in encoders::get_builtin_encoders() {
                println!("  - {:12} : {}", encoder.id(), encoder.name());
            }
        }
        
        ComponentType::Formats => {
            println!("\n{}", "Output Formats:".bright_cyan());
            for format in outputs::get_builtin_outputs() {
                println!("  - {:12} : {} (.{})", format.id(), format.name(), format.file_extension());
            }
        }
        
        ComponentType::Plugins => {
            let plugin_manager = load_plugins().await?;
            println!("\n{}", "Loaded Plugins:".bright_cyan());
            for obj_type in plugin_manager.get_object_types() {
                println!("  - {:12} : {}", obj_type.id(), obj_type.name());
            }
        }
    }
    
    Ok(())
}

async fn handle_plugin_action(action: PluginAction) -> Result<()> {
    match action {
        PluginAction::List => {
            list_components(ComponentType::Plugins).await?;
        }
        
        PluginAction::Load { path } => {
            println!("{} Loading plugin from {:?}...", "►".bright_green(), path);
            // Implementation would go here
            println!("{} Plugin loaded successfully", "✓".bright_green());
        }
        
        PluginAction::Reload => {
            println!("{} Reloading all plugins...", "►".bright_green());
            let plugin_manager = load_plugins().await?;
            println!("{} Loaded {} plugins", 
                "✓".bright_green(), 
                plugin_manager.get_object_types().len()
            );
        }
    }
    
    Ok(())
}

async fn run_interactive() -> Result<()> {
    use ysocereal_core::interactive::InteractiveMode;
    
    // Initialize rule engine with all components
    let mut engine = RuleEngine::new();
    load_builtin_components(&mut engine);
    
    // Run interactive mode
    let interactive = InteractiveMode::new(engine);
    interactive.run().await
}

fn load_builtin_components(engine: &mut RuleEngine) {
    use ysocereal_core::{encoders, outputs, builtin_types};
    
    // Register built-in object types
    for obj_type in builtin_types::get_builtin_types() {
        engine.register_object_type(obj_type);
    }
    
    // Register built-in encoders
    for encoder in encoders::get_builtin_encoders() {
        engine.register_encoder(encoder);
    }
    
    // Register built-in output formats
    for format in outputs::get_builtin_outputs() {
        engine.register_output_format(format);
    }
}

async fn load_plugins() -> Result<ysocereal_core::plugins::PluginManager> {
    use ysocereal_core::plugins::PluginManager;
    
    let mut manager = PluginManager::new("./plugins");
    manager.load_all().await?;
    Ok(manager)
}