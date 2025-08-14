//! Interactive mode for non-technical threat hunters

use anyhow::Result;
use colored::*;
use dialoguer::{theme::ColorfulTheme, Select, MultiSelect, Input, Confirm};
use std::path::PathBuf;
use crate::core::RuleEngine;

pub struct InteractiveMode {
    engine: RuleEngine,
}

impl InteractiveMode {
    pub fn new(engine: RuleEngine) -> Self {
        Self { engine }
    }
    
    pub async fn run(&self) -> Result<()> {
        println!("\nYsoCereal - Deserialization Attack Detection\n");
        
        // Ask for output directory once at the start
        let output_base = Input::<String>::with_theme(&ColorfulTheme::default())
            .with_prompt("Output directory")
            .default("./rules".to_string())
            .interact()?;
        
        println!();
        
        loop {
            let choice = Select::with_theme(&ColorfulTheme::default())
                .with_prompt("What would you like to hunt for?")
                .items(&[
                    "Critical CVEs (Log4Shell, Spring4Shell, etc.)",
                    "Web Shells & Backdoors",
                    "Ransomware Indicators", 
                    "Cloud/Container Attacks (K8s, Docker)",
                    "Supply Chain Attacks",
                    "Custom Detection (Advanced)",
                    "Learn Mode (What is deserialization?)",
                    "Exit"
                ])
                .default(0)
                .interact()?;
            
            match choice {
                0 => self.hunt_critical_cves(&output_base).await?,
                1 => self.hunt_webshells(&output_base).await?,
                2 => self.hunt_ransomware(&output_base).await?,
                3 => self.hunt_cloud_attacks(&output_base).await?,
                4 => self.hunt_supply_chain(&output_base).await?,
                5 => self.custom_detection(&output_base).await?,
                6 => self.learn_mode()?,
                7 => break,
                _ => {}
            }
            
            if !Confirm::with_theme(&ColorfulTheme::default())
                .with_prompt("Generate more rules?")
                .interact()? {
                break;
            }
        }
        
        Ok(())
    }
    
    async fn hunt_critical_cves(&self, output_base: &str) -> Result<()> {
        println!("\n{}", "CRITICAL CVE DETECTION".bright_red().bold());
        println!("Generating rules for known critical vulnerabilities...\n");
        
        let cves = MultiSelect::with_theme(&ColorfulTheme::default())
            .with_prompt("Select CVEs to detect")
            .items(&[
                "CVE-2021-44228 (Log4Shell) - JNDI/LDAP",
                "CVE-2022-22965 (Spring4Shell) - Spring Framework",
                "CVE-2021-42321 (Exchange) - .NET Serialization",
                "CVE-2020-10189 (ManageEngine) - Java Deserialization",
                "CVE-2019-18935 (Telerik UI) - .NET ViewState",
                "ALL OF THE ABOVE"
            ])
            .interact()?;
        
        let mut keywords = vec![];
        let mut types = vec![];
        
        // Map selections to actual parameters
        for idx in cves {
            match idx {
                0 | 5 => { // Log4Shell
                    keywords.extend(vec!["${jndi:", "ldap://", "rmi://", "dns://"]);
                    types.push("JNDIObj");
                },
                1 | 5 => { // Spring4Shell
                    keywords.extend(vec!["class.module.classLoader", "getRuntime"]);
                    types.push("spring");
                },
                2 | 5 => { // Exchange
                    keywords.extend(vec!["System.Diagnostics.Process", "Start"]);
                    types.push("NETViewState");
                },
                3 | 5 => { // ManageEngine
                    keywords.extend(vec!["java.lang.Runtime", "exec"]);
                    types.push("JavaObj");
                },
                4 | 5 => { // Telerik
                    keywords.extend(vec!["Telerik.Web.UI", "ConfigurationSettings"]);
                    types.push("NETViewState");
                },
                _ => {}
            }
        }
        
        self.generate_with_defaults(keywords, types, output_base, "cve_detection").await
    }
    
    async fn hunt_webshells(&self, output_base: &str) -> Result<()> {
        println!("\n{}", "WEB SHELL DETECTION".bright_yellow().bold());
        println!("Detecting potential web shells and backdoors...\n");
        
        let environments = MultiSelect::with_theme(&ColorfulTheme::default())
            .with_prompt("What environments are you protecting?")
            .items(&[
                "Java (Tomcat, JBoss, WebLogic)",
                "IIS/.NET (ASP.NET, SharePoint)",
                "PHP (WordPress, Drupal)",
                "Python (Django, Flask)",
                "ALL Web Servers"
            ])
            .interact()?;
        
        // Common web shell commands
        let keywords = vec![
            "cmd.exe", "powershell.exe", "/bin/bash", "/bin/sh",
            "eval", "system", "exec", "passthru",
            "net user", "whoami", "wget", "curl"
        ];
        
        let mut types = vec![];
        for idx in environments {
            match idx {
                0 | 4 => types.push("JavaObj"),
                1 | 4 => types.extend(vec!["NETViewState", "NETObject"]),
                2 | 4 => types.push("PHPObj"),
                3 | 4 => types.push("PythonPickle"),
                _ => {}
            }
        }
        
        self.generate_with_defaults(keywords, types, output_base, "webshell_detection").await
    }
    
    async fn hunt_cloud_attacks(&self, output_base: &str) -> Result<()> {
        println!("\n{}", "CLOUD/CONTAINER ATTACK DETECTION".bright_green().bold());
        println!("Detecting attacks on cloud-native infrastructure...\n");
        
        let platforms = MultiSelect::with_theme(&ColorfulTheme::default())
            .with_prompt("Select cloud platforms to protect")
            .items(&[
                "Kubernetes (YAML configs)",
                "Docker (Compose files)",
                "Ansible (Playbooks)",
                "Terraform (HCL)",
                "GitHub Actions (Workflows)",
                "ALL CI/CD Systems"
            ])
            .interact()?;
        
        let keywords = vec![
            "curl", "wget", "nc", "bash", "sh",
            "/var/run/docker.sock", "kubectl", 
            "serviceAccount", "privileged: true"
        ];
        
        let types = vec!["yaml"]; // Primary attack vector for cloud
        
        self.generate_with_defaults(keywords, types, output_base, "cloud_detection").await
    }
    
    async fn hunt_ransomware(&self, output_base: &str) -> Result<()> {
        println!("\n{}", "RANSOMWARE DETECTION".bright_red().bold());
        println!("Detecting potential ransomware deployment...\n");
        
        let keywords = vec![
            "vssadmin", "shadowcopy", "bcdedit",
            "wbadmin", "cipher", "fsutil",
            "powershell", "bypass", "hidden",
            ".onion", "bitcoin", "monero"
        ];
        
        let types = vec!["JavaObj", "NETViewState", "PHPObj", "PythonPickle"];
        
        self.generate_with_defaults(keywords, types, output_base, "ransomware_detection").await
    }
    
    async fn hunt_supply_chain(&self, output_base: &str) -> Result<()> {
        println!("\n{}", "SUPPLY CHAIN ATTACK DETECTION".bright_blue().bold());
        
        let keywords = vec![
            "eval", "exec", "__import__",
            "require('child_process')",
            "os.system", "subprocess",
            "Runtime.getRuntime"
        ];
        
        let types = vec!["JavaObj", "PythonPickle", "yaml", "ruby_marshal"];
        
        self.generate_with_defaults(keywords, types, output_base, "supply_chain_detection").await
    }
    
    async fn custom_detection(&self, output_base: &str) -> Result<()> {
        println!("\n{}", "CUSTOM DETECTION".bright_magenta().bold());
        
        // Get keywords from user
        let keywords_input: String = Input::with_theme(&ColorfulTheme::default())
            .with_prompt("Enter keywords to detect (comma-separated)")
            .default("cmd.exe,powershell.exe".into())
            .interact()?;
        
        let keywords: Vec<&str> = keywords_input.split(',').map(|s| s.trim()).collect();
        
        // Select object types
        let available_types = vec![
            "JavaObj", "JNDIObj", "PHPObj", "PythonPickle",
            "NETViewState", "NETObject", "yaml", "struts", "spring"
        ];
        
        let selected_types = MultiSelect::with_theme(&ColorfulTheme::default())
            .with_prompt("Select serialization types to detect")
            .items(&available_types)
            .interact()?;
        
        let types: Vec<&str> = selected_types.iter()
            .map(|&i| available_types[i])
            .collect();
        
        self.generate_with_defaults(keywords, types, output_base, "custom_detection").await
    }
    
    fn learn_mode(&self) -> Result<()> {
        println!("\n{}", "LEARNING MODE".bright_cyan().bold());
        println!("\n{}", "What is Deserialization?".bright_yellow());
        println!("Deserialization is when programs convert stored data back into objects.");
        println!("Attackers exploit this to run malicious code.\n");
        
        println!("{}", "Common Attack Patterns:".bright_yellow());
        println!("• Log4Shell: Exploits Java logging to run commands");
        println!("• ViewState: Attacks .NET web applications");
        println!("• Pickle: Python object injection");
        println!("• YAML: Unsafe loading in configs\n");
        
        println!("{}", "What This Tool Does:".bright_yellow());
        println!("• Creates detection rules for your security tools");
        println!("• Finds these attacks in logs and network traffic");
        println!("• Works with YARA, Snort, Splunk, etc.\n");
        
        println!("Press Enter to continue...");
        let _ = Input::<String>::new().interact()?;
        
        Ok(())
    }
    
    async fn generate_with_defaults(
        &self,
        keywords: Vec<&str>,
        types: Vec<&str>,
        output_base: &str,
        output_prefix: &str
    ) -> Result<()> {
        // Ask for output formats
        let formats = MultiSelect::with_theme(&ColorfulTheme::default())
            .with_prompt("Select output formats")
            .items(&[
                "YARA (File/Memory Scanning)",
                "Snort (Network IDS)",
                "Sigma (SIEM)",
                "Splunk (Search)",
                "Elasticsearch (Query)",
                "ALL FORMATS"
            ])
            .interact()?;
        
        let mut selected_formats = vec![];
        for idx in formats {
            match idx {
                0 => selected_formats.push("yara"),
                1 => selected_formats.push("snort"),
                2 => selected_formats.push("sigma"),
                3 => selected_formats.push("splunk"),
                4 => selected_formats.push("elastic"),
                5 => {
                    // ALL FORMATS
                    selected_formats = vec!["yara", "snort", "sigma", "splunk", "elastic", "zeek"];
                    break;
                }
                _ => {}
            }
        }
        
        // Default to YARA if nothing selected
        if selected_formats.is_empty() {
            selected_formats.push("yara");
        }
        
        // Default encodings
        let encodings = vec!["base64", "hex", "raw", "gzip_base64"];
        
        // Create output directory
        let output_dir = PathBuf::from(format!("{}/{}", output_base, output_prefix));
        std::fs::create_dir_all(&output_dir)?;
        
        println!("\n{} Generating detection rules...", "[*]".bright_green());
        
        // Convert to owned strings
        let keywords: Vec<String> = keywords.iter().map(|s| s.to_string()).collect();
        let types: Vec<String> = types.iter().map(|s| s.to_string()).collect();
        let encodings: Vec<String> = encodings.iter().map(|s| s.to_string()).collect();
        let formats: Vec<String> = selected_formats.iter().map(|s| s.to_string()).collect();
        
        let results = self.engine.generate_rules(
            &keywords,
            &types,
            &encodings,
            &formats
        ).await?;
        
        // Write files
        for (filename, content) in results {
            let path = output_dir.join(&filename);
            std::fs::write(&path, content)?;
        }
        
        println!("{} Rules saved to: {}", "[+]".bright_green(), output_dir.display());
        println!("\n{}", "NEXT STEPS:".bright_yellow().bold());
        println!("1. Review rules in {}", output_dir.display());
        println!("2. Test in your environment first");
        println!("3. Import to your security tools");
        println!("4. Monitor for alerts\n");
        
        Ok(())
    }
}

// Removed - no longer needed