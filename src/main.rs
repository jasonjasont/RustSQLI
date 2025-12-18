mod proxy;
mod sql_injection;
mod xss_scanner;
mod response_analyzer;

use anyhow::{anyhow, Result};
use clap::{Arg, Command};
use colored::*;
use serde_json;
use std::fs;

use proxy::ProxyClient;
use sql_injection::SqlInjectionScanner;
use xss_scanner::XssScanner;
use response_analyzer::VulnerabilityResult;

#[tokio::main]
async fn main() -> Result<()> {
    // Configuration de l'interface en ligne de commande
    let matches = Command::new("Rust Vulnerability Scanner")
        .version("1.0.0")
        .author("Security Researcher")
        .about("Scanner de vulnérabilités SQL Injection et XSS via proxy Burp Suite")
        .arg(
            Arg::new("url")
                .short('u')
                .long("url")
                .value_name("URL")
                .help("URL cible à tester")
                .required(true),
        )
        .arg(
            Arg::new("proxy")
                .short('p')
                .long("proxy")
                .value_name("PROXY")
                .help("URL du proxy Burp Suite")
                .default_value("http://127.0.0.1:8080"),
        )
        .arg(
            Arg::new("scan-type")
                .short('s')
                .long("scan")
                .value_name("TYPE")
                .help("Type de scan (sql, xss, all)")
                .default_value("all"),
        )
        .arg(
            Arg::new("output")
                .short('o')
                .long("output")
                .value_name("FILE")
                .help("Fichier de sortie JSON pour les résultats"),
        )
        .arg(
            Arg::new("verbose")
                .short('v')
                .long("verbose")
                .help("Mode verbeux")
                .action(clap::ArgAction::SetTrue),
        )
        .get_matches();

    // Récupérer les arguments
    let target_url = matches.get_one::<String>("url").unwrap();
    let proxy_url = matches.get_one::<String>("proxy").unwrap();
    let scan_type = matches.get_one::<String>("scan-type").unwrap();
    let output_file = matches.get_one::<String>("output");
    let _verbose = matches.get_flag("verbose");

    // Afficher le banner
    print_banner();
    
    // Afficher la configuration
    println!("🎯 {}: {}", "Target URL".cyan().bold(), target_url.yellow());
    println!("🌐 {}: {}", "Proxy".cyan().bold(), proxy_url.yellow());
    println!("🔍 {}: {}", "Scan Type".cyan().bold(), scan_type.yellow());
    println!();

    // Initialiser le client proxy
    println!("🔌 Initializing proxy connection...");
    let proxy_client = ProxyClient::new(proxy_url)
        .map_err(|e| anyhow!("Failed to create proxy client: {}", e))?;
    
    println!("✅ {} connected successfully", "Proxy".green());
    println!();

    // Effectuer les scans selon le type demandé
    let mut results = Vec::new();
    
    match scan_type.as_str() {
        "sql" => {
            results.push(scan_sql_injection(&proxy_client, target_url).await?);
        },
        "xss" => {
            results.push(scan_xss(&proxy_client, target_url).await?);
        },
        "all" => {
            println!("🚀 Starting comprehensive vulnerability scan...");
            println!();
            
            results.push(scan_sql_injection(&proxy_client, target_url).await?);
            println!();
            results.push(scan_xss(&proxy_client, target_url).await?);
        },
        _ => {
            return Err(anyhow!("Invalid scan type. Use 'sql', 'xss', or 'all'"));
        }
    }

    // Afficher le résumé des résultats
    println!();
    print_results_summary(&results);

    // Sauvegarder les résultats si un fichier de sortie est spécifié
    if let Some(output_path) = output_file {
        save_results_to_file(&results, output_path)?;
        println!("\n💾 Results saved to: {}", output_path.green());
    }

    Ok(())
}

async fn scan_sql_injection(proxy_client: &ProxyClient, target_url: &str) -> Result<VulnerabilityResult> {
    println!("{}",
        "═══════════════════════════════════════════════════════".cyan());
    println!("{}", "🗃️  SQL INJECTION SCAN".cyan().bold());
    println!("{}",
        "═══════════════════════════════════════════════════════".cyan());
    
    let scanner = SqlInjectionScanner::new(proxy_client.clone());
    scanner.scan_url(target_url).await
}

async fn scan_xss(proxy_client: &ProxyClient, target_url: &str) -> Result<VulnerabilityResult> {
    println!("{}",
        "═══════════════════════════════════════════════════════".cyan());
    println!("{}", "🌐 CROSS-SITE SCRIPTING (XSS) SCAN".cyan().bold());
    println!("{}",
        "═══════════════════════════════════════════════════════".cyan());
    
    let scanner = XssScanner::new(proxy_client.clone());
    scanner.scan_url(target_url).await
}

fn print_banner() {
    println!("{}", 
        r#"
    ╔═══════════════════════════════════════════════════════════════╗
    ║                                                               ║
    ║         🦀 RUST VULNERABILITY SCANNER v1.0.0 🦀               ║
    ║                                                               ║
    ║    SQL Injection & XSS Detection via Burp Suite Proxy        ║
    ║                                                               ║
    ╚═══════════════════════════════════════════════════════════════╝
    "#.cyan().bold());
}

fn print_results_summary(results: &[VulnerabilityResult]) {
    println!("{}",
        "═══════════════════════════════════════════════════════".cyan());
    println!("{}", "📊 SCAN RESULTS SUMMARY".cyan().bold());
    println!("{}",
        "═══════════════════════════════════════════════════════".cyan());

    let mut vulnerabilities_found = 0;
    let mut total_payloads_tested = 0;

    for result in results {
        total_payloads_tested += result.payloads_tested;
        
        let status_icon = if result.is_vulnerable {
            "🚨"
        } else {
            "✅"
        };
        
        let status_text = if result.is_vulnerable {
            "VULNERABLE".red().bold()
        } else {
            "SECURE".green().bold()
        };

        println!();
        println!("{} {}: {}", 
                status_icon, 
                result.vulnerability_type.yellow().bold(), 
                status_text);
        
        println!("   📋 Payloads tested: {}", result.payloads_tested.to_string().blue());
        
        if result.is_vulnerable {
            vulnerabilities_found += 1;
            println!("   🔍 Details:");
            for detail in &result.details {
                println!("      • {}", detail.red());
            }
        }
    }

    println!();
    println!("{}",
        "═══════════════════════════════════════════════════════".cyan());
    
    let summary_status = if vulnerabilities_found > 0 {
        format!("⚠️  {} vulnerabilities found!", vulnerabilities_found).red().bold()
    } else {
        "🛡️  No vulnerabilities detected!".green().bold()
    };
    
    println!("{}", summary_status);
    println!("📈 Total payloads tested: {}", total_payloads_tested.to_string().blue());
    println!("{}",
        "═══════════════════════════════════════════════════════".cyan());
}

fn save_results_to_file(results: &[VulnerabilityResult], output_path: &str) -> Result<()> {
    let json_output = serde_json::to_string_pretty(results)
        .map_err(|e| anyhow!("Failed to serialize results: {}", e))?;
    
    fs::write(output_path, json_output)
        .map_err(|e| anyhow!("Failed to write results to file: {}", e))?;
    
    Ok(())
}

impl Clone for ProxyClient {
    fn clone(&self) -> Self {
        // Recréer le client avec la même URL de proxy
        ProxyClient::new(&self.proxy_url()).unwrap()
    }
}