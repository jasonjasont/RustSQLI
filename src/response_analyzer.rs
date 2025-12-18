use anyhow::Result;
use colored::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::time::Duration;

use crate::sql_injection::SqlInjectionPayload;
use crate::xss_scanner::XssPayload;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerabilityResult {
    pub vulnerability_type: String,
    pub is_vulnerable: bool,
    pub details: Vec<String>,
    pub tested_url: String,
    pub payloads_tested: usize,
}

pub struct ResponseAnalyzer {
    sql_error_patterns: Vec<Regex>,
    time_threshold: Duration,
}

impl ResponseAnalyzer {
    pub fn new() -> Self {
        let sql_error_patterns = Self::compile_sql_error_patterns();
        
        Self {
            sql_error_patterns,
            time_threshold: Duration::from_secs(3), // Seuil pour la détection time-based
        }
    }
    
    /// Compiler les expressions régulières pour détecter les erreurs SQL
    fn compile_sql_error_patterns() -> Vec<Regex> {
        let patterns = vec![
            r"(?i)mysql_fetch_array\(\)",
            r"(?i)you have an error in your sql syntax",
            r"(?i)warning: mysql",
            r"(?i)mysql error",
            r"(?i)ora-\d{5}",
            r"(?i)microsoft ole db provider",
            r"(?i)unclosed quotation mark",
            r"(?i)syntax error",
            r"(?i)quoted string not properly terminated",
            r"(?i)invalid column name",
            r"(?i)unknown column",
            r"(?i)table doesn't exist",
            r"(?i)database error",
            r"(?i)postgresql error",
            r"(?i)warning: pg_",
            r"(?i)sqlite3?::exception",
            r"(?i)column count doesn't match",
            r"(?i)the used select statements have a different number of columns",
        ];
        
        patterns.into_iter()
            .filter_map(|pattern| Regex::new(pattern).ok())
            .collect()
    }
    
    /// Analyser une réponse pour SQL injection
    pub fn analyze_sql_response(
        &self,
        response_body: &str,
        status_code: u16,
        baseline_body: &str,
        baseline_status: u16,
        payload: &SqlInjectionPayload,
    ) -> Result<bool> {
        // 1. Vérifier les erreurs SQL explicites
        if self.contains_sql_error(response_body) {
            println!("    🔍 {} detected in response", "SQL error pattern".yellow());
            return Ok(true);
        }
        
        // 2. Vérifier les patterns d'erreur spécifiques au payload
        for pattern in &payload.expected_error_patterns {
            if response_body.to_lowercase().contains(&pattern.to_lowercase()) {
                println!("    🔍 {} found: {}", "Expected error pattern".yellow(), pattern);
                return Ok(true);
            }
        }
        
        // 3. Analyser les changements de code de statut
        if status_code != baseline_status {
            println!("    🔍 {} change: {} → {}", 
                    "Status code".yellow(), 
                    baseline_status.to_string().green(), 
                    status_code.to_string().red());
            
            // Erreurs serveur peuvent indiquer une SQL injection
            if status_code == 500 || status_code == 502 || status_code == 503 {
                return Ok(true);
            }
        }
        
        // 4. Analyser les changements de contenu
        let content_change_ratio = self.calculate_content_change_ratio(baseline_body, response_body);
        if content_change_ratio > 0.3 { // Plus de 30% de différence
            println!("    🔍 {} content change: {:.1}%", 
                    "Significant".yellow(), 
                    content_change_ratio * 100.0);
            
            // Vérifier si c'est un changement significatif pour SQL injection
            if self.is_significant_sql_change(response_body, baseline_body) {
                return Ok(true);
            }
        }
        
        // 5. Pour les payloads boolean-based, vérifier la logique
        if payload.payload.contains("OR '1'='1") || payload.payload.contains("OR 1=1") {
            return self.analyze_boolean_response(response_body, baseline_body);
        }
        
        Ok(false)
    }
    
    /// Analyser une réponse pour XSS
    pub fn analyze_xss_response(
        &self,
        response_body: &str,
        _status_code: u16,
        baseline_body: &str,
        _baseline_status: u16,
        payload: &XssPayload,
    ) -> Result<bool> {
        // 1. Vérifier si le payload est reflété dans la réponse
        for pattern in &payload.detection_patterns {
            if response_body.contains(pattern) {
                println!("    🔍 {} found in response: {}", 
                        "XSS payload".yellow(), 
                        pattern);
                return Ok(true);
            }
        }
        
        // 2. Vérifier des versions partiellement encodées du payload
        let html_encoded = html_encode(&payload.payload);
        let url_encoded = url_encode(&payload.payload);
        
        if response_body.contains(&html_encoded) || response_body.contains(&url_encoded) {
            println!("    🔍 {} found (encoded)", "XSS payload".yellow());
            return Ok(true);
        }
        
        // 3. Vérifier les patterns JavaScript spécifiques
        let js_patterns = vec![
            "alert('XSS')",
            "alert(\"XSS\")",
            "javascript:alert",
            "onerror=alert",
            "onload=alert",
            "onfocus=alert",
        ];
        
        for pattern in js_patterns {
            if response_body.contains(pattern) {
                println!("    🔍 {} found: {}", "JavaScript pattern".yellow(), pattern);
                return Ok(true);
            }
        }
        
        // 4. Vérifier si le payload modifie le DOM de manière significative
        if self.contains_script_injection(response_body, baseline_body) {
            return Ok(true);
        }
        
        Ok(false)
    }
    
    /// Vérifier si la réponse contient des erreurs SQL
    fn contains_sql_error(&self, response_body: &str) -> bool {
        for pattern in &self.sql_error_patterns {
            if pattern.is_match(response_body) {
                return true;
            }
        }
        false
    }
    
    /// Calculer le ratio de changement de contenu
    fn calculate_content_change_ratio(&self, baseline: &str, response: &str) -> f64 {
        let baseline_len = baseline.len() as f64;
        let response_len = response.len() as f64;
        
        if baseline_len == 0.0 && response_len == 0.0 {
            return 0.0;
        }
        
        if baseline_len == 0.0 {
            return 1.0;
        }
        
        (baseline_len - response_len).abs() / baseline_len
    }
    
    /// Vérifier si c'est un changement significatif pour SQL injection
    fn is_significant_sql_change(&self, response: &str, baseline: &str) -> bool {
        // Vérifier si la réponse contient plus de données (possiblement de la DB)
        let response_words: Vec<&str> = response.split_whitespace().collect();
        let baseline_words: Vec<&str> = baseline.split_whitespace().collect();
        
        // Si la réponse contient beaucoup plus de mots, cela peut indiquer un dump de données
        if response_words.len() > baseline_words.len() * 2 {
            return true;
        }
        
        // Vérifier des patterns de données typiques d'une base de données
        let db_patterns = vec![
            "admin", "user", "password", "email", "id", "name",
            "table", "column", "row", "database", "schema",
        ];
        
        let mut db_pattern_count = 0;
        for pattern in db_patterns {
            if response.to_lowercase().contains(pattern) && 
               !baseline.to_lowercase().contains(pattern) {
                db_pattern_count += 1;
            }
        }
        
        db_pattern_count > 2
    }
    
    /// Analyser une réponse boolean-based
    fn analyze_boolean_response(&self, response: &str, baseline: &str) -> Result<bool> {
        // Pour boolean-based SQL injection, chercher des différences dans le contenu
        // qui indiquent que la condition était vraie
        
        // Si la réponse est significativement plus longue, cela peut indiquer
        // que la condition OR '1'='1' a été évaluée à true
        if response.len() > baseline.len() + 100 {
            println!("    🔍 {} response suggests boolean condition is true", 
                    "Longer".yellow());
            return Ok(true);
        }
        
        // Chercher des éléments qui pourraient indiquer plus de résultats
        let result_indicators = vec![
            "results found", "records", "entries", "items",
            "<tr>", "<li>", "result", "match",
        ];
        
        let mut baseline_indicators = 0;
        let mut response_indicators = 0;
        
        for indicator in result_indicators {
            baseline_indicators += baseline.matches(indicator).count();
            response_indicators += response.matches(indicator).count();
        }
        
        if response_indicators > baseline_indicators * 2 {
            println!("    🔍 {} results in response", "More".yellow());
            return Ok(true);
        }
        
        Ok(false)
    }
    
    /// Vérifier si la réponse contient une injection de script
    fn contains_script_injection(&self, response: &str, baseline: &str) -> bool {
        let script_count_baseline = baseline.matches("<script").count();
        let script_count_response = response.matches("<script").count();
        
        // Si la réponse contient plus de balises script
        if script_count_response > script_count_baseline {
            println!("    🔍 {} script tags detected", "Additional".yellow());
            return true;
        }
        
        // Vérifier les événements JavaScript injectés
        let event_patterns = vec![
            "onerror=", "onload=", "onfocus=", "onclick=", 
            "onmouseover=", "onstart=", "ontoggle=",
        ];
        
        for pattern in event_patterns {
            let baseline_count = baseline.matches(pattern).count();
            let response_count = response.matches(pattern).count();
            
            if response_count > baseline_count {
                println!("    🔍 {} event handler detected: {}", "Injected".yellow(), pattern);
                return true;
            }
        }
        
        false
    }
}

/// Encoder en HTML
fn html_encode(input: &str) -> String {
    input
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&#x27;")
}

/// Encoder en URL
fn url_encode(input: &str) -> String {
    url::form_urlencoded::byte_serialize(input.as_bytes()).collect()
}