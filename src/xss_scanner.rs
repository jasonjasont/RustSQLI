use anyhow::{anyhow, Result};
use colored::*;
use reqwest::Response;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use url::Url;

use crate::proxy::ProxyClient;
use crate::response_analyzer::{ResponseAnalyzer, VulnerabilityResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XssPayload {
    pub payload: String,
    pub description: String,
    pub detection_patterns: Vec<String>,
}

pub struct XssScanner {
    proxy_client: ProxyClient,
    payloads: Vec<XssPayload>,
    response_analyzer: ResponseAnalyzer,
}

impl XssScanner {
    pub fn new(proxy_client: ProxyClient) -> Self {
        let payloads = Self::get_xss_payloads();
        let response_analyzer = ResponseAnalyzer::new();
        
        Self {
            proxy_client,
            payloads,
            response_analyzer,
        }
    }
    
    /// Payloads de test XSS
    fn get_xss_payloads() -> Vec<XssPayload> {
        vec![
            XssPayload {
                payload: "<script>alert('XSS')</script>".to_string(),
                description: "Basic script injection".to_string(),
                detection_patterns: vec![
                    "<script>alert('XSS')</script>".to_string(),
                    "alert('XSS')".to_string(),
                ],
            },
            XssPayload {
                payload: "<img src=x onerror=alert('XSS')>".to_string(),
                description: "Image tag with onerror event".to_string(),
                detection_patterns: vec![
                    "<img src=x onerror=alert('XSS')>".to_string(),
                    "onerror=alert('XSS')".to_string(),
                ],
            },
            XssPayload {
                payload: "javascript:alert('XSS')".to_string(),
                description: "JavaScript URL scheme".to_string(),
                detection_patterns: vec![
                    "javascript:alert('XSS')".to_string(),
                ],
            },
            XssPayload {
                payload: "<svg onload=alert('XSS')>".to_string(),
                description: "SVG tag with onload event".to_string(),
                detection_patterns: vec![
                    "<svg onload=alert('XSS')>".to_string(),
                    "onload=alert('XSS')".to_string(),
                ],
            },
            XssPayload {
                payload: "<iframe src='javascript:alert(\"XSS\")'></iframe>".to_string(),
                description: "Iframe with JavaScript source".to_string(),
                detection_patterns: vec![
                    "javascript:alert(\"XSS\")".to_string(),
                    "<iframe src='javascript:".to_string(),
                ],
            },
            XssPayload {
                payload: "<body onload=alert('XSS')>".to_string(),
                description: "Body tag with onload event".to_string(),
                detection_patterns: vec![
                    "<body onload=alert('XSS')>".to_string(),
                    "onload=alert('XSS')".to_string(),
                ],
            },
            XssPayload {
                payload: "<input type=\"text\" value=\"\" onfocus=\"alert('XSS')\" autofocus>".to_string(),
                description: "Input with onfocus event".to_string(),
                detection_patterns: vec![
                    "onfocus=\"alert('XSS')\"".to_string(),
                    "onfocus=alert('XSS')".to_string(),
                ],
            },
            XssPayload {
                payload: "'\"><script>alert('XSS')</script>".to_string(),
                description: "Attribute escape attempt".to_string(),
                detection_patterns: vec![
                    "\"><script>alert('XSS')</script>".to_string(),
                    "alert('XSS')".to_string(),
                ],
            },
            XssPayload {
                payload: "<details open ontoggle=alert('XSS')>".to_string(),
                description: "Details tag with ontoggle event".to_string(),
                detection_patterns: vec![
                    "<details open ontoggle=alert('XSS')>".to_string(),
                    "ontoggle=alert('XSS')".to_string(),
                ],
            },
            XssPayload {
                payload: "<marquee onstart=alert('XSS')>".to_string(),
                description: "Marquee tag with onstart event".to_string(),
                detection_patterns: vec![
                    "<marquee onstart=alert('XSS')>".to_string(),
                    "onstart=alert('XSS')".to_string(),
                ],
            },
        ]
    }
    
    /// Tester une URL pour les vulnérabilités XSS
    pub async fn scan_url(&self, url: &str) -> Result<VulnerabilityResult> {
        println!("{}", format!("🔍 Testing XSS on: {}", url).cyan());
        
        let mut vulnerability_found = false;
        let mut vulnerability_details = Vec::new();
        let mut tested_payloads = 0;
        
        // Test de base sans payload
        let baseline_response = self.make_request(url, None).await?;
        let baseline_status = baseline_response.status();
        let baseline_body = baseline_response.text().await?;
        
        println!("📊 Baseline response: {} (Length: {})", 
                baseline_status.as_str().green(), 
                baseline_body.len().to_string().yellow());
        
        for payload in &self.payloads {
            tested_payloads += 1;
            println!("  🧪 Testing payload {}/{}: {}", 
                    tested_payloads, 
                    self.payloads.len(), 
                    payload.description.blue());
            
            match self.test_payload(url, payload, &baseline_body, baseline_status.as_u16()).await {
                Ok(is_vulnerable) => {
                    if is_vulnerable {
                        vulnerability_found = true;
                        vulnerability_details.push(format!("XSS detected with payload: '{}'", payload.payload));
                        println!("    🚨 {}", "VULNERABILITY DETECTED!".red().bold());
                    } else {
                        println!("    ✅ {}", "No vulnerability detected".green());
                    }
                },
                Err(e) => {
                    println!("    ⚠️  Error testing payload: {}", e.to_string().yellow());
                }
            }
        }
        
        Ok(VulnerabilityResult {
            vulnerability_type: "Cross-Site Scripting (XSS)".to_string(),
            is_vulnerable: vulnerability_found,
            details: vulnerability_details,
            tested_url: url.to_string(),
            payloads_tested: tested_payloads,
        })
    }
    
    /// Tester un payload spécifique
    async fn test_payload(
        &self,
        base_url: &str,
        payload: &XssPayload,
        baseline_body: &str,
        baseline_status: u16,
    ) -> Result<bool> {
        // Test via paramètres GET
        let get_url = self.inject_payload_in_url(base_url, &payload.payload)?;
        if let Ok(response) = self.make_request(&get_url, None).await {
            let status = response.status();
            let body = response.text().await?;
            
            if self.response_analyzer.analyze_xss_response(
                &body,
                status.as_u16(),
                baseline_body,
                baseline_status,
                payload,
            )? {
                return Ok(true);
            }
        }
        
        // Test via POST si la méthode GET n'a pas détecté de vulnérabilité
        let mut post_data = HashMap::new();
        post_data.insert("input".to_string(), payload.payload.clone());
        post_data.insert("search".to_string(), payload.payload.clone());
        post_data.insert("q".to_string(), payload.payload.clone());
        
        if let Ok(response) = self.make_request(base_url, Some(&post_data)).await {
            let status = response.status();
            let body = response.text().await?;
            
            return self.response_analyzer.analyze_xss_response(
                &body,
                status.as_u16(),
                baseline_body,
                baseline_status,
                payload,
            );
        }
        
        Ok(false)
    }
    
    /// Injecter le payload XSS dans l'URL
    fn inject_payload_in_url(&self, base_url: &str, payload: &str) -> Result<String> {
        let mut url = Url::parse(base_url)
            .map_err(|e| anyhow!("Invalid URL: {}", e))?;
        
        // Si l'URL n'a pas de paramètres, en ajouter un
        if url.query().is_none() || url.query().unwrap().is_empty() {
            url.set_query(Some(&format!("search={}", urlencoding::encode(payload))));
        } else {
            // Ajouter le payload aux paramètres existants
            let mut pairs: Vec<(String, String)> = url.query_pairs()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            
            // Modifier le premier paramètre ou en ajouter un
            if pairs.is_empty() {
                pairs.push(("search".to_string(), payload.to_string()));
            } else {
                pairs[0].1 = payload.to_string();
            }
            
            let query_string = pairs.iter()
                .map(|(k, v)| format!("{}={}", k, urlencoding::encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            
            url.set_query(Some(&query_string));
        }
        
        Ok(url.to_string())
    }
    
    /// Effectuer une requête HTTP via le proxy
    async fn make_request(&self, url: &str, post_data: Option<&HashMap<String, String>>) -> Result<Response> {
        let request = if let Some(data) = post_data {
            self.proxy_client.client()
                .post(url)
                .form(data)
        } else {
            self.proxy_client.client()
                .get(url)
        };
        
        request
            .header("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36")
            .send()
            .await
            .map_err(|e| anyhow!("Request failed: {}", e))
    }
}

mod urlencoding {
    pub fn encode(input: &str) -> String {
        url::form_urlencoded::byte_serialize(input.as_bytes()).collect()
    }
}