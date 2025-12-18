use anyhow::{anyhow, Result};
use reqwest::{Client, Proxy};
use std::time::Duration;

pub struct ProxyClient {
    client: Client,
    proxy_url: String,
}

impl ProxyClient {
    /// Créer un client HTTP configuré pour utiliser un proxy Burp Suite
    pub fn new(proxy_url: &str) -> Result<Self> {
        let proxy = Proxy::all(proxy_url)
            .map_err(|e| anyhow!("Failed to create proxy: {}", e))?;
        
        let client = Client::builder()
            .proxy(proxy)
            .timeout(Duration::from_secs(30))
            .danger_accept_invalid_certs(true) // Pour les certificats auto-signés de Burp
            .build()
            .map_err(|e| anyhow!("Failed to build HTTP client: {}", e))?;
        
        Ok(Self {
            client,
            proxy_url: proxy_url.to_string(),
        })
    }
    
    /// Obtenir une référence au client HTTP
    pub fn client(&self) -> &Client {
        &self.client
    }
    
    /// Obtenir l'URL du proxy
    pub fn proxy_url(&self) -> &str {
        &self.proxy_url
    }
}