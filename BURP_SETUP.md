# Configuration Instructions for Burp Suite

## Setting up Burp Suite for the Rust Vulnerability Scanner

### 1. Download and Install Burp Suite
- Download Burp Suite Community (free) or Professional from [PortSwigger](https://portswigger.net/burp)
- Install and launch Burp Suite

### 2. Configure Proxy Settings

#### In Burp Suite:
1. Go to **Proxy** tab
2. Click on **Proxy Settings**
3. Ensure the proxy listener is configured on:
   - **Interface**: `127.0.0.1:8080`
   - **Protocol**: HTTP
4. Make sure the proxy is **running** (button should show "Proxy: On")

#### Disable Interception (Important for automated scanning):
1. In the **Proxy** tab
2. Click **Intercept is on** to turn it **OFF**
3. The button should now show "Intercept is off"

### 3. Configure SSL/TLS (if testing HTTPS sites)
1. Go to **Proxy** → **Proxy Settings**
2. Click on your proxy listener (127.0.0.1:8080)
3. Click **Edit**
4. Check **Support invisible proxying**
5. In **Certificate** section, ensure Burp's CA certificate is configured

### 4. Test the Configuration

Run a simple test to ensure the proxy is working:

```bash
# Test if proxy is accessible
curl -x http://127.0.0.1:8080 http://httpbin.org/ip
```

You should see the request appear in Burp Suite's **HTTP history**.

### 5. Optional: Configure Project Settings
1. Create a new project or use temporary project
2. Go to **Target** tab to view tested URLs
3. Go to **Logger** tab to see all HTTP traffic

### 6. Running the Scanner

Once Burp Suite is configured, you can run the scanner:

```bash
# Basic scan
cargo run -- -u "http://example.com/page.php?id=1"

# With custom proxy (if you changed the default port)
cargo run -- -u "http://example.com" -p "http://127.0.0.1:8081"

# SQL injection only
cargo run -- -u "http://example.com" -s sql

# XSS only  
cargo run -- -u "http://example.com" -s xss

# Save results to file
cargo run -- -u "http://example.com" -o scan_results.json
```

### 7. Monitoring in Burp Suite

While the scanner runs, you can monitor the traffic in Burp Suite:

1. **HTTP History**: See all requests made by the scanner
2. **Target**: View the site map of tested endpoints
3. **Logger**: Detailed view of all HTTP transactions
4. **Dashboard**: Overview of security issues found

### 8. Troubleshooting

#### Scanner can't connect to proxy:
- Ensure Burp Suite is running
- Check the proxy listener is on 127.0.0.1:8080
- Verify no firewall is blocking the connection

#### HTTPS issues:
- The scanner accepts invalid certificates by default
- Ensure Burp Suite's certificate handling is properly configured
- For self-signed certificates, the scanner will work automatically

#### No requests appearing in Burp Suite:
- Verify proxy interception is turned OFF
- Check that the proxy listener is running
- Ensure the correct proxy URL is being used

### 9. Security Considerations

⚠️ **Important Security Notes:**
- Only test applications you own or have explicit permission to test
- Burp Suite will log all traffic - ensure sensitive data is handled appropriately
- The scanner may trigger security alerts - coordinate with your security team
- Some payloads may cause application errors - test in development environments first

### 10. Advanced Configuration

For advanced users, you can configure:
- **Scope**: Limit Burp Suite to only log specific domains
- **Match and Replace**: Automatically modify requests
- **Session Handling**: Configure authentication tokens
- **Extensions**: Add additional security testing extensions