#!/bin/bash

# Script de démonstration du scanner Rust SQL Injection & XSS
# Usage: ./demo.sh

echo "🦀 Rust Vulnerability Scanner - Demonstration"
echo "=============================================="
echo ""

# Vérification que le projet est compilé
if [ ! -f "./target/release/rust_sqli_scanner" ]; then
    echo "📦 Building project..."
    cargo build --release
    if [ $? -ne 0 ]; then
        echo "❌ Build failed"
        exit 1
    fi
fi

echo "✅ Project built successfully"
echo ""

# Afficher l'aide
echo "📚 Available options:"
echo "===================="
./target/release/rust_sqli_scanner --help
echo ""

# URLs d'exemple pour la démonstration
echo "🎯 Example Usage Commands:"
echo "=========================="
echo ""

echo "1️⃣ Test SQL Injection on a specific URL:"
echo "   ./target/release/rust_sqli_scanner -u 'http://example.com/login.php?id=1' -s sql"
echo ""

echo "2️⃣ Test XSS vulnerabilities:"
echo "   ./target/release/rust_sqli_scanner -u 'http://example.com/search.php' -s xss"
echo ""

echo "3️⃣ Complete scan (SQL + XSS) with results saved to file:"
echo "   ./target/release/rust_sqli_scanner -u 'http://example.com/app.php' -o results.json"
echo ""

echo "4️⃣ Scan with custom Burp Suite proxy:"
echo "   ./target/release/rust_sqli_scanner -u 'http://example.com' -p 'http://127.0.0.1:8081'"
echo ""

echo "5️⃣ Verbose scan for detailed output:"
echo "   ./target/release/rust_sqli_scanner -u 'http://example.com' -v"
echo ""

echo "⚠️  Important Reminders:"
echo "========================"
echo "• Start Burp Suite and configure proxy on 127.0.0.1:8080"
echo "• Turn OFF interception in Burp Suite"
echo "• Only test applications you own or have permission to test"
echo "• Monitor requests in Burp Suite's HTTP History"
echo "• Check Target tab in Burp Suite for site map"
echo ""

echo "📊 What the scanner detects:"
echo "============================"
echo "SQL Injection:"
echo "  • Error-based injection (MySQL, PostgreSQL, Oracle, MSSQL errors)"
echo "  • Boolean-based blind injection (OR '1'='1 conditions)"
echo "  • Union-based injection (UNION SELECT attempts)"
echo "  • Time-based blind injection (SLEEP, WAITFOR DELAY)"
echo ""
echo "Cross-Site Scripting (XSS):"
echo "  • Reflected XSS via GET/POST parameters"
echo "  • Script tag injection (<script>alert('XSS')</script>)"
echo "  • Event handler injection (onerror, onload, onfocus)"
echo "  • DOM manipulation attempts"
echo ""

echo "📁 Project Structure:"
echo "===================="
echo "  src/"
echo "  ├── main.rs              # Main application and CLI"
echo "  ├── proxy.rs             # Burp Suite proxy client"
echo "  ├── sql_injection.rs     # SQL injection scanner"
echo "  ├── xss_scanner.rs       # XSS vulnerability scanner"
echo "  └── response_analyzer.rs # HTTP response analysis"
echo ""
echo "  Configuration files:"
echo "  ├── Cargo.toml           # Rust dependencies"
echo "  ├── README.md            # Detailed documentation"
echo "  ├── BURP_SETUP.md        # Burp Suite configuration guide"
echo "  └── test_scanner.sh      # Automated testing script"
echo ""

echo "🚀 Ready to scan! Start Burp Suite and run your tests."
echo "📖 For detailed setup instructions, see: BURP_SETUP.md"