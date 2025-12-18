#!/bin/bash

# Script de test pour le scanner de vulnérabilités Rust
# Ce script teste le scanner sur différentes URL d'exemple

echo "🧪 Testing Rust Vulnerability Scanner"
echo "======================================"

# Vérifier si Burp Suite est en marche sur le port 8080
echo "🔍 Checking if Burp Suite proxy is running..."
if ! nc -z 127.0.0.1 8080 2>/dev/null; then
    echo "❌ Burp Suite proxy not detected on 127.0.0.1:8080"
    echo "   Please start Burp Suite and configure proxy on 127.0.0.1:8080"
    exit 1
fi

echo "✅ Burp Suite proxy detected"
echo ""

# Compiler le projet
echo "🔧 Building project..."
cargo build --release

if [ $? -ne 0 ]; then
    echo "❌ Build failed"
    exit 1
fi

echo "✅ Build successful"
echo ""

# URLs d'exemple pour les tests
# Note: Ces URLs sont des exemples et ne sont pas réellement vulnérables
URLS=(
    "http://testphp.vulnweb.com/search.php?test=query"
    "http://testphp.vulnweb.com/artists.php?artist=1"
    "http://httpbin.org/get?param=test"
)

# Test SQL Injection
echo "🗃️ Testing SQL Injection detection..."
echo "======================================"
for url in "${URLS[@]}"; do
    echo ""
    echo "Testing: $url"
    echo "Command: cargo run -- -u \"$url\" -s sql"
    
    # Délai pour éviter de surcharger les serveurs de test
    sleep 2
    
    # Décommenter la ligne suivante pour exécuter les tests réels
    # cargo run -- -u "$url" -s sql
    
    echo "⏭️ Skipped (uncomment to run actual test)"
done

echo ""
echo ""

# Test XSS
echo "🌐 Testing XSS detection..."
echo "==========================="
for url in "${URLS[@]}"; do
    echo ""
    echo "Testing: $url"
    echo "Command: cargo run -- -u \"$url\" -s xss"
    
    # Délai pour éviter de surcharger les serveurs de test
    sleep 2
    
    # Décommenter la ligne suivante pour exécuter les tests réels
    # cargo run -- -u "$url" -s xss
    
    echo "⏭️ Skipped (uncomment to run actual test)"
done

echo ""
echo ""

# Test complet avec sauvegarde
echo "🚀 Testing complete scan with output..."
echo "======================================"
test_url="http://httpbin.org/get?id=1"
output_file="test_results_$(date +%Y%m%d_%H%M%S).json"

echo "Testing: $test_url"
echo "Output file: $output_file"
echo "Command: cargo run -- -u \"$test_url\" -o \"$output_file\" -v"

# Décommenter la ligne suivante pour exécuter le test réel
# cargo run -- -u "$test_url" -o "$output_file" -v

echo "⏭️ Skipped (uncomment to run actual test)"

echo ""
echo "📝 Test script completed!"
echo ""
echo "💡 To run actual tests:"
echo "   1. Ensure Burp Suite is running on 127.0.0.1:8080"
echo "   2. Uncomment the 'cargo run' commands in this script"
echo "   3. Run the script again: ./test_scanner.sh"
echo ""
echo "⚠️  Remember: Only test on applications you own or have permission to test!"