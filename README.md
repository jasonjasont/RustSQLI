# Rust Vulnerability Scanner

Un scanner de vulnérabilités développé en Rust pour détecter les failles SQL Injection et XSS, avec toutes les requêtes passant par un proxy Burp Suite.

##  Fonctionnalités

- **SQL Injection Detection**
  - Error-based SQL injection
  - Boolean-based blind SQL injection
  - Time-based blind SQL injection
  - Union-based SQL injection
  - Détection via patterns d'erreurs spécifiques

- **XSS (Cross-Site Scripting) Detection**
  - Reflected XSS via paramètres GET et POST
  - DOM-based XSS
  - Event handler injection
  - Script tag injection

- **Proxy Integration**
  - Toutes les requêtes passent par Burp Suite
  - Support des certificats auto-signés
  - Configuration flexible du proxy

- **Analyse Intelligente des Réponses**
  - Analyse des codes de statut HTTP (200, 401, 500, etc.)
  - Détection des changements de contenu
  - Patterns d'erreurs spécifiques aux bases de données
  - Analyse comparative avec baseline

## Installation

### Prérequis
- Rust 1.70+ installé
- Burp Suite configuré et en marche

### Compilation
```bash
cd /home/jason/Desktop/RustSQLI
cargo build --release
```

## Configuration Burp Suite

1. Démarrez Burp Suite
2. Configurez le proxy sur `127.0.0.1:8080` (par défaut)
3. Assurez-vous que l'interception est désactivée pour les tests automatiques

## Utilisation

### Scan complet (SQL Injection + XSS)
```bash
cargo run -- -u "http://example.com/vulnerable.php?id=1"
```

### Scan SQL Injection uniquement
```bash
cargo run -- -u "http://example.com/login.php" -s sql
```

### Scan XSS uniquement
```bash
cargo run -- -u "http://example.com/search.php" -s xss
```

### Avec proxy personnalisé
```bash
cargo run -- -u "http://target.com" -p "http://127.0.0.1:8081"
```

### Sauvegarder les résultats
```bash
cargo run -- -u "http://target.com" -o results.json
```

### Mode verbeux
```bash
cargo run -- -u "http://target.com" -v
```

## Options de ligne de commande

```
-u, --url <URL>           URL cible à tester (obligatoire)
-p, --proxy <PROXY>       URL du proxy Burp Suite (défaut: http://127.0.0.1:8080)
-s, --scan <TYPE>         Type de scan: sql, xss, all (défaut: all)
-o, --output <FILE>       Fichier de sortie JSON pour les résultats
-v, --verbose             Mode verbeux
-h, --help               Afficher l'aide
```

##  Types de Vulnérabilités Détectées

### SQL Injection
- **Error-based**: Détection via patterns d'erreurs MySQL, PostgreSQL, Oracle, MSSQL
- **Boolean-based**: Analyse des différences de réponses avec `OR '1'='1`
- **Union-based**: Test d'injection UNION SELECT
- **Time-based**: Détection via SLEEP() et WAITFOR DELAY

### XSS (Cross-Site Scripting)
- **Reflected XSS**: Injection dans paramètres GET/POST
- **DOM XSS**: Modification du DOM via JavaScript
- **Event Handlers**: `onerror`, `onload`, `onfocus`, etc.
- **Script Injection**: Balises `<script>`, `<iframe>`, `<svg>`

## Analyse des Réponses

Le scanner analyse intelligemment les réponses HTTP:

### Codes de Statut
- **200**: Réponse normale
- **401**: Non autorisé (possible bypass d'authentification)
- **500**: Erreur serveur (possible injection SQL)
- **502/503**: Erreurs de passerelle

### Analyse du Contenu
- Détection des patterns d'erreurs de base de données
- Comparaison avec une réponse baseline
- Calcul du ratio de changement de contenu
- Détection d'injection de code JavaScript

## Exemples de Tests

### Test sur application vulnérable
```bash
# Tester une application web locale vulnérable
cargo run -- -u "http://localhost/sqli/vulnerable.php?id=1"

# Tester un formulaire de recherche
cargo run -- -u "http://localhost/xss/search.php"
```

### Test avec paramètres spécifiques
```bash
# Test SQL injection sur un paramètre spécifique
cargo run -- -u "http://target.com/user.php?user_id=123&action=view" -s sql

# Test XSS sur un formulaire
cargo run -- -u "http://target.com/comment.php" -s xss
```

## Payloads Utilisés

### SQL Injection Payloads
- `'` - Test de quote simple
- `' OR '1'='1` - Boolean-based injection
- `'; WAITFOR DELAY '00:00:05'--` - Time-based (MSSQL)
- `' AND SLEEP(5)--` - Time-based (MySQL)
- `' UNION SELECT 1,2,3,4,5--` - Union-based
- `admin'--` - Comment bypass

### XSS Payloads
- `<script>alert('XSS')</script>` - Script basique
- `<img src=x onerror=alert('XSS')>` - Image avec onerror
- `<svg onload=alert('XSS')>` - SVG avec onload
- `<iframe src='javascript:alert("XSS")'></iframe>` - Iframe JavaScript

##  Format de Sortie JSON

```json
[
  {
    "vulnerability_type": "SQL Injection",
    "is_vulnerable": true,
    "details": [
      "SQL Injection detected with payload: '"
    ],
    "tested_url": "http://example.com/test.php?id=1",
    "payloads_tested": 8
  }
]
```

## Avertissements

- **Usage Légal Uniquement**: Utilisez cet outil uniquement sur des applications que vous possédez ou pour lesquelles vous avez une autorisation explicite de test.
- **Environnement de Test**: Recommandé pour les environnements de développement et de test.
- **Rate Limiting**: Le scanner n'implémente pas de limitation de débit, utilisez avec précaution.

## Contribution

Les contributions sont les bienvenues! N'hésitez pas à:
- Ajouter de nouveaux payloads
- Améliorer la détection de patterns
- Optimiser les performances
- Ajouter d'autres types de vulnérabilités

