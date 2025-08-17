# WebSentinel 🔍

A powerful Python-based CLI tool for web vulnerability scanning and security assessment.

## Features

- 🔒 **HTTP Headers Analysis** - Check for security headers (HSTS, CSP, X-Frame-Options, etc.)
- 🌐 **Port Scanning** - Scan common ports (80, 443, 21, 22, 3306, etc.)
- 🔐 **SSL/TLS Certificate Validation** - Check certificate validity and expiration
- 📡 **DNS Analysis** - Analyze DNS records and configurations
- 🔍 **Subdomain Enumeration** - Discover subdomains
- 🏠 **CMS Detection** - Detect WordPress, Joomla, Drupal, and other CMS
- 🛡️ **WAF Detection** - Identify Web Application Firewalls
- 📊 **Comprehensive Reporting** - Export results to JSON/PDF

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/websentinel.git
cd websentinel

# Install dependencies
pip install -r requirements.txt
```

## Usage

### Basic Scan
```bash
python scanner.py --target https://example.com
```

### Advanced Options
```bash
# Scan with specific ports
python scanner.py --target https://example.com --ports 80,443,8080

# Export results to JSON
python scanner.py --target https://example.com --output results.json

# Verbose output
python scanner.py --target https://example.com --verbose

# Skip SSL verification (for testing)
python scanner.py --target https://example.com --no-ssl-verify
```

## Sample Output

```
[+] Target: example.com
[✓] SSL: Valid | Expires in 89 days
[!] HTTP Headers: Missing X-Frame-Options, X-Content-Type-Options
[✓] Ports Open: 80, 443
[✓] CMS: WordPress Detected
[✓] DNS Records: A, MX, TXT found
[!] WAF: Cloudflare detected
```

## Project Structure

```
websentinel/
├── scanner.py              # CLI entrypoint
├── core/
│   ├── __init__.py
│   ├── headers.py          # HTTP headers analysis
│   ├── ports.py            # Port scanning
│   ├── ssl.py              # SSL/TLS certificate checks
│   ├── dns.py              # DNS analysis
│   ├── cms_detector.py     # CMS detection
│   └── waf_detector.py     # WAF detection
├── utils/
│   ├── __init__.py
│   ├── formatter.py        # CLI formatting and colors
│   └── logger.py           # Logging utilities
├── requirements.txt
└── README.md
```

## Security Notice

⚠️ **Important**: This tool is for educational and authorized security testing purposes only. Always ensure you have permission to scan the target domain. Unauthorized scanning may be illegal in some jurisdictions.

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Tags

#infosec #security #python #web-security #vulnerability-scanner #cli-tool 