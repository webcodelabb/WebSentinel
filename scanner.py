#!/usr/bin/env python3
"""
WebSentinel - Web Vulnerability Scanner
Main CLI entry point
"""

import argparse
import sys
import time
from urllib.parse import urlparse

# Import core modules
from core.headers import HeadersScanner
from core.ports import PortScanner
from core.ssl import SSLScanner
from core.dns import DNSScanner
from core.cms_detector import CMSDetector
from core.waf_detector import WAFDetector

# Import utilities
from utils.formatter import Formatter
from utils.logger import Logger

class WebSentinel:
    """Main WebSentinel scanner class"""
    
    def __init__(self, target_url, options):
        self.target_url = target_url
        self.options = options
        self.logger = Logger(verbose=options.get('verbose', False))
        self.results = {}
        
        # Initialize scanners
        self.headers_scanner = HeadersScanner(
            target_url, 
            timeout=options.get('timeout', 10),
            verify_ssl=not options.get('no_ssl_verify', False)
        )
        
        self.port_scanner = PortScanner(
            target_url,
            timeout=options.get('timeout', 3)
        )
        
        self.ssl_scanner = SSLScanner(
            target_url,
            timeout=options.get('timeout', 10)
        )
        
        self.dns_scanner = DNSScanner(target_url)
        self.cms_detector = CMSDetector(target_url)
        self.waf_detector = WAFDetector(target_url)
    
    def run_scan(self):
        """Run the complete security scan"""
        start_time = time.time()
        
        # Print banner
        Formatter.print_banner()
        
        # Validate target
        if not self._validate_target():
            return False
        
        print(f"{Formatter.info(f'Starting scan of: {self.target_url}')}")
        print(f"{Formatter.info(f'Scan started at: {time.strftime("%Y-%m-%d %H:%M:%S")}')}")
        print()
        
        # Run all scans
        scan_modules = [
            ('HTTP Headers', self._scan_headers),
            ('Port Scanning', self._scan_ports),
            ('SSL/TLS Certificate', self._scan_ssl),
            ('DNS Analysis', self._scan_dns),
            ('CMS Detection', self._scan_cms),
            ('WAF Detection', self._scan_waf)
        ]
        
        for module_name, scan_func in scan_modules:
            try:
                print(f"{Formatter.section(f'Running {module_name}')}")
                result = scan_func()
                self.results[module_name] = result
                
                # Print result
                if result['status'] == 'success':
                    print(f"{Formatter.success(result['message'])}")
                elif result['status'] == 'warning':
                    print(f"{Formatter.warning(result['message'])}")
                elif result['status'] == 'error':
                    print(f"{Formatter.error(result['message'])}")
                else:
                    print(f"{Formatter.info(result['message'])}")
                
                print()
                
            except KeyboardInterrupt:
                print(f"\n{Formatter.warning('Scan interrupted by user')}")
                return False
            except Exception as e:
                error_msg = f"Error in {module_name}: {str(e)}"
                print(f"{Formatter.error(error_msg)}")
                self.results[module_name] = {
                    'status': 'error',
                    'message': error_msg,
                    'details': {'error': str(e)}
                }
                print()
        
        # Print summary
        scan_time = time.time() - start_time
        print(f"{Formatter.info(f'Scan completed in {scan_time:.2f} seconds')}")
        
        Formatter.print_summary(self.results)
        
        # Export results if requested
        if self.options.get('output'):
            Formatter.export_json(self.results, self.options['output'])
        
        return True
    
    def _validate_target(self):
        """Validate the target URL"""
        try:
            # Normalize URL
            if not self.target_url.startswith(('http://', 'https://')):
                self.target_url = 'https://' + self.target_url
            
            # Parse URL
            parsed = urlparse(self.target_url)
            if not parsed.hostname:
                print(f"{Formatter.error('Invalid target URL')}")
                return False
            
            return True
        except Exception as e:
            print(f"{Formatter.error(f'Invalid target URL: {str(e)}')}")
            return False
    
    def _scan_headers(self):
        """Scan HTTP headers"""
        return self.headers_scanner.scan_headers()
    
    def _scan_ports(self):
        """Scan ports"""
        if self.options.get('ports'):
            return self.port_scanner.custom_scan(self.options['ports'])
        else:
            return self.port_scanner.quick_scan()
    
    def _scan_ssl(self):
        """Scan SSL certificate"""
        return self.ssl_scanner.analyze_certificate()
    
    def _scan_dns(self):
        """Scan DNS records"""
        return self.dns_scanner.resolve_dns_records()
    
    def _scan_cms(self):
        """Detect CMS"""
        return self.cms_detector.detect_cms()
    
    def _scan_waf(self):
        """Detect WAF"""
        return self.waf_detector.detect_waf()

def parse_arguments():
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(
        description='WebSentinel - Web Vulnerability Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scanner.py --target example.com
  python scanner.py --target https://example.com --ports 80,443,8080
  python scanner.py --target example.com --output results.json --verbose
  python scanner.py --target example.com --no-ssl-verify
        """
    )
    
    parser.add_argument(
        '--target', '-t',
        required=True,
        help='Target URL or domain to scan'
    )
    
    parser.add_argument(
        '--ports', '-p',
        help='Comma-separated list of ports to scan (default: common ports)'
    )
    
    parser.add_argument(
        '--output', '-o',
        help='Export results to JSON file'
    )
    
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Enable verbose output'
    )
    
    parser.add_argument(
        '--no-ssl-verify',
        action='store_true',
        help='Skip SSL certificate verification'
    )
    
    parser.add_argument(
        '--timeout',
        type=int,
        default=10,
        help='Request timeout in seconds (default: 10)'
    )
    
    parser.add_argument(
        '--version',
        action='version',
        version='WebSentinel 1.0.0'
    )
    
    return parser.parse_args()

def main():
    """Main entry point"""
    try:
        # Parse arguments
        args = parse_arguments()
        
        # Convert args to options dict
        options = {
            'ports': args.ports,
            'output': args.output,
            'verbose': args.verbose,
            'no_ssl_verify': args.no_ssl_verify,
            'timeout': args.timeout
        }
        
        # Create scanner instance
        scanner = WebSentinel(args.target, options)
        
        # Run scan
        success = scanner.run_scan()
        
        # Exit with appropriate code
        sys.exit(0 if success else 1)
        
    except KeyboardInterrupt:
        print(f"\n{Formatter.warning('Scan interrupted by user')}")
        sys.exit(1)
    except Exception as e:
        print(f"{Formatter.error(f'Unexpected error: {str(e)}')}")
        sys.exit(1)

if __name__ == '__main__':
    main() 