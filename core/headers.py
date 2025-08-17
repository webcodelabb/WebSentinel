#!/usr/bin/env python3
"""
HTTP Headers Security Analysis Module
"""

import requests
from urllib.parse import urlparse
from utils.formatter import Formatter

class HeadersScanner:
    """Analyze HTTP headers for security vulnerabilities"""
    
    def __init__(self, target_url, timeout=10, verify_ssl=True):
        self.target_url = target_url
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.session = requests.Session()
        
        if not verify_ssl:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    
    def scan_headers(self):
        """Scan HTTP headers for security issues"""
        try:
            # Normalize URL
            if not self.target_url.startswith(('http://', 'https://')):
                self.target_url = 'https://' + self.target_url
            
            print(f"{Formatter.section('HTTP Headers Analysis')}")
            
            # Make request
            response = self.session.get(
                self.target_url, 
                timeout=self.timeout, 
                verify=self.verify_ssl,
                allow_redirects=True
            )
            
            headers = response.headers
            issues = []
            recommendations = []
            
            # Check for security headers
            security_headers = {
                'Strict-Transport-Security': 'HSTS',
                'X-Frame-Options': 'Clickjacking Protection',
                'X-Content-Type-Options': 'MIME Type Sniffing Protection',
                'X-XSS-Protection': 'XSS Protection',
                'Content-Security-Policy': 'CSP',
                'Referrer-Policy': 'Referrer Policy',
                'Permissions-Policy': 'Permissions Policy',
                'X-Permitted-Cross-Domain-Policies': 'Cross-Domain Policy'
            }
            
            missing_headers = []
            present_headers = []
            
            for header, description in security_headers.items():
                if header in headers:
                    present_headers.append(f"{description} ({header})")
                else:
                    missing_headers.append(f"{description} ({header})")
                    issues.append(f"Missing {description}")
                    recommendations.append(f"Add {header} header")
            
            # Check for dangerous headers
            dangerous_headers = {
                'Server': 'Information Disclosure',
                'X-Powered-By': 'Technology Disclosure',
                'X-AspNet-Version': 'Framework Disclosure',
                'X-AspNetMvc-Version': 'Framework Disclosure'
            }
            
            exposed_info = []
            for header, description in dangerous_headers.items():
                if header in headers:
                    exposed_info.append(f"{description}: {headers[header]}")
                    issues.append(f"Exposed {description}")
                    recommendations.append(f"Remove or modify {header} header")
            
            # Check for HTTPS redirect
            if response.url.startswith('https://') and self.target_url.startswith('http://'):
                present_headers.append("HTTPS Redirect (Good)")
            elif self.target_url.startswith('http://'):
                issues.append("No HTTPS redirect")
                recommendations.append("Implement HTTPS redirect")
            
            # Generate report
            result = {
                'status': 'success' if not issues else 'warning',
                'message': '',
                'details': {
                    'present_headers': present_headers,
                    'missing_headers': missing_headers,
                    'exposed_info': exposed_info,
                    'issues': issues,
                    'recommendations': recommendations
                }
            }
            
            # Format message
            if present_headers:
                result['message'] += f"Present: {', '.join(present_headers[:3])}"
                if len(present_headers) > 3:
                    result['message'] += f" and {len(present_headers) - 3} more"
            
            if missing_headers:
                if result['message']:
                    result['message'] += " | "
                result['message'] += f"Missing: {', '.join(missing_headers[:3])}"
                if len(missing_headers) > 3:
                    result['message'] += f" and {len(missing_headers) - 3} more"
            
            if exposed_info:
                if result['message']:
                    result['message'] += " | "
                result['message'] += f"Exposed: {', '.join(exposed_info[:2])}"
                if len(exposed_info) > 2:
                    result['message'] += f" and {len(exposed_info) - 2} more"
            
            if not result['message']:
                result['message'] = "All security headers properly configured"
            
            return result
            
        except requests.exceptions.SSLError:
            return {
                'status': 'error',
                'message': 'SSL certificate verification failed',
                'details': {'error': 'SSL Error'}
            }
        except requests.exceptions.ConnectionError:
            return {
                'status': 'error',
                'message': 'Connection failed - check if target is reachable',
                'details': {'error': 'Connection Error'}
            }
        except requests.exceptions.Timeout:
            return {
                'status': 'error',
                'message': 'Request timed out',
                'details': {'error': 'Timeout'}
            }
        except Exception as e:
            return {
                'status': 'error',
                'message': f'Unexpected error: {str(e)}',
                'details': {'error': str(e)}
            }
    
    def get_headers_info(self):
        """Get detailed headers information"""
        try:
            response = self.session.get(
                self.target_url, 
                timeout=self.timeout, 
                verify=self.verify_ssl
            )
            
            headers_info = {}
            for header, value in response.headers.items():
                headers_info[header] = value
            
            return headers_info
        except Exception as e:
            return {'error': str(e)} 