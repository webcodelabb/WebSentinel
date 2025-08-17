#!/usr/bin/env python3
"""
SSL/TLS Certificate Analysis Module
"""

import ssl
import socket
import datetime
from urllib.parse import urlparse
from utils.formatter import Formatter

class SSLScanner:
    """Analyze SSL/TLS certificates"""
    
    def __init__(self, target_url, timeout=10):
        self.target_url = target_url
        self.timeout = timeout
        
        # Parse target
        if not target_url.startswith(('http://', 'https://')):
            target_url = 'https://' + target_url
        
        parsed = urlparse(target_url)
        self.host = parsed.hostname or parsed.netloc
        self.port = parsed.port or 443
    
    def get_certificate_info(self):
        """Get detailed certificate information"""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.host) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()
                    
                    return {
                        'certificate': cert,
                        'cipher': cipher,
                        'version': version,
                        'success': True
                    }
        except Exception as e:
            return {
                'success': False,
                'error': str(e)
            }
    
    def analyze_certificate(self):
        """Analyze SSL certificate for security issues"""
        print(f"{Formatter.section('SSL/TLS Certificate Analysis')}")
        
        cert_info = self.get_certificate_info()
        
        if not cert_info['success']:
            return {
                'status': 'error',
                'message': f'Failed to retrieve certificate: {cert_info["error"]}',
                'details': {'error': cert_info['error']}
            }
        
        cert = cert_info['certificate']
        issues = []
        warnings = []
        info = []
        
        # Check certificate validity
        not_after = datetime.datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
        not_before = datetime.datetime.strptime(cert['notBefore'], '%b %d %H:%M:%S %Y %Z')
        now = datetime.datetime.now()
        
        days_until_expiry = (not_after - now).days
        
        if days_until_expiry < 0:
            issues.append("Certificate has expired")
        elif days_until_expiry < 30:
            warnings.append(f"Certificate expires in {days_until_expiry} days")
        else:
            info.append(f"Certificate valid for {days_until_expiry} more days")
        
        # Check certificate subject
        subject = dict(x[0] for x in cert['subject'])
        issuer = dict(x[0] for x in cert['issuer'])
        
        info.append(f"Subject: {subject.get('commonName', 'Unknown')}")
        info.append(f"Issuer: {issuer.get('commonName', 'Unknown')}")
        
        # Check for wildcard certificate
        if '*' in subject.get('commonName', ''):
            warnings.append("Wildcard certificate detected")
        
        # Check certificate strength
        if 'subjectAltName' in cert:
            san_count = len(cert['subjectAltName'])
            if san_count > 10:
                warnings.append(f"Certificate has {san_count} SAN entries")
        
        # Check TLS version
        version = cert_info['version']
        if version in ['TLSv1', 'TLSv1.1']:
            issues.append(f"Outdated TLS version: {version}")
        elif version == 'TLSv1.2':
            warnings.append(f"Consider upgrading to TLS 1.3: {version}")
        else:
            info.append(f"TLS version: {version}")
        
        # Check cipher strength
        cipher_name = cert_info['cipher'][0]
        cipher_bits = cert_info['cipher'][2]
        
        if cipher_bits < 128:
            issues.append(f"Weak cipher: {cipher_name} ({cipher_bits} bits)")
        elif cipher_bits < 256:
            warnings.append(f"Consider stronger cipher: {cipher_name} ({cipher_bits} bits)")
        else:
            info.append(f"Strong cipher: {cipher_name} ({cipher_bits} bits)")
        
        # Check for self-signed certificate
        if subject == issuer:
            warnings.append("Self-signed certificate detected")
        
        # Generate overall status
        if issues:
            status = 'error'
        elif warnings:
            status = 'warning'
        else:
            status = 'success'
        
        # Format message
        if info:
            message = info[0]
            if len(info) > 1:
                message += f" | {info[1]}"
        else:
            message = "Certificate analysis complete"
        
        if warnings:
            message += f" | Warnings: {len(warnings)}"
        if issues:
            message += f" | Issues: {len(issues)}"
        
        return {
            'status': status,
            'message': message,
            'details': {
                'valid_until': not_after.isoformat(),
                'days_until_expiry': days_until_expiry,
                'subject': subject,
                'issuer': issuer,
                'tls_version': version,
                'cipher': cipher_name,
                'cipher_bits': cipher_bits,
                'issues': issues,
                'warnings': warnings,
                'info': info
            }
        }
    
    def check_ssl_labs_grade(self):
        """Simulate SSL Labs grade check (basic implementation)"""
        cert_info = self.get_certificate_info()
        
        if not cert_info['success']:
            return 'F'
        
        score = 100
        issues = []
        
        # Check certificate expiry
        cert = cert_info['certificate']
        not_after = datetime.datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
        days_until_expiry = (not_after - datetime.datetime.now()).days
        
        if days_until_expiry < 0:
            score -= 50
            issues.append("Expired certificate")
        elif days_until_expiry < 30:
            score -= 10
            issues.append("Certificate expiring soon")
        
        # Check TLS version
        version = cert_info['version']
        if version in ['TLSv1', 'TLSv1.1']:
            score -= 30
            issues.append("Outdated TLS version")
        
        # Check cipher strength
        cipher_bits = cert_info['cipher'][2]
        if cipher_bits < 128:
            score -= 40
            issues.append("Weak cipher")
        
        # Determine grade
        if score >= 90:
            grade = 'A'
        elif score >= 80:
            grade = 'B'
        elif score >= 70:
            grade = 'C'
        elif score >= 60:
            grade = 'D'
        else:
            grade = 'F'
        
        return {
            'grade': grade,
            'score': score,
            'issues': issues
        } 