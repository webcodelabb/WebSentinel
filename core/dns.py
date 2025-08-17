#!/usr/bin/env python3
"""
DNS Analysis Module
"""

import dns.resolver
import dns.reversename
import socket
from urllib.parse import urlparse
from utils.formatter import Formatter

class DNSScanner:
    """Analyze DNS records and configurations"""
    
    def __init__(self, target_url):
        self.target_url = target_url
        
        # Parse target
        if not target_url.startswith(('http://', 'https://')):
            target_url = 'https://' + target_url
        
        parsed = urlparse(target_url)
        self.domain = parsed.hostname or parsed.netloc
    
    def resolve_dns_records(self):
        """Resolve various DNS record types"""
        print(f"{Formatter.section('DNS Analysis')}")
        
        results = {}
        issues = []
        warnings = []
        info = []
        
        # A Records
        try:
            a_records = dns.resolver.resolve(self.domain, 'A')
            results['A'] = [str(record) for record in a_records]
            info.append(f"A Records: {len(a_records)} found")
        except Exception as e:
            issues.append(f"Failed to resolve A records: {str(e)}")
        
        # AAAA Records (IPv6)
        try:
            aaaa_records = dns.resolver.resolve(self.domain, 'AAAA')
            results['AAAA'] = [str(record) for record in aaaa_records]
            info.append(f"AAAA Records: {len(aaaa_records)} found")
        except Exception:
            warnings.append("No AAAA records found (IPv6 not configured)")
        
        # MX Records
        try:
            mx_records = dns.resolver.resolve(self.domain, 'MX')
            results['MX'] = [str(record.exchange) for record in mx_records]
            info.append(f"MX Records: {len(mx_records)} found")
        except Exception:
            warnings.append("No MX records found")
        
        # TXT Records
        try:
            txt_records = dns.resolver.resolve(self.domain, 'TXT')
            results['TXT'] = [str(record) for record in txt_records]
            info.append(f"TXT Records: {len(txt_records)} found")
        except Exception:
            warnings.append("No TXT records found")
        
        # NS Records
        try:
            ns_records = dns.resolver.resolve(self.domain, 'NS')
            results['NS'] = [str(record) for record in ns_records]
            info.append(f"NS Records: {len(ns_records)} found")
            
            # Check for single nameserver
            if len(ns_records) < 2:
                warnings.append("Single nameserver detected (redundancy recommended)")
        except Exception as e:
            issues.append(f"Failed to resolve NS records: {str(e)}")
        
        # CNAME Records
        try:
            cname_records = dns.resolver.resolve(self.domain, 'CNAME')
            results['CNAME'] = [str(record) for record in cname_records]
            info.append(f"CNAME Records: {len(cname_records)} found")
        except Exception:
            # CNAME not found is normal for apex domains
            pass
        
        # SOA Records
        try:
            soa_records = dns.resolver.resolve(self.domain, 'SOA')
            results['SOA'] = [str(record) for record in soa_records]
            info.append("SOA Record found")
        except Exception as e:
            issues.append(f"Failed to resolve SOA record: {str(e)}")
        
        # Check for SPF record
        spf_found = False
        if 'TXT' in results:
            for txt_record in results['TXT']:
                if txt_record.startswith('"v=spf1'):
                    spf_found = True
                    info.append("SPF record found")
                    break
        
        if not spf_found:
            warnings.append("No SPF record found (email spoofing protection)")
        
        # Check for DMARC record
        try:
            dmarc_domain = f"_dmarc.{self.domain}"
            dmarc_records = dns.resolver.resolve(dmarc_domain, 'TXT')
            results['DMARC'] = [str(record) for record in dmarc_records]
            info.append("DMARC record found")
        except Exception:
            warnings.append("No DMARC record found (email authentication)")
        
        # Check for DKIM record (basic check)
        dkim_found = False
        if 'TXT' in results:
            for txt_record in results['TXT']:
                if 'dkim' in txt_record.lower():
                    dkim_found = True
                    info.append("DKIM record found")
                    break
        
        if not dkim_found:
            warnings.append("No DKIM record found (email authentication)")
        
        # Reverse DNS lookup
        if 'A' in results:
            try:
                reverse_ip = socket.gethostbyaddr(results['A'][0])
                results['PTR'] = reverse_ip[0]
                info.append("Reverse DNS lookup successful")
            except Exception:
                warnings.append("Reverse DNS lookup failed")
        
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
            message = "DNS analysis complete"
        
        if warnings:
            message += f" | Warnings: {len(warnings)}"
        if issues:
            message += f" | Issues: {len(issues)}"
        
        return {
            'status': status,
            'message': message,
            'details': {
                'records': results,
                'issues': issues,
                'warnings': warnings,
                'info': info,
                'domain': self.domain
            }
        }
    
    def check_dns_sec(self):
        """Check for DNSSEC configuration"""
        try:
            # Try to resolve DNSSEC records
            dns.resolver.resolve(self.domain, 'DNSKEY')
            return {
                'status': 'success',
                'message': 'DNSSEC is configured',
                'details': {'dnssec': True}
            }
        except Exception:
            return {
                'status': 'warning',
                'message': 'DNSSEC not configured',
                'details': {'dnssec': False}
            }
    
    def enumerate_subdomains(self):
        """Basic subdomain enumeration using common subdomains"""
        common_subdomains = [
            'www', 'mail', 'ftp', 'admin', 'blog', 'dev', 'test', 'staging',
            'api', 'cdn', 'static', 'img', 'images', 'media', 'support',
            'help', 'docs', 'wiki', 'forum', 'shop', 'store', 'app',
            'mobile', 'm', 'secure', 'login', 'auth', 'dashboard'
        ]
        
        found_subdomains = []
        
        print(f"{Formatter.info('Enumerating subdomains...')}")
        
        for subdomain in common_subdomains:
            try:
                full_domain = f"{subdomain}.{self.domain}"
                dns.resolver.resolve(full_domain, 'A')
                found_subdomains.append(full_domain)
            except Exception:
                continue
        
        if found_subdomains:
            return {
                'status': 'info',
                'message': f"Found {len(found_subdomains)} subdomains",
                'details': {
                    'subdomains': found_subdomains,
                    'total_found': len(found_subdomains)
                }
            }
        else:
            return {
                'status': 'info',
                'message': "No common subdomains found",
                'details': {
                    'subdomains': [],
                    'total_found': 0
                }
            } 