#!/usr/bin/env python3
"""
WAF Detection Module
"""

import requests
import re
from utils.formatter import Formatter

class WAFDetector:
    """Detect Web Application Firewalls"""
    
    def __init__(self, target_url, timeout=10):
        self.target_url = target_url
        self.timeout = timeout
        self.session = requests.Session()
        
        # Normalize URL
        if not target_url.startswith(('http://', 'https://')):
            target_url = 'https://' + target_url
        
        self.base_url = target_url.rstrip('/')
    
    def detect_waf(self):
        """Detect WAF using various methods"""
        print(f"{Formatter.section('WAF Detection')}")
        
        waf_info = {
            'waf': None,
            'confidence': 0,
            'indicators': [],
            'details': {}
        }
        
        try:
            # Get response headers
            response = self.session.get(self.base_url, timeout=self.timeout)
            headers = response.headers
            
            # Check for WAF signatures in headers
            waf_result = self._check_header_signatures(headers)
            if waf_result['detected']:
                waf_info.update(waf_result)
                return self._format_waf_result(waf_info)
            
            # Check for WAF signatures in response body
            body_result = self._check_body_signatures(response.text)
            if body_result['detected']:
                waf_info.update(body_result)
                return self._format_waf_result(waf_info)
            
            # Check for WAF by testing blocked requests
            block_result = self._test_waf_blocking()
            if block_result['detected']:
                waf_info.update(block_result)
                return self._format_waf_result(waf_info)
            
            # No WAF detected
            return {
                'status': 'info',
                'message': 'No WAF detected',
                'details': {
                    'waf': None,
                    'confidence': 0,
                    'indicators': []
                }
            }
            
        except Exception as e:
            return {
                'status': 'error',
                'message': f'Failed to detect WAF: {str(e)}',
                'details': {'error': str(e)}
            }
    
    def _check_header_signatures(self, headers):
        """Check headers for WAF signatures"""
        indicators = []
        confidence = 0
        detected_waf = None
        
        # WAF signatures in headers
        waf_signatures = {
            'Cloudflare': [
                'cf-ray',
                'cf-cache-status',
                'cf-request-id',
                'cf-visitor',
                'server: cloudflare'
            ],
            'AWS WAF': [
                'x-amzn-waf',
                'x-amz-cf-id',
                'x-amz-cf-pop',
                'x-amz-cf-ray'
            ],
            'Akamai': [
                'x-akamai-transformed',
                'x-akamai-origin-hop',
                'server: akamai'
            ],
            'Imperva/Incapsula': [
                'x-iinfo',
                'x-cdn',
                'incap_ses',
                'visid_incap'
            ],
            'F5 BIG-IP': [
                'x-wa-info',
                'x-asg',
                'x-ajs',
                'bigip'
            ],
            'Barracuda': [
                'barra_counter_session',
                'barracuda_'
            ],
            'Citrix NetScaler': [
                'ns_',
                'citrix',
                'netscaler'
            ],
            'Sucuri': [
                'x-sucuri',
                'sucuri'
            ],
            'Fastly': [
                'x-fastly',
                'fastly-ssl',
                'fastly'
            ],
            'MaxCDN': [
                'x-cdn',
                'maxcdn'
            ]
        }
        
        for waf, signatures in waf_signatures.items():
            for signature in signatures:
                for header_name, header_value in headers.items():
                    if signature.lower() in header_name.lower() or signature.lower() in header_value.lower():
                        indicators.append(f"{waf} header signature: {signature}")
                        confidence += 25
                        detected_waf = waf
                        break
                if detected_waf:
                    break
            if detected_waf:
                break
        
        return {
            'detected': confidence >= 25,
            'waf': detected_waf,
            'confidence': confidence,
            'indicators': indicators
        }
    
    def _check_body_signatures(self, response_text):
        """Check response body for WAF signatures"""
        indicators = []
        confidence = 0
        detected_waf = None
        
        # WAF signatures in response body
        waf_body_signatures = {
            'Cloudflare': [
                'cloudflare',
                'ray id:',
                'cloudflare error',
                'please wait while we redirect you'
            ],
            'AWS WAF': [
                'aws waf',
                'request blocked',
                'access denied'
            ],
            'Imperva/Incapsula': [
                'incapsula',
                'incap_ses',
                'visid_incap'
            ],
            'F5 BIG-IP': [
                'big-ip',
                'bigip',
                'f5 networks'
            ],
            'Barracuda': [
                'barracuda',
                'barracuda networks'
            ],
            'Citrix NetScaler': [
                'netscaler',
                'citrix'
            ],
            'Sucuri': [
                'sucuri',
                'sucuri website firewall'
            ]
        }
        
        response_lower = response_text.lower()
        
        for waf, signatures in waf_body_signatures.items():
            for signature in signatures:
                if signature.lower() in response_lower:
                    indicators.append(f"{waf} body signature: {signature}")
                    confidence += 20
                    detected_waf = waf
                    break
            if detected_waf:
                break
        
        return {
            'detected': confidence >= 20,
            'waf': detected_waf,
            'confidence': confidence,
            'indicators': indicators
        }
    
    def _test_waf_blocking(self):
        """Test for WAF by sending suspicious requests"""
        indicators = []
        confidence = 0
        detected_waf = None
        
        # Test payloads that might trigger WAF
        test_payloads = [
            ("' OR '1'='1", "SQL Injection"),
            ("<script>alert('xss')</script>", "XSS"),
            ("../../../etc/passwd", "Path Traversal"),
            ("union select", "SQL Injection"),
            ("eval(", "Code Injection")
        ]
        
        for payload, attack_type in test_payloads:
            try:
                # Test in URL parameter
                test_url = f"{self.base_url}/?test={payload}"
                response = self.session.get(test_url, timeout=5)
                
                # Check for WAF block responses
                if response.status_code in [403, 406, 429, 503]:
                    indicators.append(f"WAF blocked {attack_type} payload")
                    confidence += 15
                
                # Check for WAF block page content
                block_indicators = [
                    'access denied',
                    'forbidden',
                    'blocked',
                    'security',
                    'firewall',
                    'protection'
                ]
                
                response_text = response.text.lower()
                for indicator in block_indicators:
                    if indicator in response_text:
                        indicators.append(f"WAF block page detected: {indicator}")
                        confidence += 10
                        break
                
                if confidence >= 25:
                    detected_waf = "Unknown WAF"
                    break
                    
            except Exception:
                continue
        
        return {
            'detected': confidence >= 25,
            'waf': detected_waf,
            'confidence': confidence,
            'indicators': indicators
        }
    
    def _format_waf_result(self, waf_info):
        """Format WAF detection result"""
        if waf_info['waf']:
            message = f"{waf_info['waf']} detected"
            message += f" - Confidence: {waf_info['confidence']}%"
            
            return {
                'status': 'success',
                'message': message,
                'details': waf_info
            }
        else:
            return {
                'status': 'info',
                'message': 'No WAF detected',
                'details': waf_info
            } 