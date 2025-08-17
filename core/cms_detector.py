#!/usr/bin/env python3
"""
CMS Detection Module
"""

import requests
import re
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from utils.formatter import Formatter

class CMSDetector:
    """Detect Content Management Systems"""
    
    def __init__(self, target_url, timeout=10):
        self.target_url = target_url
        self.timeout = timeout
        self.session = requests.Session()
        
        # Normalize URL
        if not target_url.startswith(('http://', 'https://')):
            target_url = 'https://' + target_url
        
        self.base_url = target_url.rstrip('/')
    
    def detect_cms(self):
        """Detect CMS using various methods"""
        print(f"{Formatter.section('CMS Detection')}")
        
        cms_info = {
            'cms': None,
            'version': None,
            'confidence': 0,
            'indicators': [],
            'details': {}
        }
        
        try:
            # Get the main page
            response = self.session.get(self.base_url, timeout=self.timeout)
            html_content = response.text
            soup = BeautifulSoup(html_content, 'html.parser')
            
            # Check for WordPress
            wordpress_result = self._detect_wordpress(soup, html_content)
            if wordpress_result['detected']:
                cms_info.update(wordpress_result)
                return self._format_cms_result(cms_info)
            
            # Check for Joomla
            joomla_result = self._detect_joomla(soup, html_content)
            if joomla_result['detected']:
                cms_info.update(joomla_result)
                return self._format_cms_result(cms_info)
            
            # Check for Drupal
            drupal_result = self._detect_drupal(soup, html_content)
            if drupal_result['detected']:
                cms_info.update(drupal_result)
                return self._format_cms_result(cms_info)
            
            # Check for other CMS
            other_cms_result = self._detect_other_cms(soup, html_content)
            if other_cms_result['detected']:
                cms_info.update(other_cms_result)
                return self._format_cms_result(cms_info)
            
            # No CMS detected
            return {
                'status': 'info',
                'message': 'No common CMS detected',
                'details': {
                    'cms': None,
                    'version': None,
                    'confidence': 0,
                    'indicators': []
                }
            }
            
        except Exception as e:
            return {
                'status': 'error',
                'message': f'Failed to detect CMS: {str(e)}',
                'details': {'error': str(e)}
            }
    
    def _detect_wordpress(self, soup, html_content):
        """Detect WordPress"""
        indicators = []
        confidence = 0
        
        # Check for WordPress meta tags
        wp_meta = soup.find('meta', {'name': 'generator'})
        if wp_meta and 'wordpress' in wp_meta.get('content', '').lower():
            indicators.append("WordPress meta tag found")
            confidence += 30
        
        # Check for wp-content directory
        if 'wp-content' in html_content:
            indicators.append("wp-content directory found")
            confidence += 25
        
        # Check for wp-includes
        if 'wp-includes' in html_content:
            indicators.append("wp-includes directory found")
            confidence += 20
        
        # Check for WordPress version in meta
        version_match = re.search(r'WordPress\s+(\d+\.\d+\.?\d*)', html_content, re.IGNORECASE)
        if version_match:
            version = version_match.group(1)
            indicators.append(f"WordPress version {version} detected")
            confidence += 15
        
        # Check for WordPress admin link
        admin_link = soup.find('a', href=re.compile(r'/wp-admin'))
        if admin_link:
            indicators.append("WordPress admin link found")
            confidence += 10
        
        # Check for WordPress login page
        try:
            login_response = self.session.get(f"{self.base_url}/wp-login.php", timeout=5)
            if login_response.status_code == 200:
                indicators.append("WordPress login page accessible")
                confidence += 10
        except:
            pass
        
        return {
            'detected': confidence >= 30,
            'cms': 'WordPress' if confidence >= 30 else None,
            'version': version_match.group(1) if version_match else None,
            'confidence': confidence,
            'indicators': indicators
        }
    
    def _detect_joomla(self, soup, html_content):
        """Detect Joomla"""
        indicators = []
        confidence = 0
        
        # Check for Joomla meta tags
        joomla_meta = soup.find('meta', {'name': 'generator'})
        if joomla_meta and 'joomla' in joomla_meta.get('content', '').lower():
            indicators.append("Joomla meta tag found")
            confidence += 30
        
        # Check for Joomla directories
        if 'joomla' in html_content.lower():
            indicators.append("Joomla references found")
            confidence += 20
        
        # Check for Joomla version
        version_match = re.search(r'Joomla!\s*(\d+\.\d+\.?\d*)', html_content, re.IGNORECASE)
        if version_match:
            version = version_match.group(1)
            indicators.append(f"Joomla version {version} detected")
            confidence += 15
        
        # Check for Joomla admin
        try:
            admin_response = self.session.get(f"{self.base_url}/administrator", timeout=5)
            if admin_response.status_code == 200:
                indicators.append("Joomla admin accessible")
                confidence += 15
        except:
            pass
        
        return {
            'detected': confidence >= 30,
            'cms': 'Joomla' if confidence >= 30 else None,
            'version': version_match.group(1) if version_match else None,
            'confidence': confidence,
            'indicators': indicators
        }
    
    def _detect_drupal(self, soup, html_content):
        """Detect Drupal"""
        indicators = []
        confidence = 0
        
        # Check for Drupal meta tags
        drupal_meta = soup.find('meta', {'name': 'generator'})
        if drupal_meta and 'drupal' in drupal_meta.get('content', '').lower():
            indicators.append("Drupal meta tag found")
            confidence += 30
        
        # Check for Drupal directories
        if 'drupal' in html_content.lower():
            indicators.append("Drupal references found")
            confidence += 20
        
        # Check for Drupal version
        version_match = re.search(r'Drupal\s*(\d+\.\d+\.?\d*)', html_content, re.IGNORECASE)
        if version_match:
            version = version_match.group(1)
            indicators.append(f"Drupal version {version} detected")
            confidence += 15
        
        # Check for Drupal admin
        try:
            admin_response = self.session.get(f"{self.base_url}/admin", timeout=5)
            if admin_response.status_code == 200:
                indicators.append("Drupal admin accessible")
                confidence += 15
        except:
            pass
        
        return {
            'detected': confidence >= 30,
            'cms': 'Drupal' if confidence >= 30 else None,
            'version': version_match.group(1) if version_match else None,
            'confidence': confidence,
            'indicators': indicators
        }
    
    def _detect_other_cms(self, soup, html_content):
        """Detect other CMS"""
        indicators = []
        confidence = 0
        detected_cms = None
        
        # Check for various CMS signatures
        cms_signatures = {
            'Magento': ['magento', 'magento_version'],
            'Shopify': ['shopify', 'shopify.theme'],
            'WooCommerce': ['woocommerce', 'wc-'],
            'Squarespace': ['squarespace'],
            'Wix': ['wix', 'wixsite'],
            'Ghost': ['ghost'],
            'Hugo': ['hugo'],
            'Jekyll': ['jekyll'],
            'Gatsby': ['gatsby'],
            'Next.js': ['next', '__next'],
            'React': ['react', 'reactjs'],
            'Vue.js': ['vue', 'vuejs'],
            'Angular': ['angular', 'ng-']
        }
        
        for cms, signatures in cms_signatures.items():
            for signature in signatures:
                if signature.lower() in html_content.lower():
                    indicators.append(f"{cms} signature found")
                    confidence += 20
                    detected_cms = cms
                    break
            if detected_cms:
                break
        
        # Check for common frameworks
        framework_signatures = {
            'Laravel': ['laravel', 'csrf-token'],
            'Django': ['django', 'csrfmiddlewaretoken'],
            'Flask': ['flask'],
            'Express.js': ['express'],
            'ASP.NET': ['asp.net', 'aspnet'],
            'PHP': ['php', 'phpinfo'],
            'Ruby on Rails': ['rails', 'ruby']
        }
        
        for framework, signatures in framework_signatures.items():
            for signature in signatures:
                if signature.lower() in html_content.lower():
                    indicators.append(f"{framework} signature found")
                    confidence += 15
                    if not detected_cms:
                        detected_cms = framework
                    break
            if detected_cms:
                break
        
        return {
            'detected': confidence >= 20,
            'cms': detected_cms,
            'version': None,
            'confidence': confidence,
            'indicators': indicators
        }
    
    def _format_cms_result(self, cms_info):
        """Format CMS detection result"""
        if cms_info['cms']:
            message = f"{cms_info['cms']} detected"
            if cms_info['version']:
                message += f" (v{cms_info['version']})"
            message += f" - Confidence: {cms_info['confidence']}%"
            
            return {
                'status': 'success',
                'message': message,
                'details': cms_info
            }
        else:
            return {
                'status': 'info',
                'message': 'No CMS detected',
                'details': cms_info
            } 