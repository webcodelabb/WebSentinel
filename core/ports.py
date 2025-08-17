#!/usr/bin/env python3
"""
Port Scanning Module
"""

import socket
import threading
import time
from urllib.parse import urlparse
from utils.formatter import Formatter

class PortScanner:
    """Scan for open ports on target"""
    
    def __init__(self, target_url, timeout=3, max_threads=50):
        self.target_url = target_url
        self.timeout = timeout
        self.max_threads = max_threads
        self.open_ports = []
        self.scanned_ports = 0
        self.total_ports = 0
        
        # Parse target
        if not target_url.startswith(('http://', 'https://')):
            target_url = 'https://' + target_url
        
        parsed = urlparse(target_url)
        self.host = parsed.hostname or parsed.netloc
        
        # Common ports to scan
        self.common_ports = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            993: 'IMAP SSL',
            995: 'POP3 SSL',
            1433: 'MSSQL',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            5900: 'VNC',
            6379: 'Redis',
            8080: 'HTTP Alt',
            8443: 'HTTPS Alt',
            9000: 'Web Alternative'
        }
    
    def scan_port(self, port):
        """Scan a single port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.host, port))
            sock.close()
            
            if result == 0:
                service = self.common_ports.get(port, 'Unknown')
                self.open_ports.append({
                    'port': port,
                    'service': service,
                    'status': 'open'
                })
                return True
            return False
        except Exception:
            return False
        finally:
            self.scanned_ports += 1
    
    def scan_ports(self, ports=None):
        """Scan multiple ports"""
        if ports is None:
            ports = list(self.common_ports.keys())
        
        self.total_ports = len(ports)
        self.open_ports = []
        self.scanned_ports = 0
        
        print(f"{Formatter.section('Port Scanning')}")
        print(f"{Formatter.info(f'Scanning {self.host} on {self.total_ports} ports...')}")
        
        # Use threading for faster scanning
        threads = []
        for port in ports:
            thread = threading.Thread(target=self.scan_port, args=(port,))
            thread.daemon = True
            threads.append(thread)
            thread.start()
            
            # Limit concurrent threads
            if len(threads) >= self.max_threads:
                for t in threads:
                    t.join()
                threads = []
        
        # Wait for remaining threads
        for thread in threads:
            thread.join()
        
        # Generate report
        if self.open_ports:
            open_ports_str = ', '.join([f"{p['port']}({p['service']})" for p in self.open_ports])
            message = f"Found {len(self.open_ports)} open ports: {open_ports_str}"
            status = 'warning' if len(self.open_ports) > 5 else 'success'
        else:
            message = "No open ports found"
            status = 'success'
        
        return {
            'status': status,
            'message': message,
            'details': {
                'open_ports': self.open_ports,
                'total_scanned': self.scanned_ports,
                'host': self.host
            }
        }
    
    def quick_scan(self):
        """Quick scan of most common ports"""
        common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9000]
        return self.scan_ports(common_ports)
    
    def full_scan(self):
        """Full scan of all common ports"""
        return self.scan_ports()
    
    def custom_scan(self, port_list):
        """Scan custom list of ports"""
        try:
            ports = [int(p) for p in port_list.split(',')]
            return self.scan_ports(ports)
        except ValueError:
            return {
                'status': 'error',
                'message': 'Invalid port list format. Use comma-separated numbers (e.g., 80,443,8080)',
                'details': {'error': 'Invalid port format'}
            } 