#!/usr/bin/env python3
"""
Formatter utilities for WebSentinel CLI output
"""

import colorama
from colorama import Fore, Back, Style
from datetime import datetime
import json

# Initialize colorama for cross-platform color support
colorama.init(autoreset=True)

class Formatter:
    """Handles formatting and color output for CLI"""
    
    @staticmethod
    def success(message):
        """Format success message with green color"""
        return f"{Fore.GREEN}[✓] {message}{Style.RESET_ALL}"
    
    @staticmethod
    def warning(message):
        """Format warning message with yellow color"""
        return f"{Fore.YELLOW}[!] {message}{Style.RESET_ALL}"
    
    @staticmethod
    def error(message):
        """Format error message with red color"""
        return f"{Fore.RED}[✗] {message}{Style.RESET_ALL}"
    
    @staticmethod
    def info(message):
        """Format info message with blue color"""
        return f"{Fore.BLUE}[+] {message}{Style.RESET_ALL}"
    
    @staticmethod
    def header(message):
        """Format header message with bold cyan"""
        return f"{Fore.CYAN}{Style.BRIGHT}{'='*50}\n{message}\n{'='*50}{Style.RESET_ALL}"
    
    @staticmethod
    def section(message):
        """Format section header"""
        return f"{Fore.MAGENTA}{Style.BRIGHT}▶ {message}{Style.RESET_ALL}"
    
    @staticmethod
    def table_row(key, value, status="info"):
        """Format a table row with key-value pair"""
        if status == "success":
            status_icon = f"{Fore.GREEN}✓"
        elif status == "warning":
            status_icon = f"{Fore.YELLOW}!"
        elif status == "error":
            status_icon = f"{Fore.RED}✗"
        else:
            status_icon = f"{Fore.BLUE}•"
        
        return f"{status_icon} {Fore.WHITE}{key}:{Style.RESET_ALL} {value}"
    
    @staticmethod
    def print_banner():
        """Print WebSentinel banner"""
        banner = f"""
{Fore.CYAN}{Style.BRIGHT}
██     ██ ███████ ███████ ███████ ████████ ███████ ██ ██████ ███████ ██      
██     ██ ██      ██      ██         ██    ██      ██ ██   ██ ██      ██      
██  █  ██ ███████ ███████ █████      ██    █████   ██ ██████ █████   ██      
██ ███ ██      ██      ██ ██         ██    ██      ██ ██   ██ ██      ██      
 ███ ███  ███████ ███████ ███████    ██    ███████ ██ ██   ██ ███████ ███████ 
{Style.RESET_ALL}
{Fore.YELLOW}Web Vulnerability Scanner{Style.RESET_ALL}
{Fore.GREEN}Version 1.0.0{Style.RESET_ALL}
"""
        print(banner)
    
    @staticmethod
    def print_summary(results):
        """Print scan summary"""
        print(f"\n{Formatter.header('SCAN SUMMARY')}")
        
        # Count findings
        total_checks = len(results)
        passed = sum(1 for r in results.values() if r.get('status') == 'success')
        warnings = sum(1 for r in results.values() if r.get('status') == 'warning')
        errors = sum(1 for r in results.values() if r.get('status') == 'error')
        
        print(f"{Formatter.info(f'Total Checks: {total_checks}')}")
        print(f"{Formatter.success(f'Passed: {passed}')}")
        print(f"{Formatter.warning(f'Warnings: {warnings}')}")
        print(f"{Formatter.error(f'Errors: {errors}')}")
        
        # Print detailed results
        for check_name, result in results.items():
            status = result.get('status', 'info')
            message = result.get('message', 'No details available')
            print(f"{Formatter.table_row(check_name, message, status)}")
    
    @staticmethod
    def export_json(results, filename):
        """Export results to JSON file"""
        export_data = {
            'scan_timestamp': datetime.now().isoformat(),
            'results': results
        }
        
        try:
            with open(filename, 'w') as f:
                json.dump(export_data, f, indent=2)
            print(f"{Formatter.success(f'Results exported to {filename}')}")
        except Exception as e:
            print(f"{Formatter.error(f'Failed to export results: {e}')}")
    
    @staticmethod
    def print_progress(current, total, description=""):
        """Print progress bar"""
        percentage = (current / total) * 100
        bar_length = 30
        filled_length = int(bar_length * current // total)
        bar = '█' * filled_length + '-' * (bar_length - filled_length)
        
        print(f"\r{Fore.CYAN}[{bar}] {percentage:.1f}% {description}", end='', flush=True)
        
        if current == total:
            print()  # New line when complete 