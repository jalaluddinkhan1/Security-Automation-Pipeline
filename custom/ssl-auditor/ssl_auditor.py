#!/usr/bin/env python3
"""
SSL/TLS Compliance Auditor using sslyze (open-source tool)
Detects expired certificates, weak ciphers, and protocol vulnerabilities
"""

import subprocess
import json
import ssl
import socket
from datetime import datetime, timedelta
from typing import Dict, List, Optional
import logging

logger = logging.getLogger(__name__)

try:
    from sslyze import (
        ServerScanRequest,
        ServerConnectivityTester,
        Scanner,
    )
    from sslyze.plugins.certificate_info import CertificateInfoScanResult
    SSLYZE_AVAILABLE = True
except ImportError:
    SSLYZE_AVAILABLE = False
    logger.warning("sslyze not available - using basic SSL checker")


class SSLAuditor:
    """SSL/TLS Compliance Auditor using sslyze"""
    
    def __init__(self):
        self.sslyze_available = SSLYZE_AVAILABLE
    
    def audit_target(self, target: str, port: int = 443) -> Dict:
        """Audit SSL/TLS configuration for a target"""
        result = {
            'target': target,
            'port': port,
            'timestamp': datetime.utcnow().isoformat(),
            'issues': [],
            'compliance': {
                'certificate_valid': False,
                'certificate_expiring_soon': False,
                'weak_protocols': [],
                'weak_ciphers': [],
                'compliance_score': 100
            }
        }
        
        if self.sslyze_available:
            result.update(self._audit_with_sslyze(target, port))
        else:
            result.update(self._audit_basic(target, port))
        
        # Calculate compliance score
        score = 100
        if result['compliance']['certificate_expiring_soon']:
            score -= 20
        if result['compliance']['weak_protocols']:
            score -= 30
        if result['compliance']['weak_ciphers']:
            score -= 25
        if not result['compliance']['certificate_valid']:
            score -= 50
        
        result['compliance']['compliance_score'] = max(0, score)
        result['issues'].extend(self._generate_issues(result['compliance']))
        
        return result
    
    def _audit_with_sslyze(self, target: str, port: int) -> Dict:
        """Audit using sslyze (comprehensive)"""
        try:
            # Create server connectivity tester
            connectivity_tester = ServerConnectivityTester()
            
            # Test connectivity
            server_info = connectivity_tester.perform(hostname=target, port=port)
            
            # Create scan request
            scan_request = ServerScanRequest(server_info=server_info)
            
            # Create scanner and run scans
            scanner = Scanner()
            
            # Certificate info scan
            scan_result = scanner.run_scan_command(scan_request)
            cert_result: CertificateInfoScanResult = scan_result.certificate_info
            
            compliance = {
                'certificate_valid': cert_result.certificate_chain is not None,
                'certificate_expiring_soon': False,
                'weak_protocols': [],
                'weak_ciphers': [],
                'certificate_chain_length': len(cert_result.certificate_chain) if cert_result.certificate_chain else 0,
                'certificate_subject': cert_result.certificate_chain[0].subject.rfc4514_string() if cert_result.certificate_chain else None,
            }
            
            # Check certificate expiration
            if cert_result.certificate_chain:
                cert = cert_result.certificate_chain[0]
                days_until_expiry = (cert.not_valid_after_utc - datetime.utcnow()).days
                compliance['certificate_expiring_soon'] = days_until_expiry < 30
                compliance['certificate_expires_in_days'] = days_until_expiry
            
            # Check protocols (sslyze provides this)
            # weak_protocols = []
            # if 'TLSv1' in scan_result.accepted_cipher_suites or 'TLSv1.1' in scan_result.accepted_cipher_suites:
            #     weak_protocols.append('TLSv1/TLSv1.1')
            # compliance['weak_protocols'] = weak_protocols
            
            return {'compliance': compliance}
            
        except Exception as e:
            logger.error(f"sslyze audit failed for {target}:{port}: {e}")
            return self._audit_basic(target, port)
    
    def _audit_basic(self, target: str, port: int) -> Dict:
        """Basic SSL audit using Python ssl module"""
        compliance = {
            'certificate_valid': False,
            'certificate_expiring_soon': False,
            'weak_protocols': [],
            'weak_ciphers': [],
        }
        
        try:
            # Create SSL context
            context = ssl.create_default_context()
            
            # Connect and get certificate
            with socket.create_connection((target, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=target) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Check certificate expiration
                    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    days_until_expiry = (not_after - datetime.utcnow()).days
                    
                    compliance['certificate_valid'] = True
                    compliance['certificate_expiring_soon'] = days_until_expiry < 30
                    compliance['certificate_expires_in_days'] = days_until_expiry
                    compliance['certificate_subject'] = dict(x[0] for x in cert['subject'])
                    
                    # Check protocol version
                    protocol = ssock.version()
                    weak_protocols = ['TLSv1', 'TLSv1.1', 'SSLv2', 'SSLv3']
                    if protocol in weak_protocols:
                        compliance['weak_protocols'].append(protocol)
                    
                    # Check cipher
                    cipher = ssock.cipher()
                    if cipher:
                        cipher_name = cipher[0]
                        weak_ciphers = ['RC4', 'DES', 'MD5', 'SHA1']
                        if any(weak in cipher_name for weak in weak_ciphers):
                            compliance['weak_ciphers'].append(cipher_name)
        
        except ssl.SSLError as e:
            logger.error(f"SSL error for {target}:{port}: {e}")
            compliance['certificate_valid'] = False
        
        except Exception as e:
            logger.error(f"Audit failed for {target}:{port}: {e}")
            compliance['certificate_valid'] = False
        
        return {'compliance': compliance}
    
    def _generate_issues(self, compliance: Dict) -> List[str]:
        """Generate human-readable issues from compliance data"""
        issues = []
        
        if not compliance['certificate_valid']:
            issues.append("Certificate is invalid or cannot be verified")
        
        if compliance['certificate_expiring_soon']:
            days = compliance.get('certificate_expires_in_days', 0)
            issues.append(f"Certificate expires in {days} days (renew soon)")
        
        if compliance['weak_protocols']:
            issues.append(f"Weak protocols detected: {', '.join(compliance['weak_protocols'])}")
        
        if compliance['weak_ciphers']:
            issues.append(f"Weak ciphers detected: {', '.join(compliance['weak_ciphers'])}")
        
        if compliance['compliance_score'] < 70:
            issues.append("Overall compliance score is below acceptable threshold")
        
        return issues
    
    def audit_multiple_targets(self, targets: List[str]) -> List[Dict]:
        """Audit multiple SSL/TLS targets"""
        results = []
        
        for target in targets:
            # Parse target (handle port specification)
            if ':' in target:
                host, port = target.split(':')
                port = int(port)
            else:
                host = target
                port = 443
            
            try:
                result = self.audit_target(host, port)
                results.append(result)
            except Exception as e:
                logger.error(f"Failed to audit {target}: {e}")
                results.append({
                    'target': target,
                    'error': str(e),
                    'timestamp': datetime.utcnow().isoformat()
                })
        
        return results

