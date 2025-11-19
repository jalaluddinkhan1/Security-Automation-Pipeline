#!/usr/bin/env python3
"""
Test NVD API Integration with Real API Key
"""

import os
import requests
import json
from datetime import datetime, timedelta

# Load API key from .env
api_key = None
if os.path.exists('.env'):
    with open('.env', 'r') as f:
        for line in f:
            if line.startswith('NVD_API_KEY='):
                api_key = line.split('=')[1].strip().strip('"')
                break

if not api_key:
    print("ERROR: NVD API key not found in .env file")
    exit(1)

print("="*70)
print("TESTING NVD API INTEGRATION")
print("="*70)
print(f"\nAPI Key: {api_key[:8]}...{api_key[-4:]}")
print("\nFetching recent CVEs from NVD API...\n")

# Query NVD API for recent CVEs
headers = {'apiKey': api_key}
end_date = datetime.utcnow()
start_date = end_date - timedelta(days=7)

params = {
    'lastModStartDate': start_date.strftime('%Y-%m-%dT%H:%M:%S.000'),
    'lastModEndDate': end_date.strftime('%Y-%m-%dT%H:%M:%S.000'),
    'resultsPerPage': 20  # Limit for testing
}

try:
    print(f"Requesting CVEs from {start_date.strftime('%Y-%m-%d')} to {end_date.strftime('%Y-%m-%d')}...")
    response = requests.get(
        'https://services.nvd.nist.gov/rest/json/cves/2.0',
        params=params,
        headers=headers,
        timeout=30
    )
    
    print(f"Response Status: {response.status_code}")
    
    if response.status_code == 200:
        data = response.json()
        cves = data.get('vulnerabilities', [])
        total_results = data.get('totalResults', 0)
        
        print(f"\nSUCCESS! Retrieved {len(cves)} CVEs (Total available: {total_results})")
        print("\nSample CVEs:")
        print("-" * 70)
        
        for i, cve_item in enumerate(cves[:5], 1):  # Show first 5
            cve_data = cve_item.get('cve', {})
            cve_id = cve_data.get('id', '')
            
            # Extract CVSS score
            cvss_score = 0.0
            cvss_severity = 'UNKNOWN'
            metrics = cve_data.get('metrics', {})
            
            if 'cvssMetricV31' in metrics and metrics['cvssMetricV31']:
                cvss_data = metrics['cvssMetricV31'][0].get('cvssData', {})
                cvss_score = cvss_data.get('baseScore', 0.0)
                cvss_severity = cvss_data.get('baseSeverity', 'UNKNOWN')
            elif 'cvssMetricV30' in metrics and metrics['cvssMetricV30']:
                cvss_data = metrics['cvssMetricV30'][0].get('cvssData', {})
                cvss_score = cvss_data.get('baseScore', 0.0)
                cvss_severity = cvss_data.get('baseSeverity', 'UNKNOWN')
            
            description = cve_data.get('descriptions', [{}])[0].get('value', 'N/A')[:80]
            
            print(f"{i}. {cve_id}")
            print(f"   Severity: {cvss_severity} (CVSS {cvss_score})")
            print(f"   Description: {description}...")
            print()
        
        if len(cves) > 5:
            print(f"   ... and {len(cves) - 5} more CVEs")
        
        print("="*70)
        print("NVD API Integration Test PASSED!")
        print("="*70)
        print("\nYour API key is working correctly.")
        print("   The pipeline can now fetch real CVE data from NVD.")
        print("\nStatistics:")
        print(f"   - CVEs in last 7 days: {total_results}")
        print(f"   - Retrieved in this test: {len(cves)}")
        print(f"   - API Response Time: {response.elapsed.total_seconds():.2f}s")
        print("="*70 + "\n")
        
        # Save sample to file
        with open('data/nvd-api-test-results.json', 'w') as f:
            json.dump({
                'timestamp': datetime.utcnow().isoformat(),
                'total_results': total_results,
                'cves_retrieved': len(cves),
                'sample_cves': cves[:10]
            }, f, indent=2)
        print("Sample results saved to: data/nvd-api-test-results.json\n")
        
    elif response.status_code == 403:
        print("ERROR: API key is invalid or rate limit exceeded")
        print("   Check your API key in .env file")
    else:
        print(f"ERROR: API returned status {response.status_code}")
        print(f"   Response: {response.text[:200]}")
        
except requests.exceptions.RequestException as e:
    print(f"ERROR: Failed to connect to NVD API")
    print(f"   {str(e)}")
    print("\nCheck your internet connection and try again.")

