import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin

# 1. Define the target URL (Using a safe test site or local environment)
TARGET_URL = "https://httpbin.org" 

def get_html(url):
    """Collects website request-response data (HTTP headers and HTML body)."""
    try:
        print(f"[+] Fetching target data from: {url}")
        response = requests.get(url, timeout=5)
        return response.text, response.headers
    except requests.exceptions.RequestException as e:
        print(f"[-] Error connecting to {url}: {e}")
        return None, None

def extract_forms(url, html_content):
    """Parses the HTML to find and preprocess input fields and forms."""
    soup = BeautifulSoup(html_content, 'html.parser')
    forms = soup.find_all('form')
    
    form_details = []
    for form in forms:
        action = form.attrs.get('action')
        method = form.attrs.get('method', 'get').lower()
        
        inputs = []
        for input_tag in form.find_all('input'):
            input_name = input_tag.attrs.get('name')
            input_type = input_tag.attrs.get('type', 'text')
            if input_name:
                inputs.append({'name': input_name, 'type': input_type})
                
        form_details.append({
            'action': action,
            'method': method,
            'inputs': inputs
        })
    return form_details

def check_security_headers(headers):
    """Applies rule-based testing to verify essential security headers."""
    vulnerabilities = []
    required_headers = ['X-Frame-Options', 'Content-Security-Policy', 'X-Content-Type-Options']
    
    for header in required_headers:
        if header not in headers:
            vulnerabilities.append({
                'type': 'Insecure Header Flaw',
                'severity': 'Low',
                'description': f"Missing critical security header: {header}"
            })
    return vulnerabilities
def check_xss(url, form, html_content):
    """Simulates an attack payload to check for Cross-Site Scripting vulnerabilities."""
    vulnerabilities = []
    payload = "<script>alert('XSS')</script>"
    action_url = urljoin(url, form['action'])
    
    data = {}
    for input_field in form['inputs']:
        if input_field['type'] in ['text', 'search', 'email']:
            data[input_field['name']] = payload
        else:
            data[input_field['name']] = 'test'
            
    try:
        if form['method'] == 'post':
            res = requests.post(action_url, data=data, timeout=5)
        else:
            res = requests.get(action_url, params=data, timeout=5)
            
        if payload in res.text:
            vulnerabilities.append({
                'type': 'Cross-Site Scripting (XSS) Flaw',
                'severity': 'High',
                'description': f"XSS payload reflected at {action_url} via parameter {data}"
            })
    except requests.exceptions.RequestException:
        pass
        
    return vulnerabilities
def generate_report(vulnerabilities):
    """Formats and prints the scanner's findings."""
    print("\n" + "="*45)
    print("         VULNERABILITY SCAN REPORT          ")
    print("="*45)
    
    if not vulnerabilities:
        print("[+] No basic flaws detected on the target surface.")
        return
        
    for index, vuln in enumerate(vulnerabilities, 1):
        print(f"\n[{index}] {vuln['type']} | Severity: {vuln['severity']}")
        print(f"    Details: {vuln['description']}")
    print("\n" + "="*45)

ddef run_scanner():
    html, headers = get_html(TARGET_URL)
    if not html:
        return
        
    all_vulnerabilities = []
    
    # Run Rule-Based Header Checks
    print("[+] Analyzing HTTP response headers...")
    header_vulns = check_security_headers(headers)
    all_vulnerabilities.extend(header_vulns)
    
    # Run Form Input Preprocessing
    forms = extract_forms(TARGET_URL, html)
    print(f"[+] Identified {len(forms)} input form(s) to process.")
    
    # Run XSS Payload Simulation
    print("[+] Simulating XSS attack payloads...")
    for form in forms:
        xss_vulns = check_xss(TARGET_URL, form, html)
        all_vulnerabilities.extend(xss_vulns)
        
    # Generate Final Output
    generate_report(all_vulnerabilities)

if __name__ == "__main__":
    run_scanner()