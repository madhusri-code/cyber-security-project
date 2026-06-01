import os
import json
from urllib.parse import urljoin
import requests
from bs4 import BeautifulSoup

TARGET_URL = "http://localhost:8080/WebGoat"  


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
    soup = BeautifulSoup(html_content, "html.parser")
    forms = soup.find_all("form")

    form_details = []
    for form in forms:
        action = form.attrs.get("action", "")
        method = form.attrs.get("method", "get").lower()

        inputs = []
        for input_tag in form.find_all(["input", "textarea"]):
            input_name = input_tag.attrs.get("name")
            input_type = input_tag.attrs.get("type", "text")
            if input_name:
                inputs.append({"name": input_name, "type": input_type})

        form_details.append({"action": action, "method": method, "inputs": inputs, "raw_form": form})
    return form_details

def check_security_headers(headers):
    """Applies rule-based testing to verify essential security headers."""
    vulnerabilities = []
    required_headers = ["X-Frame-Options", "Content-Security-Policy", "X-Content-Type-Options"]

    for header in required_headers:
        if header not in headers:
            vulnerabilities.append(
                {
                    "type": "Insecure Header Flaw",
                    "severity": "Low",
                    "description": f"Missing critical security header: {header}",
                }
            )
    return vulnerabilities


def check_csrf(form_structure):
    """Checks if a form contains common anti-CSRF token signatures."""
    vulnerabilities = []
    has_token = False
    csrf_keywords = ["csrf", "xsrf", "token", "nonce"]

    for input_field in form_structure["inputs"]:
        if any(keyword in input_field["name"].lower() for keyword in csrf_keywords):
            has_token = True
            break

    if not has_token and form_structure["method"] == "post":
        vulnerabilities.append(
            {
                "type": "Cross-Site Request Forgery (CSRF)",
                "severity": "Medium",
                "description": f"Form acting on '{form_structure['action']}' lacks visible anti-CSRF tokens.",
            }
        )
    return vulnerabilities


def check_xss(base_url, form_structure):
    """Simulates attack payloads to check for Cross-Site Scripting vulnerabilities."""
    vulnerabilities = []
    payload = "<script>alert('XSS')</script>"
    action_url = urljoin(base_url, form_structure["action"])


    data = {}
    for input_field in form_structure["inputs"]:
        if input_field["type"] in ["text", "search", "email", "hidden"]:
            data[input_field["name"]] = payload
        else:
            data[input_field["name"]] = "test"

    try:
        if form_structure["method"] == "post":
            res = requests.post(action_url, data=data, timeout=5)
        else:
            res = requests.get(action_url, params=data, timeout=5)

        content_type = res.headers.get("Content-Type", "").lower()
        if payload in res.text and "text/html" in content_type:
            vulnerabilities.append(
                {
                    "type": "Cross-Site Scripting (XSS) Flaw",
                    "severity": "High",
                    "description": f"XSS payload reflected directly within raw HTML response from {action_url}",
                }
            )
    except requests.exceptions.RequestException:
        pass

    return vulnerabilities


def check_sqli(base_url, form_structure):
    """Simulates malicious payloads to check for basic SQL Injection flaws."""
    vulnerabilities = []
    payload = "' OR '1'='1"
    action_url = urljoin(base_url, form_structure["action"])

   
    sql_errors = [
        "you have an error in your sql syntax",
        "warning: mysql_fetch_array()",
        "unclosed quotation mark after the character string",
        "postgresql query failed",
        "oracledb_session",
    ]

    data = {}
    for input_field in form_structure["inputs"]:
        if input_field["type"] in ["text", "search", "email"]:
            data[input_field["name"]] = payload
        else:
            data[input_field["name"]] = "test"

    try:
        if form_structure["method"] == "post":
            res = requests.post(action_url, data=data, timeout=5)
        else:
            res = requests.get(action_url, params=data, timeout=5)

  
        for error in sql_errors:
            if error in res.text.lower():
                vulnerabilities.append(
                    {
                        "type": "SQL Injection (SQLi) Flaw",
                        "severity": "Critical",
                        "description": f"Database error indicator found pointing to potential SQLi at {action_url}",
                    }
                )
                break
    except requests.exceptions.RequestException:
        pass

    return vulnerabilities

def save_scan_results(vulnerabilities, output_file="scan_report.json"):
    """Fulfills the brief mandate to store findings to a database or filesystem."""
    try:
        with open(output_file, "w") as f:
            json.dump(vulnerabilities, f, indent=4)
        print(f"\n[+] Successfully saved scan records to filesystem: '{output_file}'")
    except IOError as e:
        print(f"\n[-] Failed to commit data records to filesystem: {e}")


def generate_report(vulnerabilities):
    """Formats and prints the structural severity report."""
    print("\n" + "=" * 55)
    print("                VULNERABILITY SCAN REPORT                ")
    print("=" * 55)

    if not vulnerabilities:
        print("[+] No basic vulnerabilities detected on the target surface.")
        return

    for index, vuln in enumerate(vulnerabilities, 1):
        print(f"\n[{index}] {vuln['type']} | Severity: {vuln['severity']}")
        print(f"    Details: {vuln['description']}")
    print("\n" + "=" * 55)

def run_scanner():
    html, headers = get_html(TARGET_URL)
    if not html:
        print("[-] Aborting scanner. Cannot acquire target surface.")
        return

    all_vulnerabilities = []

    print("[+] Analyzing HTTP response headers...")
    all_vulnerabilities.extend(check_security_headers(headers))

    forms = extract_forms(TARGET_URL, html)
    print(f"[+] Identified {len(forms)} input form(s) to process.")

    for form in forms:
       
        all_vulnerabilities.extend(check_csrf(form))
        
        all_vulnerabilities.extend(check_xss(TARGET_URL, form))
      
        all_vulnerabilities.extend(check_sqli(TARGET_URL, form))

    generate_report(all_vulnerabilities)
    save_scan_results(all_vulnerabilities)


if __name__ == "__main__":
    run_scanner()
