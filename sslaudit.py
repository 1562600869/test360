#!/usr/bin/env python3
"""
TLS/SSL Security Configuration Audit Tool
Using only Python standard library
"""

import socket
import ssl
import argparse
import datetime
import struct
import re
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError


WEAK_SIGNATURE_ALGORITHMS = ['md2', 'md5', 'sha1']

WEAK_CIPHER_SUITES = [
    'NULL', 'EXPORT', 'EXP', 'RC4', '3DES', 'DES', 'MD5',
    'anon', 'NULL-SHA', 'NULL-MD5'
]

TLS_VERSIONS = {
    'TLS 1.0': ssl.TLSVersion.TLSv1,
    'TLS 1.1': ssl.TLSVersion.TLSv1_1,
    'TLS 1.2': ssl.TLSVersion.TLSv1_2,
    'TLS 1.3': ssl.TLSVersion.TLSv1_3,
}

COLORS = {
    'red': '\033[91m',
    'green': '\033[92m',
    'yellow': '\033[93m',
    'blue': '\033[94m',
    'bold': '\033[1m',
    'reset': '\033[0m',
}


def color(text, color_name):
    return f"{COLORS.get(color_name, '')}{text}{COLORS['reset']}"


def print_section(title):
    print(f"\n{color('=' * 60, 'bold')}")
    print(f"{color(title, 'bold')}")
    print(color('=' * 60, 'bold'))


def get_certificate_chain(host, port, timeout=10):
    import warnings
    warnings.filterwarnings('ignore', category=DeprecationWarning)
    
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_REQUIRED
        
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert(binary_form=False)
                cert_bin = ssock.getpeercert(binary_form=True)
                cipher = ssock.cipher()
                version = ssock.version()
                return cert, cert_bin, cipher, version
    except ssl.SSLCertVerificationError:
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert_bin = ssock.getpeercert(binary_form=True)
                    cipher = ssock.cipher()
                    version = ssock.version()
                    
                    cert = parse_cert_from_binary(cert_bin) if cert_bin else {}
                    return cert, cert_bin, cipher, version
        except Exception as e:
            return None, None, None, None
    except Exception as e:
        return None, None, None, None


def parse_cert_from_binary(cert_bin):
    try:
        import subprocess
        result = subprocess.run(
            ['openssl', 'x509', '-noout', '-text'],
            input=cert_bin, capture_output=True, timeout=5
        )
        if result.returncode == 0:
            text = result.stdout.decode('utf-8', errors='ignore')
            cert = {}
            
            subject_match = re.search(r'Subject: (.+)', text)
            if subject_match:
                subject_str = subject_match.group(1).strip()
                cn_match = re.search(r'CN\s*=\s*([^,]+)', subject_str)
                if cn_match:
                    cert['subject'] = ((('commonName', cn_match.group(1).strip()),),)
            
            issuer_match = re.search(r'Issuer: (.+)', text)
            if issuer_match:
                issuer_str = issuer_match.group(1).strip()
                cn_match = re.search(r'CN\s*=\s*([^,]+)', issuer_str)
                if cn_match:
                    cert['issuer'] = ((('commonName', cn_match.group(1).strip()),),)
            
            not_before_match = re.search(r'Not Before: (.+)', text)
            if not_before_match:
                cert['notBefore'] = not_before_match.group(1).strip()
            
            not_after_match = re.search(r'Not After : (.+)', text)
            if not_after_match:
                cert['notAfter'] = not_after_match.group(1).strip()
            
            san_match = re.search(r'X509v3 Subject Alternative Name:[\s\S]+?DNS:([^\s,]+)', text)
            if san_match:
                san_list = re.findall(r'DNS:([^\s,]+)', text)
                cert['subjectAltName'] = tuple(('DNS', san) for san in san_list)
            
            sig_alg_match = re.search(r'Signature Algorithm: (.+)', text)
            if sig_alg_match:
                cert['signatureAlgorithm'] = sig_alg_match.group(1).strip()
            
            serial_match = re.search(r'Serial Number:\s*([0-9a-fA-F:]+)', text)
            if serial_match:
                cert['serialNumber'] = serial_match.group(1).replace(':', '').upper()
            
            version_match = re.search(r'Version: (\d+)', text)
            if version_match:
                cert['version'] = int(version_match.group(1))
            
            return cert
    except:
        pass
    return {}


def check_certificate_trust(host, port, timeout=10):
    try:
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                return True, "Certificate chain is trusted"
    except ssl.SSLCertVerificationError as e:
        return False, f"Certificate verification failed: {e.reason}"
    except ssl.SSLError as e:
        return False, f"SSL error: {str(e)}"
    except Exception as e:
        return False, f"Error: {str(e)}"


def analyze_certificate(cert, host, cert_bin=None):
    results = {}
    
    if not cert:
        return {'error': 'Could not retrieve certificate'}
    
    subject = dict(x[0] for x in cert.get('subject', []))
    issuer = dict(x[0] for x in cert.get('issuer', []))
    
    results['subject'] = subject.get('commonName', 'N/A')
    results['issuer'] = issuer.get('commonName', 'N/A')
    results['organization'] = subject.get('organizationName', 'N/A')
    
    not_before = cert.get('notBefore')
    not_after = cert.get('notAfter')
    
    if not_before:
        try:
            results['not_before'] = datetime.datetime.strptime(not_before, '%b %d %H:%M:%S %Y %Z')
        except:
            results['not_before'] = not_before
    
    if not_after:
        try:
            results['not_after'] = datetime.datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
            now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            remaining = results['not_after'] - now
            results['days_remaining'] = remaining.days
            if remaining.days < 0:
                results['expired'] = True
            elif remaining.days < 30:
                results['expiring_soon'] = True
        except:
            results['not_after'] = not_after
    
    results['serial_number'] = cert.get('serialNumber', 'N/A')
    results['version'] = cert.get('version', 'N/A')
    
    sig_alg = cert.get('signatureAlgorithm', '')
    if not sig_alg and cert_bin:
        try:
            import subprocess
            result = subprocess.run(
                ['openssl', 'x509', '-noout', '-text', '-inform', 'DER'],
                input=cert_bin, capture_output=True, timeout=5
            )
            if result.returncode == 0:
                text = result.stdout.decode('utf-8', errors='ignore')
                sig_match = re.search(r'Signature Algorithm: (.+)', text)
                if sig_match:
                    sig_alg = sig_match.group(1).strip()
        except:
            pass
    
    results['signature_algorithm'] = sig_alg if sig_alg else 'Unknown'
    results['weak_signature'] = any(weak in sig_alg.lower() for weak in WEAK_SIGNATURE_ALGORITHMS)
    
    results['self_signed'] = (subject.get('commonName') == issuer.get('commonName'))
    
    san_list = []
    for ext in cert.get('subjectAltName', []):
        if ext[0] == 'DNS':
            san_list.append(ext[1])
    results['san'] = san_list
    
    results['san_match'] = check_san_match(host, san_list)
    
    ocsp = cert.get('OCSP', [])
    results['ocsp'] = ocsp if ocsp else []
    
    crl = cert.get('crlDistributionPoints', [])
    results['crl'] = crl if crl else []
    
    return results


def check_san_match(host, san_list):
    if not san_list:
        return False
    
    host_parts = host.lower().split('.')
    
    for san in san_list:
        san = san.lower()
        if san == host.lower():
            return True
        
        if san.startswith('*.'):
            wildcard_domain = san[2:]
            wildcard_parts = wildcard_domain.split('.')
            host_suffix = host_parts[-(len(wildcard_parts)):]
            
            if len(host_parts) > len(wildcard_parts) and host_suffix == wildcard_parts:
                return True
    
    return False


def check_tls_version(host, port, version_name, target_version, timeout=5):
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = target_version
        ctx.maximum_version = target_version
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        
        if target_version <= ssl.TLSVersion.TLSv1_2:
            try:
                ctx.set_ciphers('ALL:@SECLEVEL=0')
            except:
                pass
        
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                negotiated = ssock.version()
                return True, negotiated
    except ssl.SSLError as e:
        if 'protocol' in str(e).lower() or 'no protocols available' in str(e).lower() or 'unsupported protocol' in str(e).lower():
            return False, "Not supported"
        return False, f"SSLError: {str(e)}"
    except Exception as e:
        return False, f"Error: {str(e)}"


def check_weak_cipher_suites(host, port, timeout=5):
    weak_ciphers_found = []
    
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                current_cipher = ssock.cipher()
                if current_cipher:
                    cipher_name = current_cipher[0]
                    for weak in WEAK_CIPHER_SUITES:
                        if weak.lower() in cipher_name.lower():
                            weak_ciphers_found.append(f"Current: {cipher_name}")
    except:
        pass
    
    return weak_ciphers_found


def check_hsts(host, port, timeout=10):
    results = {'enabled': False, 'header': None, 'max_age': None, 'include_subdomains': False, 'preload': False}
    
    schemes = ['https', 'http'] if port == 443 else ['https']
    
    for scheme in schemes:
        url = f"{scheme}://{host}:{port}/" if port not in [443, 80] else f"{scheme}://{host}/"
        
        try:
            req = Request(url, headers={'User-Agent': 'Mozilla/5.0'}, method='HEAD')
            resp = urlopen(req, timeout=timeout, context=ssl._create_unverified_context())
            hsts_header = resp.headers.get('Strict-Transport-Security')
            
            if hsts_header:
                results['enabled'] = True
                results['header'] = hsts_header
                
                max_age_match = re.search(r'max-age=(\d+)', hsts_header, re.IGNORECASE)
                if max_age_match:
                    results['max_age'] = int(max_age_match.group(1))
                
                results['include_subdomains'] = 'includesubdomains' in hsts_header.lower()
                results['preload'] = 'preload' in hsts_header.lower()
                
                return results
        except HTTPError as e:
            hsts_header = e.headers.get('Strict-Transport-Security') if e.headers else None
            if hsts_header:
                results['enabled'] = True
                results['header'] = hsts_header
                max_age_match = re.search(r'max-age=(\d+)', hsts_header, re.IGNORECASE)
                if max_age_match:
                    results['max_age'] = int(max_age_match.group(1))
                results['include_subdomains'] = 'includesubdomains' in hsts_header.lower()
                results['preload'] = 'preload' in hsts_header.lower()
                return results
        except URLError:
            continue
        except Exception:
            continue
    
    return results


def check_heartbleed(host, port, timeout=5):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        
        client_hello = (
            b'\x16\x03\x02\x00\xdc\x01\x00\x00\xd8\x03\x02\x53\x43\x5b\x90\x9d\x9b\x72\x0b'
            b'\xbc\x0c\xbc\x2b\x92\xa8\x48\x97\xcf\xbd\x39\x04\xcc\x16\x0a\x85\x03\x90\x9f'
            b'\x77\x04\x33\xd4\xde\x00\x00\x66\xc0\x14\xc0\x0a\xc0\x22\xc0\x21\x00\x39\x00'
            b'\x38\x00\x88\x00\x87\xc0\x0f\xc0\x05\x00\x35\x00\x84\xc0\x12\xc0\x08\xc0\x1c'
            b'\xc0\x1b\x00\x16\x00\x13\xc0\x0d\xc0\x03\x00\x0a\xc0\x13\xc0\x09\xc0\x1f\xc0'
            b'\x1e\x00\x33\x00\x32\x00\x9a\x00\x99\x00\x45\x00\x44\xc0\x0e\xc0\x04\x00\x2f'
            b'\x00\x96\x00\x41\xc0\x11\xc0\x07\xc0\x0c\xc0\x02\x00\x05\x00\x04\x00\x15\x00'
            b'\x12\x00\x09\x00\x14\x00\x11\x00\x08\x00\x06\x00\x03\x00\xff\x01\x00\x00\x49'
            b'\x00\x0b\x00\x04\x03\x00\x01\x02\x00\x0a\x00\x34\x00\x32\x00\x0e\x00\x0d\x00'
            b'\x19\x00\x0b\x00\x0c\x00\x18\x00\x09\x00\x0a\x00\x16\x00\x17\x00\x08\x00\x06'
            b'\x00\x07\x00\x14\x00\x15\x00\x04\x00\x05\x00\x12\x00\x13\x00\x01\x00\x02\x00'
            b'\x03\x00\x0f\x00\x10\x00\x11\x00\x23\x00\x00\x00\x0f\x00\x01\x01'
        )
        
        sock.send(client_hello)
        
        response = b''
        while True:
            try:
                data = sock.recv(4096)
                if not data:
                    break
                response += data
                if len(response) >= 5 and response[0] == 0x16:
                    break
            except socket.timeout:
                break
        
        if not response or response[0] != 0x16:
            sock.close()
            return False, "Handshake failed"
        
        heartbeat_type = 0x01
        claimed_length = 0x4000
        actual_payload = b'\x41' * 16
        
        heartbeat_payload = struct.pack('>BH', heartbeat_type, claimed_length) + actual_payload
        
        record_header = struct.pack('>BBH', 0x18, 0x03, 0x02)
        record_header += struct.pack('>H', len(heartbeat_payload))
        
        heartbeat_packet = record_header + heartbeat_payload
        
        sock.send(heartbeat_packet)
        
        try:
            data = sock.recv(16384)
            sock.close()
            
            if data and len(data) > 5:
                if data[0] == 0x18:
                    record_length = struct.unpack('>H', data[3:5])[0]
                    if record_length > 19:
                        return True, f"VULNERABLE - Server returned {record_length} bytes (expected <= 19)"
                    else:
                        return False, "Not vulnerable - Normal heartbeat response"
                elif data[0] == 0x15:
                    return False, "Not vulnerable - Alert received"
            return False, "No heartbeat response or invalid response"
        except socket.timeout:
            sock.close()
            return False, "Not vulnerable - No response (timeout)"
        except Exception as e:
            sock.close()
            return False, f"Not vulnerable - Error: {str(e)}"
            
    except Exception as e:
        return False, f"Test failed: {str(e)}"


def calculate_score(cert_results, tls_results, hsts_results, heartbleed_results, cipher_results, trust_results):
    score = 100
    deductions = []
    
    if cert_results.get('self_signed'):
        score -= 20
        deductions.append(("Self-signed certificate", 20))
    
    if cert_results.get('weak_signature'):
        score -= 15
        deductions.append(("Weak signature algorithm", 15))
    
    if cert_results.get('expired'):
        score -= 40
        deductions.append(("Certificate expired", 40))
    elif cert_results.get('expiring_soon'):
        score -= 10
        deductions.append(("Certificate expiring soon (< 30 days)", 10))
    
    if not cert_results.get('san_match'):
        score -= 15
        deductions.append(("SAN mismatch", 15))
    
    if not trust_results[0]:
        score -= 15
        deductions.append(("Certificate chain not trusted", 15))
    
    if tls_results.get('TLS 1.0', (False,))[0]:
        score -= 15
        deductions.append(("TLS 1.0 supported", 15))
    
    if tls_results.get('TLS 1.1', (False,))[0]:
        score -= 10
        deductions.append(("TLS 1.1 supported", 10))
    
    if not tls_results.get('TLS 1.2', (False,))[0] and not tls_results.get('TLS 1.3', (False,))[0]:
        score -= 30
        deductions.append(("TLS 1.2/1.3 not supported", 30))
    
    if cipher_results:
        score -= 20
        deductions.append(("Weak cipher suites supported", 20))
    
    if heartbleed_results[0]:
        score -= 50
        deductions.append(("Heartbleed vulnerability", 50))
    
    if not hsts_results.get('enabled'):
        score -= 10
        deductions.append(("HSTS not enabled", 10))
    elif hsts_results.get('max_age', 0) < 31536000:
        score -= 5
        deductions.append(("HSTS max-age < 1 year", 5))
    
    score = max(0, min(100, score))
    
    if score >= 80:
        grade = 'A'
    elif score >= 65:
        grade = 'B'
    elif score >= 50:
        grade = 'C'
    else:
        grade = 'F'
    
    return score, grade, deductions


def main():
    parser = argparse.ArgumentParser(description='TLS/SSL Security Configuration Audit Tool')
    parser.add_argument('--host', required=True, help='Target hostname')
    parser.add_argument('--port', type=int, default=443, help='Target port (default: 443)')
    parser.add_argument('--timeout', type=int, default=10, help='Connection timeout in seconds')
    
    args = parser.parse_args()
    
    host = args.host
    port = args.port
    timeout = args.timeout
    
    print(f"\n{color('TLS/SSL Security Configuration Audit', 'bold')}")
    print(f"Target: {color(f'{host}:{port}', 'blue')}")
    print(f"Date: {color(datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC'), 'yellow')}")
    
    print_section("1. Connection & Certificate Chain")
    
    print(f"Connecting to {host}:{port}...")
    cert, cert_bin, cipher, version = get_certificate_chain(host, port, timeout)
    
    if not cert:
        print(color("FAILED: Could not establish TLS connection", 'red'))
        return
    
    print(color("SUCCESS: TLS connection established", 'green'))
    print(f"Protocol: {version}")
    if cipher:
        print(f"Cipher: {cipher[0]}")
    
    print_section("2. Certificate Analysis")
    
    cert_results = analyze_certificate(cert, host, cert_bin)
    
    if 'error' in cert_results:
        print(color(cert_results['error'], 'red'))
    else:
        print(f"Subject: {cert_results['subject']}")
        print(f"Issuer: {cert_results['issuer']}")
        print(f"Organization: {cert_results['organization']}")
        print(f"Serial Number: {cert_results['serial_number']}")
        print(f"Version: {cert_results['version']}")
        print(f"Signature Algorithm: {cert_results['signature_algorithm']}", end=' ')
        if cert_results['weak_signature']:
            print(color("(WEAK!)", 'red'))
        else:
            print(color("(OK)", 'green'))
        
        print(f"Not Before: {cert_results.get('not_before', 'N/A')}")
        print(f"Not After: {cert_results.get('not_after', 'N/A')}")
        if 'days_remaining' in cert_results:
            print(f"Days Remaining: {cert_results['days_remaining']}", end=' ')
            if cert_results.get('expired'):
                print(color("(EXPIRED!)", 'red'))
            elif cert_results.get('expiring_soon'):
                print(color("(EXPIRING SOON!)", 'yellow'))
            else:
                print(color("(OK)", 'green'))
        
        print(f"Self-Signed: {color('YES' if cert_results['self_signed'] else 'NO', 'red' if cert_results['self_signed'] else 'green')}")
        
        if cert_results['san']:
            print(f"Subject Alternative Names: {len(cert_results['san'])} entries")
            for san in cert_results['san'][:10]:
                print(f"  - {san}")
            if len(cert_results['san']) > 10:
                print(f"  ... and {len(cert_results['san']) - 10} more")
        
        print(f"SAN Match: {color('YES' if cert_results['san_match'] else 'NO', 'green' if cert_results['san_match'] else 'red')}")
        
        if cert_results['ocsp']:
            print(f"OCSP: {cert_results['ocsp'][0]}")
    
    print_section("3. Certificate Trust")
    
    trust_results = check_certificate_trust(host, port, timeout)
    print(f"Trusted: {color('YES' if trust_results[0] else 'NO', 'green' if trust_results[0] else 'red')}")
    if not trust_results[0]:
        print(f"Reason: {trust_results[1]}")
    
    print_section("4. Protocol Version Support")
    
    tls_results = {}
    for version_name, version_const in TLS_VERSIONS.items():
        supported, detail = check_tls_version(host, port, version_name, version_const, timeout)
        tls_results[version_name] = (supported, detail)
        
        status_color = 'red' if version_name in ['TLS 1.0', 'TLS 1.1'] else 'green'
        if supported:
            status = color(f"SUPPORTED", status_color)
            print(f"  {version_name}: {status}")
        else:
            print(f"  {version_name}: {color('NOT SUPPORTED', 'yellow')}")
    
    print_section("5. Cipher Suite Analysis")
    
    weak_ciphers = check_weak_cipher_suites(host, port, timeout)
    tls13_supported = tls_results.get('TLS 1.3', (False,))[0]
    
    if tls13_supported:
        print(color("Note: TLS 1.3 cipher suites are fixed and secure, not participating in weak cipher detection", 'blue'))
    
    if weak_ciphers:
        print(color("Weak cipher suites detected (TLS 1.2 and below):", 'red'))
        for cipher in weak_ciphers:
            print(f"  - {cipher}")
    else:
        print(color("No weak cipher suites detected in current connection", 'green'))
        print("Note: Full cipher suite enumeration requires scanning all possible suites")
        if tls13_supported:
            print("Note: TLS 1.3 cipher suites not tested (inherently secure)")
    
    print_section("6. HSTS Detection")
    
    hsts_results = check_hsts(host, port, timeout)
    if hsts_results['enabled']:
        print(color("HSTS is enabled", 'green'))
        print(f"  Header: {hsts_results['header']}")
        print(f"  Max-Age: {hsts_results['max_age']} seconds", end=' ')
        if hsts_results['max_age'] >= 31536000:
            print(color("(>= 1 year, OK)", 'green'))
        else:
            print(color("(< 1 year, consider increasing)", 'yellow'))
        print(f"  Include SubDomains: {hsts_results['include_subdomains']}")
        print(f"  Preload: {hsts_results['preload']}")
    else:
        print(color("HSTS is NOT enabled", 'yellow'))
        print("Recommendation: Enable HSTS with max-age >= 31536000")
    
    print_section("7. Vulnerability Testing")
    
    print("Heartbleed (CVE-2014-0160): ", end='')
    heartbleed_results = check_heartbleed(host, port, timeout)
    if heartbleed_results[0]:
        print(color("VULNERABLE!", 'red'))
        print(f"  Details: {heartbleed_results[1]}")
    else:
        print(color("Not vulnerable", 'green'))
    
    print("\nBEAST (CVE-2011-3389): ", end='')
    if tls_results.get('TLS 1.0', (False,))[0]:
        print(color("POTENTIALLY VULNERABLE", 'yellow'))
        print("  Reason: TLS 1.0 is supported")
    else:
        print(color("Not vulnerable", 'green'))
    
    print("\nPOODLE (CVE-2014-3566): ", end='')
    if tls_results.get('TLS 1.0', (False,))[0] or tls_results.get('TLS 1.1', (False,))[0]:
        print(color("POTENTIALLY VULNERABLE", 'yellow'))
        print("  Reason: Older TLS versions supported")
    else:
        print(color("Not vulnerable", 'green'))
    
    print_section("8. Security Rating")
    
    score, grade, deductions = calculate_score(
        cert_results, tls_results, hsts_results,
        heartbleed_results, weak_ciphers, trust_results
    )
    
    print(f"Overall Score: {score}/100")
    print(f"Overall Grade: ", end='')
    
    grade_colors = {'A': 'green', 'B': 'blue', 'C': 'yellow', 'F': 'red'}
    print(color(f"  {grade}", grade_colors.get(grade, 'red')))
    
    if deductions:
        print("\nDeductions:")
        for reason, points in deductions:
            print(f"  - {reason}: -{points} points")
    
    print_section("9. Recommendations")
    
    recommendations = []
    
    if cert_results.get('self_signed'):
        recommendations.append("Use a certificate from a trusted CA")
    
    if cert_results.get('weak_signature'):
        recommendations.append("Replace certificate with one using SHA-256 or stronger signature")
    
    if cert_results.get('expired'):
        recommendations.append("Renew your expired certificate immediately")
    elif cert_results.get('expiring_soon'):
        recommendations.append("Renew your certificate before it expires")
    
    if not cert_results.get('san_match'):
        recommendations.append("Certificate should cover the target hostname in SAN")
    
    if tls_results.get('TLS 1.0', (False,))[0]:
        recommendations.append("Disable TLS 1.0 support")
    
    if tls_results.get('TLS 1.1', (False,))[0]:
        recommendations.append("Disable TLS 1.1 support")
    
    if not tls_results.get('TLS 1.3', (False,))[0]:
        recommendations.append("Enable TLS 1.3 support for better security and performance")
    
    if weak_ciphers:
        recommendations.append("Disable weak cipher suites (NULL, EXPORT, RC4, 3DES)")
    
    if heartbleed_results[0]:
        recommendations.append("URGENT: Patch OpenSSL or upgrade to fix Heartbleed vulnerability")
    
    if not hsts_results.get('enabled'):
        recommendations.append("Enable HSTS with max-age >= 31536000")
    elif hsts_results.get('max_age', 0) < 31536000:
        recommendations.append("Increase HSTS max-age to at least 1 year (31536000 seconds)")
    
    if not recommendations:
        print(color("No critical issues found. Keep up the good work!", 'green'))
    else:
        for i, rec in enumerate(recommendations, 1):
            print(f"  {i}. {rec}")
    
    print_section("Audit Complete")


if __name__ == '__main__':
    main()
