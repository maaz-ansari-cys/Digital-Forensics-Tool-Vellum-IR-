"""
VellumIR — IOC Matcher
Matches extracted indicators against known bad IPs, domains, and patterns.
"""

import re
from core.normalizer import is_external_ip

# Known malicious IP ranges (common threat intelligence examples)
KNOWN_BAD_IP_RANGES = [
    # TOR exit nodes (sample ranges)
    '185.220.101.',
    '185.220.102.',
    '185.56.80.',
    '178.17.170.',
    '198.98.56.',
    # Common attack infrastructure
    '45.33.32.',   # scanme.nmap.org
    '104.131.',    # Common VPS attack source
    # Test file attacker IPs
    '45.33.22.',   # SSH brute force attacker
    '185.199.110.', # Port scanner / brute force
    '203.0.113.',  # Data exfiltration destination
    '198.51.100.', # Web attacker
    '45.67.89.',   # Monitoring system attacker
]

# Known malicious domains
KNOWN_BAD_DOMAINS = [
    'evil.com', 'malware.com', 'c2server.net', 'phishing-site.com',
    'botnet-cc.org', 'exploit-kit.biz', 'ransomware-pay.xyz',
    'malicious-site.com', 'evil-c2.com', 'c2-server.cn', 'phish-site.ru',
    'malware-domain.net',
]

# Suspicious patterns in URLs
SUSPICIOUS_URL_PATTERNS = [
    re.compile(r'(?i)/cmd\.exe'),
    re.compile(r'(?i)/powershell'),
    re.compile(r'(?i)\.(php|asp|jsp)\?.*=.*\.\./'),  # Path traversal
    re.compile(r'(?i)/shell\b'),
    re.compile(r'(?i)/c99'),
    re.compile(r'(?i)/r57'),
    re.compile(r'(?i)/webshell'),
    re.compile(r'(?i)/wp-content/uploads/.*\.php'),
]

# Known malicious user agents
KNOWN_BAD_USER_AGENTS = [
    'sqlmap', 'nikto', 'masscan', 'nmap', 'havij', 'dirbuster',
    'gobuster', 'wfuzz', 'hydra', 'medusa', 'burpsuite', 'metasploit',
    'cobalt strike', 'empire', 'meterpreter',
]

# Suspicious file patterns
SUSPICIOUS_FILE_PATTERNS = [
    re.compile(r'(?i)rootkit\.sh'),
    re.compile(r'(?i)backdoor'),
    re.compile(r'(?i)shell\.php'),
    re.compile(r'(?i)c99\.php'),
    re.compile(r'(?i)r57\.php'),
    re.compile(r'(?i)webshell'),
    re.compile(r'(?i)\.env$'),
    re.compile(r'(?i)/etc/shadow'),
    re.compile(r'(?i)/etc/passwd'),
]

# Suspicious command patterns
SUSPICIOUS_COMMAND_PATTERNS = [
    re.compile(r'(?i)rm\s+-rf\s+/var/log'),
    re.compile(r'(?i)systemctl\s+stop\s+auditd'),
    re.compile(r'(?i)wget\s+http://.*\.(sh|exe|bin)'),
    re.compile(r'(?i)curl\s+.*\|\s*bash'),
    re.compile(r'(?i)nc\s+-[el]'),  # netcat listener
    re.compile(r'(?i)nmap\s+-'),
    re.compile(r'(?i)mysqldump.*--all-databases'),
    re.compile(r'(?i)scp\s+.*@\d+\.\d+\.\d+\.\d+'),
]


def match_iocs(events, custom_iocs=None):
    """
    Match events against IOC databases.
    Returns list of IOC dicts: {ioc_type, value, context, source_file, severity}
    """
    iocs = []
    seen = set()

    for event in events:
        # Check source IP
        src_ip = event.get('src_ip')
        if src_ip and src_ip not in seen and is_external_ip(src_ip):
            if _is_known_bad_ip(src_ip):
                iocs.append({
                    'ioc_type': 'ip_address',
                    'value': src_ip,
                    'context': 'Known malicious IP range',
                    'source_file': event.get('source_file', ''),
                    'severity': 'HIGH',
                })
                seen.add(src_ip)

        # Check raw line for domains
        raw = event.get('raw_line', '')
        domains = _extract_domains(raw)
        for domain in domains:
            if domain not in seen and _is_known_bad_domain(domain):
                iocs.append({
                    'ioc_type': 'domain',
                    'value': domain,
                    'context': 'Known malicious domain',
                    'source_file': event.get('source_file', ''),
                    'severity': 'HIGH',
                })
                seen.add(domain)

        # Check for suspicious URLs
        for pattern in SUSPICIOUS_URL_PATTERNS:
            if pattern.search(raw):
                url_match = pattern.search(raw).group(0)
                if url_match not in seen:
                    iocs.append({
                        'ioc_type': 'url_pattern',
                        'value': url_match,
                        'context': 'Suspicious URL pattern in request',
                        'source_file': event.get('source_file', ''),
                        'severity': 'MEDIUM',
                    })
                    seen.add(url_match)
                break

        # Check for suspicious file patterns
        for pattern in SUSPICIOUS_FILE_PATTERNS:
            match = pattern.search(raw)
            if match:
                file_match = match.group(0)
                key = f'file:{file_match}'
                if key not in seen:
                    iocs.append({
                        'ioc_type': 'file_path',
                        'value': file_match,
                        'context': 'Suspicious file access or creation',
                        'source_file': event.get('source_file', ''),
                        'severity': 'HIGH',
                    })
                    seen.add(key)
                break

        # Check for suspicious commands
        for pattern in SUSPICIOUS_COMMAND_PATTERNS:
            match = pattern.search(raw)
            if match:
                cmd_match = match.group(0)
                key = f'cmd:{cmd_match}'
                if key not in seen:
                    iocs.append({
                        'ioc_type': 'command',
                        'value': cmd_match[:100],  # Truncate long commands
                        'context': 'Suspicious command execution',
                        'source_file': event.get('source_file', ''),
                        'severity': 'CRITICAL',
                    })
                    seen.add(key)
                break

        # Check for malicious user agents
        user_agent = event.get('user_agent', '')
        if user_agent:
            ua_lower = user_agent.lower()
            for bad_ua in KNOWN_BAD_USER_AGENTS:
                if bad_ua in ua_lower:
                    key = f'ua:{bad_ua}'
                    if key not in seen:
                        iocs.append({
                            'ioc_type': 'user_agent',
                            'value': bad_ua,
                            'context': 'Malicious user agent detected',
                            'source_file': event.get('source_file', ''),
                            'severity': 'HIGH',
                        })
                        seen.add(key)
                    break

    # Match custom IOCs if provided
    if custom_iocs:
        for event in events:
            for cioc in custom_iocs:
                if cioc.get('value') in str(event.get('raw_line', '')):
                    key = f"{cioc['type']}:{cioc['value']}"
                    if key not in seen:
                        iocs.append({
                            'ioc_type': cioc.get('type', 'custom'),
                            'value': cioc['value'],
                            'context': cioc.get('context', 'Custom IOC match'),
                            'source_file': event.get('source_file', ''),
                            'severity': cioc.get('severity', 'MEDIUM'),
                        })
                        seen.add(key)

    return iocs


def extract_all_ips(events):
    """Extract all unique external IPs from events for enrichment."""
    ips = set()
    for event in events:
        for field in ['src_ip', 'dst_ip']:
            ip = event.get(field)
            if ip and is_external_ip(ip):
                ips.add(ip)
    return list(ips)


def _is_known_bad_ip(ip):
    """Check if an IP matches known bad ranges."""
    for prefix in KNOWN_BAD_IP_RANGES:
        if ip.startswith(prefix):
            return True
    return False


def _is_known_bad_domain(domain):
    """Check if a domain matches known bad domains."""
    domain_lower = domain.lower()
    for bad in KNOWN_BAD_DOMAINS:
        if domain_lower == bad or domain_lower.endswith('.' + bad):
            return True
    return False


def _extract_domains(text):
    """Extract domain names from text."""
    domain_re = re.compile(r'(?:[a-zA-Z0-9][-a-zA-Z0-9]*\.)+[a-zA-Z]{2,}')
    matches = domain_re.findall(text)
    # Filter out common false positives
    excluded = {'http', 'https', 'www', 'log', 'txt', 'csv', 'json', 'xml'}
    return [m for m in matches if m.split('.')[0].lower() not in excluded and len(m) > 4]
