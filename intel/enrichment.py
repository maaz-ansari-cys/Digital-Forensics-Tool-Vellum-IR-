"""
VellumIR — IP Geolocation Enrichment
Queries ip-api.com free endpoint for geolocation data.
Caches results in SQLite to avoid redundant API calls.
"""

import requests
import time
from core.storage import cache_geo, get_cached_geo
from core.normalizer import is_external_ip


# ip-api.com free endpoint (no API key required)
API_URL = 'http://ip-api.com/json/{ip}?fields=status,message,country,city,isp,org,lat,lon,proxy,hosting'

# Rate limit: 45 requests per minute for free tier
RATE_LIMIT_DELAY = 1.5  # seconds between requests

# High-risk countries (for flagging, not blocking)
HIGH_RISK_COUNTRIES = [
    'Russia', 'China', 'North Korea', 'Iran', 'Syria',
]


def enrich_ip(ip, db_path=None):
    """
    Enrich a single IP with geolocation data.
    Checks cache first, then queries ip-api.com.
    Returns dict with country, city, ISP, org, lat, lon.
    """
    if not ip or not is_external_ip(ip):
        return None

    # Check cache
    cached = get_cached_geo(ip, db_path)
    if cached:
        return cached

    # Query API
    try:
        response = requests.get(
            API_URL.format(ip=ip),
            timeout=5
        )
        if response.status_code == 200:
            data = response.json()
            if data.get('status') == 'success':
                geo_data = {
                    'country': data.get('country', ''),
                    'city': data.get('city', ''),
                    'isp': data.get('isp', ''),
                    'org': data.get('org', ''),
                    'lat': data.get('lat'),
                    'lon': data.get('lon'),
                    'is_proxy': data.get('proxy', False),
                    'is_hosting': data.get('hosting', False),
                }
                # Cache result
                cache_geo(ip, geo_data, db_path)
                return geo_data
    except (requests.RequestException, ValueError):
        pass

    return None


def enrich_ips_batch(ips, db_path=None, progress_callback=None):
    """
    Enrich multiple IPs with geolocation data.
    Respects rate limits. Uses batch API when possible.
    """
    results = {}
    uncached = []

    # Check cache first for all IPs
    for ip in ips:
        if not is_external_ip(ip):
            continue
        cached = get_cached_geo(ip, db_path)
        if cached:
            results[ip] = cached
        else:
            uncached.append(ip)

    # Batch API (ip-api.com supports batch up to 100 IPs)
    if uncached:
        batch_results = _batch_query(uncached, db_path)
        results.update(batch_results)

        # Individual query for any that failed in batch
        remaining = [ip for ip in uncached if ip not in results]
        for i, ip in enumerate(remaining):
            if progress_callback:
                progress_callback(f'Enriching IP {i+1}/{len(remaining)}: {ip}')

            result = enrich_ip(ip, db_path)
            if result:
                results[ip] = result

            # Rate limiting
            time.sleep(RATE_LIMIT_DELAY)

    return results


def _batch_query(ips, db_path=None):
    """Query ip-api.com batch endpoint for multiple IPs."""
    results = {}

    # Batch API accepts POST to /batch with JSON array
    batch_url = 'http://ip-api.com/batch?fields=status,query,country,city,isp,org,lat,lon,proxy,hosting'

    # Process in chunks of 100
    for i in range(0, len(ips), 100):
        chunk = ips[i:i+100]
        try:
            response = requests.post(
                batch_url,
                json=chunk,
                timeout=10
            )
            if response.status_code == 200:
                data = response.json()
                if isinstance(data, list):
                    for entry in data:
                        if entry.get('status') == 'success':
                            ip = entry.get('query', '')
                            geo_data = {
                                'country': entry.get('country', ''),
                                'city': entry.get('city', ''),
                                'isp': entry.get('isp', ''),
                                'org': entry.get('org', ''),
                                'lat': entry.get('lat'),
                                'lon': entry.get('lon'),
                                'is_proxy': entry.get('proxy', False),
                                'is_hosting': entry.get('hosting', False),
                            }
                            cache_geo(ip, geo_data, db_path)
                            results[ip] = geo_data
        except (requests.RequestException, ValueError):
            pass

        # Rate limit between batches
        if i + 100 < len(ips):
            time.sleep(RATE_LIMIT_DELAY)

    return results


def flag_suspicious_ips(geo_results):
    """Flag IPs from high-risk countries or proxy/hosting services."""
    flagged = []
    for ip, geo in geo_results.items():
        reasons = []
        if geo.get('country') in HIGH_RISK_COUNTRIES:
            reasons.append(f'High-risk country: {geo["country"]}')
        if geo.get('is_proxy'):
            reasons.append('Anonymous proxy detected')
        if geo.get('is_hosting'):
            reasons.append('Hosting/datacenter IP')

        if reasons:
            flagged.append({
                'ip': ip,
                'country': geo.get('country', ''),
                'city': geo.get('city', ''),
                'isp': geo.get('isp', ''),
                'reasons': reasons,
            })
    return flagged
