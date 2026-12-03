import re
import math
import ssl
import socket
import string
import requests
import whois

from urllib.parse import urlparse
from datetime import datetime
from bs4 import BeautifulSoup
from collections import Counter


VIRUSTOTAL_API_KEY = "YOUR_API"

TRUSTED_BRANDS = [
    "google", "paypal", "amazon",
    "facebook", "instagram",
    "microsoft", "apple",
    "netflix", "bank", "sbi",
    "hdfc", "icici", "axis"
]

SUSPICIOUS_WORD_WEIGHTS = {
    "verify": 3,
    "urgent": 4,
    "suspended": 4,
    "confirm": 3,
    "password": 3,
    "payment": 2,
    "secure": 2,
    "account": 2,
    "login": 1,
    "billing": 3,
    "bank": 2
}


def normalize_url(url):

    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    return url


def is_valid_url(url):

    try:

        url = normalize_url(url)

        parsed = urlparse(url)

        if not parsed.scheme:
            return False

        if not parsed.netloc:
            return False

        domain = parsed.netloc.lower()

        if " " in domain:
            return False

        if len(domain) < 4:
            return False

        if "." not in domain:
            return False

        return True

    except:
        return False


def get_domain_age(url):
    try:
        domain = urlparse(url).netloc
        info = whois.whois(domain)
        creation_date = info.creation_date

        if not creation_date:
            return -1


        if isinstance(creation_date, list):
            creation_date = creation_date[0]
            

        if isinstance(creation_date, str):
            return -1 


        if hasattr(creation_date, 'tzinfo') and creation_date.tzinfo is not None:
            creation_date = creation_date.replace(tzinfo=None)


        age = (datetime.now() - creation_date).days
        return age

    except Exception as e:
        print(f"[Error in get_domain_age] for {url}: {e}")
        return -1

def has_valid_ssl(url):

    try:

        hostname = urlparse(url).netloc

        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, 443),
            timeout=5
        ) as sock:

            with context.wrap_socket(
                sock,
                server_hostname=hostname
            ):
                return 1

    except:
        return 0


def calculate_entropy(text):

    try:

        prob = [
            count / len(text)
            for count in Counter(text).values()
        ]

        entropy = -sum(
            p * math.log2(p)
            for p in prob
        )

        return round(entropy, 2)

    except:
        return 0


def homograph_score(url):

    suspicious_patterns = {
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s"
    }

    score = 0

    domain = urlparse(url).netloc.lower()

    for fake, real in suspicious_patterns.items():

        if fake in domain:
            score += 1

    if re.search(r'(.)\\1{3,}', domain):
        score += 2

    return score


def gibberish_score(domain):

    try:

        domain = domain.lower()

        vowels = "aeiou"

        vowel_count = sum(
            1 for c in domain
            if c in vowels
        )

        ratio = vowel_count / max(len(domain), 1)

        if ratio < 0.15:
            return 1

        return 0

    except:
        return 0


def suspicious_numeric_domain(url):

    try:

        domain = urlparse(url).netloc

        digits = sum(
            c.isdigit()
            for c in domain
        )

        if digits >= 6:
            return 1

        return 0

    except:
        return 0


def brand_impersonation(url):

    try:

        domain = urlparse(url).netloc.lower()

        official_domains = {
            "google": "google.com",
            "paypal": "paypal.com",
            "amazon": "amazon.com",
            "facebook": "facebook.com",
            "instagram": "instagram.com",
            "microsoft": "microsoft.com",
            "apple": "apple.com",
            "netflix": "netflix.com"
        }

        for brand, official in official_domains.items():

            if brand.replace("o", "0") in domain:
                return 1

            if brand in domain and official not in domain:
                return 1

        return 0

    except:
        return 0


def virustotal_score(url):

    try:

        headers = {
            "x-apikey": VIRUSTOTAL_API_KEY
        }

        response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=headers,
            data={"url": url},
            timeout=10
        )

        if response.status_code != 200:
            return 0

        analysis_url = response.json()["data"]["id"]

        report = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_url}",
            headers=headers
        )

        stats = report.json()[
            "data"
        ]["attributes"]["stats"]

        malicious = stats.get(
            "malicious",
            0
        )

        return malicious

    except:
        return 0


def get_webpage_content_score(url):

    try:

        response = requests.get(
            url,
            timeout=5,
            allow_redirects=True
        )

        soup = BeautifulSoup(
            response.text,
            "html.parser"
        )

        for tag in soup(
            ["script", "style", "noscript"]
        ):
            tag.decompose()

        text = soup.get_text(
            separator=" "
        ).lower()

        score = 0

        for word, weight in (
            SUSPICIOUS_WORD_WEIGHTS.items()
        ):

            score += (
                text.count(word)
                * weight
            )

        forms = soup.find_all("form")
        score += len(forms) * 2

        password_inputs = soup.find_all(
            "input",
            {"type": "password"}
        )

        score += (
            len(password_inputs)
            * 4
        )

        return score

    except:
        return 0


def redirect_count(url):

    try:

        response = requests.get(
            url,
            timeout=5,
            allow_redirects=True
        )

        return len(response.history)

    except:
        return 0


def extract_features(url, online=True):

    url = normalize_url(url)

    features = []

    features.append(len(url))
    features.append(url.count("."))

    features.append(
        1 if "@" in url else 0
    )

    features.append(
        1 if url.startswith("https")
        else 0
    )

    features.append(
        1 if "-" in url else 0
    )

    ip_pattern = (
        r'(\\d{1,3}\\.){3}\\d{1,3}'
    )

    features.append(
        1 if re.search(
            ip_pattern,
            url
        ) else 0
    )

    features.append(url.count("/"))

    suspicious_count = 0

    for word in SUSPICIOUS_WORD_WEIGHTS:

        if word in url.lower():
            suspicious_count += 1

    features.append(
        suspicious_count
    )

    features.append(
        sum(
            char.isdigit()
            for char in url
        )
    )

    suspicious_tlds = [
        ".tk",
        ".ml",
        ".ga",
        ".cf",
        ".xyz",
        ".top"
    ]

    features.append(
        1 if any(
            tld in url.lower()
            for tld in suspicious_tlds
        ) else 0
    )

    features.append(
        calculate_entropy(url)
    )

    features.append(
        homograph_score(url)
    )

    features.append(
        brand_impersonation(url)
    )

    features.append(
        gibberish_score(
            urlparse(url).netloc
        )
    )

    features.append(
        suspicious_numeric_domain(url)
    )

    if online:

        features.append(
            get_domain_age(url)
        )

        features.append(
            get_webpage_content_score(url)
        )

        features.append(
            has_valid_ssl(url)
        )

        features.append(
            redirect_count(url)
        )

        features.append(
            virustotal_score(url)
        )

    else:

        features.extend([
            -1, 0, 0, 0, 0
        ])

    return features


def analyze_reasons(url):

    url = normalize_url(url)

    reasons = []

    if '@' in url:
        reasons.append(
            "Contains @ symbol"
        )

    if '-' in url:
        reasons.append(
            "Contains hyphen"
        )

    if re.search(
        r'(\\d{1,3}\\.){3}\\d{1,3}',
        url
    ):
        reasons.append(
            "Uses IP address"
        )

    if url.count('.') >= 3:
        reasons.append(
            "Too many subdomains"
        )

    if brand_impersonation(url) == 1:
        reasons.append(
            "Brand impersonation detected"
        )

    if gibberish_score(
        urlparse(url).netloc
    ) == 1:
        reasons.append(
            "Random/gibberish domain detected"
        )

    if suspicious_numeric_domain(url) == 1:
        reasons.append(
            "Suspicious numeric-heavy domain"
        )

    age = get_domain_age(url)

    if age != -1 and age < 180:
        reasons.append(
            "Very new domain"
        )

    content_score = (
        get_webpage_content_score(url)
    )

    if content_score >= 8:
        reasons.append(
            "Suspicious webpage content"
        )

    if has_valid_ssl(url) == 0:
        reasons.append(
            "Invalid SSL certificate"
        )

    if redirect_count(url) >= 3:
        reasons.append(
            "Too many redirects"
        )

    return reasons