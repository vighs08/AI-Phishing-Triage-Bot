"""Helpers for URLs, domains and IPs: normalising, classifying and defanging."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from functools import cache
from urllib.parse import urlsplit

import tldextract

URL_PATTERN = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'\[\]{}|^`]+", re.IGNORECASE)
# The lookbehind and possessive quantifiers keep this linear on hostile input.
EMAIL_PATTERN = re.compile(r"(?<![\w.+-])[\w.+-]++@[\w-]++(?:\.[\w-]++)+")
_NESTED_URL = re.compile(r"http(s?)://([^/?#\s]*)", re.IGNORECASE)
_TRAILING_PUNCTUATION = ".,;:!?)"

# Reserved by RFC 2606 / RFC 6761: they can never resolve to a real attacker.
RESERVED_TLDS = ("test", "example", "invalid", "localhost")

_INTERNAL_NETWORKS = [
    ipaddress.ip_network(net)
    for net in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
]
_DOCUMENTATION_NETWORKS = [
    ipaddress.ip_network(net)
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# suffix_list_urls=() uses the bundled list: parsing never touches the network.
_extract = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    extra_suffixes=RESERVED_TLDS,
    include_psl_private_domains=True,
)


def parse_ip(value: str) -> IPAddress | None:
    """Parse an IP, including the decimal form used to hide one (http://3221225985/)."""
    value = value.strip("[]")
    try:
        if value.isascii() and value.isdigit():
            return ipaddress.IPv4Address(int(value))
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def is_internal_ip(ip: IPAddress) -> bool:
    return any(ip in net for net in _INTERNAL_NETWORKS if net.version == ip.version)


def is_reserved_indicator(host: str) -> bool:
    """True for documentation IPs and reserved TLDs, which no intel source can know."""
    ip = parse_ip(host)
    if ip is not None:
        return any(ip in net for net in _DOCUMENTATION_NETWORKS if net.version == ip.version)
    return host.rpartition(".")[2].lower() in RESERVED_TLDS


@cache
def registered_domain(host: str) -> str:
    """login.bank.co.uk -> bank.co.uk. Returns the host unchanged if it has no suffix."""
    result = _extract(host)
    if result.domain and result.suffix:
        return f"{result.domain}.{result.suffix}".lower()
    return host.lower()


def has_public_suffix(host: str) -> bool:
    """True for example.com, False for node.js or a bare hostname."""
    result = _extract(host)
    return bool(result.domain and result.suffix)


def domain_label(host: str) -> str:
    """login.bank.co.uk -> bank."""
    return registered_domain(host).partition(".")[0]


def same_organisation(host_a: str, host_b: str) -> bool:
    return registered_domain(host_a) == registered_domain(host_b)


def belongs_to(host: str, domains: Iterable[str]) -> bool:
    """True if host equals, or is a subdomain of, any of the domains."""
    host = host.lower()
    return any(host == d.lower() or host.endswith("." + d.lower()) for d in domains)


def clean_url(url: str) -> str:
    """Normalise the way a browser would, so obfuscated links reveal their real host."""
    url = re.sub(r"[\t\r\n]", "", url).strip()
    scheme, separator, rest = url.partition("://")
    if not separator:
        return url
    return f"{scheme}://{rest.replace(chr(92), '/')}"


def url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def find_urls(text: str) -> list[str]:
    return [m.group().rstrip(_TRAILING_PUNCTUATION) for m in URL_PATTERN.finditer(text)]


# --- Defanging ----------------------------------------------------------------


def defang_host(host: str) -> str:
    return host.replace("[.]", ".").replace(".", "[.]")


def defang_email(address: str) -> str:
    local, _, domain = address.rpartition("@")
    return f"{local}[@]{defang_host(domain)}" if local else address


def defang_url(url: str) -> str:
    scheme, separator, rest = url.partition("://")
    if not separator:
        return defang_host(url)
    match = re.match(r"[^/?#]*", rest)
    authority = match.group() if match else ""
    tail = EMAIL_PATTERN.sub(lambda m: defang_email(m.group()), rest[len(authority) :])
    tail = _NESTED_URL.sub(lambda m: f"hxxp{m[1]}://{defang_host(m[2])}", tail)
    scheme = re.sub("http", "hxxp", scheme, flags=re.IGNORECASE)
    return f"{scheme}://{defang_host(authority).replace('@', '[@]')}{tail}"


def defang_text(text: str, known_hosts: Iterable[str] = ()) -> str:
    """Defang every URL, email address and known host inside free text."""
    text = URL_PATTERN.sub(lambda m: defang_url(m.group()), text)
    text = EMAIL_PATTERN.sub(lambda m: defang_email(m.group()), text)
    # Longest first, so login.evil.test is handled before evil.test.
    for host in sorted({h for h in known_hosts if "." in h}, key=len, reverse=True):
        # The host comes from the email, so a backslash in it must stay literal.
        replacement = defang_host(host).replace("\\", r"\\")
        text = re.sub(re.escape(host), replacement, text, flags=re.IGNORECASE)
    return text


def refang(value: str) -> str:
    """Undo defanging, for feeding an IOC back into a blocklist or SOAR playbook."""
    value = value.replace("[.]", ".").replace("[@]", "@")
    return re.sub(r"hxxp(s?)://", r"http\1://", value, flags=re.IGNORECASE)
