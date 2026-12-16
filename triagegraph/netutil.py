"""
What counts as "our network". One definition, used by the pre-filter and
the response guard.

Not ipaddress.is_private: that also counts the documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and other reserved
blocks as private, and this project's threat feed uses documentation
addresses for EXTERNAL attackers. Treating them as internal would refuse
to block real attackers and rule-close their activity as routine.
"""
import ipaddress

INTERNAL_NETWORKS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",   # RFC 1918
    "127.0.0.0/8", "169.254.0.0/16",                   # loopback, link-local
    "fc00::/7", "fe80::/10", "::1/128",                # IPv6 equivalents
)]


def is_internal_ip(value: str) -> bool:
    """True for addresses inside our own network. False for anything else,
    including strings that are not IP addresses at all."""
    try:
        ip = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    return any(ip in net for net in INTERNAL_NETWORKS if ip.version == net.version)
