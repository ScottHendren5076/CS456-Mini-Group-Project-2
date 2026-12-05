"""Client IP range computation (Requirement 3).

IPv4 -> /24, IPv6 -> /64. All loopback addresses (127.0.0.0/8, ::1, ::ffff:127.x) are
treated as one range called "loopback" so http://localhost works whether the browser
connects over IPv4 or IPv6.
"""
import ipaddress

LOOPBACK = "loopback"


def client_ip_range(addr):
    try:
        ip = ipaddress.ip_address(addr)
    except (ValueError, TypeError):
        return "unknown"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return LOOPBACK
    prefix = 24 if ip.version == 4 else 64
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
