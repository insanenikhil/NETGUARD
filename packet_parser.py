from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, DNS, Ether


def parse_packet(packet):
    data = {
        "src_ip": None,
        "dst_ip": None,
        "src_port": None,
        "dst_port": None,
        "protocol": "OTHER",
        "packet_size": len(packet),
    }

    if Ether in packet:
        data["src_mac"] = packet[Ether].src
        data["dst_mac"] = packet[Ether].dst
    else:
        data["src_mac"] = None
        data["dst_mac"] = None

    if IP in packet:
        data["src_ip"] = packet[IP].src
        data["dst_ip"] = packet[IP].dst
    elif IPv6 in packet:
        data["src_ip"] = packet[IPv6].src
        data["dst_ip"] = packet[IPv6].dst

    if TCP in packet:
        data["protocol"] = "TCP"
        data["src_port"] = packet[TCP].sport
        data["dst_port"] = packet[TCP].dport
    elif UDP in packet:
        data["protocol"] = "UDP"
        data["src_port"] = packet[UDP].sport
        data["dst_port"] = packet[UDP].dport
    elif ICMP in packet:
        data["protocol"] = "ICMP"
    elif ARP in packet:
        data["protocol"] = "ARP"

    if DNS in packet:
        data["application"] = "DNS"
    else:
        data["application"] = "Unknown"

    return data
