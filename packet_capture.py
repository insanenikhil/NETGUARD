from scapy.all import sniff


def start_capture(callback, interface=None, packet_count=0):
    print("Starting network packet capture...")
    print("Press Ctrl+C to stop.")

    sniff(
        iface=interface,
        prn=callback,
        store=False,
        count=packet_count,
    )
