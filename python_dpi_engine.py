from scapy.all import rdpcap, IP, TCP, UDP, Raw
import sys
import os

class AppType:
    UNKNOWN = "Unknown"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"
    GOOGLE = "Google"
    YOUTUBE = "YouTube"
    FACEBOOK = "Facebook"
    INSTAGRAM = "Instagram"
    TWITTER = "Twitter/X"
    AMAZON = "Amazon"
    NETFLIX = "Netflix"
    GITHUB = "GitHub"
    DISCORD = "Discord"
    ZOOM = "Zoom"
    TELEGRAM = "Telegram"
    TIKTOK = "TikTok"
    SPOTIFY = "Spotify"
    CLOUDFLARE = "Cloudflare"
    MICROSOFT = "Microsoft"
    APPLE = "Apple"

def sni_to_app_type(domain: str) -> str:
    """Maps a domain name to an AppType identifier."""
    domain = domain.lower()
    mapping = {
        "youtube": AppType.YOUTUBE,
        "facebook": AppType.FACEBOOK,
        "instagram": AppType.INSTAGRAM,
        "twitter": AppType.TWITTER,
        "x.com": AppType.TWITTER,
        "amazon": AppType.AMAZON,
        "netflix": AppType.NETFLIX,
        "github": AppType.GITHUB,
        "discord": AppType.DISCORD,
        "zoom": AppType.ZOOM,
        "telegram": AppType.TELEGRAM,
        "tiktok": AppType.TIKTOK,
        "spotify": AppType.SPOTIFY,
        "cloudflare": AppType.CLOUDFLARE,
        "google": AppType.GOOGLE,
        "microsoft": AppType.MICROSOFT,
        "apple": AppType.APPLE,
    }
    for keyword, app in mapping.items():
        if keyword in domain:
            return app
    return AppType.HTTPS

def extract_tls_sni(payload: bytes) -> str:
    """Parses a TLS Handshake Client Hello byte-by-byte to extract the SNI extension."""
    try:
        # Check TLS Record: Content Type must be Handshake (0x16)
        if len(payload) < 6 or payload[0] != 0x16:
            return None
        
        # Check Handshake Protocol: Type must be Client Hello (0x01)
        if payload[5] != 0x01:
            return None
            
        # Offset tracking
        offset = 43 # Skip Record Header (5), Handshake Header (4), Version (2), Random (32)
        
        if offset >= len(payload): return None
        # Skip Session ID
        session_id_len = payload[offset]
        offset += 1 + session_id_len
        
        if offset + 2 > len(payload): return None
        # Skip Cipher Suites
        cipher_suites_len = int.from_bytes(payload[offset:offset+2], byteorder='big')
        offset += 2 + cipher_suites_len
        
        if offset + 1 > len(payload): return None
        # Skip Compression Methods
        comp_methods_len = payload[offset]
        offset += 1 + comp_methods_len
        
        if offset + 2 > len(payload): return None
        # Get Extensions Length
        extensions_len = int.from_bytes(payload[offset:offset+2], byteorder='big')
        offset += 2
        
        end_extensions = offset + extensions_len
        
        # Loop over extensions to locate SNI (Type 0x0000)
        while offset + 4 <= end_extensions and offset < len(payload):
            ext_type = int.from_bytes(payload[offset:offset+2], byteorder='big')
            ext_len = int.from_bytes(payload[offset:offset+2], byteorder='big')
            offset += 4
            
            if ext_type == 0x0000: # SNI Extension Found!
                # Skip Server Name List Length (2 bytes) and Server Name Type (1 byte, 0x00 = Hostname)
                sni_offset = offset + 3 
                if sni_offset + 2 > len(payload): return None
                
                sni_len = int.from_bytes(payload[sni_offset:sni_offset+2], byteorder='big')
                sni_bytes = payload[sni_offset+2 : sni_offset+2+sni_len]
                return sni_bytes.decode('utf-8', errors='ignore')
                
            offset += ext_len
    except Exception:
        pass
    return None

def extract_http_host(payload: bytes) -> str:
    """Inspects plaintext HTTP payloads for the 'Host:' header."""
    try:
        text = payload.decode('utf-8', errors='ignore')
        # Simple verification if this is an HTTP request method
        if any(text.startswith(method) for method in ["GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH"]):
            for line in text.split("\r\n"):
                if line.lower().startswith("host:"):
                    return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return None

def extract_dns_query(payload: bytes) -> str:
    """Parses a basic raw DNS query packet to extract the domain name."""
    try:
        if len(payload) < 12:
            return None
        
        # The question section begins right after the 12-byte DNS Header
        offset = 12
        domain_parts = []
        
        while offset < len(payload):
            length = payload[offset]
            if length == 0: # Null terminator means end of domain name string
                break
            offset += 1
            if offset + length > len(payload):
                return None
            domain_parts.append(payload[offset:offset+length].decode('utf-8', errors='ignore'))
            offset += length
            
        if domain_parts:
            return ".".join(domain_parts)
    except Exception:
        pass
    return None

def run_dpi_engine(pcap_filename, block_app_list=None):
    if block_app_list is None:
        block_app_list = []
        
    if not os.path.exists(pcap_filename):
        print(f"Error: PCAP file '{pcap_filename}' not found.")
        return

    print("==================================================")
    print("      PYTHON DEEP PACKET INSPECTION ENGINE        ")
    print("==================================================")
    if block_app_list:
        print(f"[Rules] Blocking Applications: {', '.join(block_app_list)}")
    print("--------------------------------------------------")

    packets = rdpcap(pcap_filename)
    
    total_packets = len(packets)
    total_bytes = 0
    tcp_count = 0
    udp_count = 0
    forwarded = 0
    dropped = 0
    
    app_stats = {}
    detected_domains = {}

    for i, pkt in enumerate(packets):
        if IP in pkt:
            total_bytes += len(pkt)
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            
            src_port = "N/A"
            dst_port = "N/A"
            app_type = AppType.UNKNOWN
            domain_info = ""

            # Check layer 4 transport protocol
            if TCP in pkt:
                tcp_count += 1
                src_port = pkt[TCP].sport
                dst_port = pkt[TCP].dport
                
                # Check application payload (Layer 7 DPI)
                if Raw in pkt:
                    payload = pkt[Raw].load
                    
                    # 1. Attempt TLS SNI Extraction (HTTPS)
                    sni = extract_tls_sni(payload)
                    if sni:
                        app_type = sni_to_app_type(sni)
                        domain_info = f" (SNI: {sni})"
                        detected_domains[sni] = app_type
                        
                    # 2. Attempt HTTP Host Extraction
                    else:
                        host = extract_http_host(payload)
                        if host:
                            app_type = AppType.HTTP
                            domain_info = f" (Host: {host})"
                            detected_domains[host] = AppType.HTTP
            
            elif UDP in pkt:
                udp_count += 1
                src_port = pkt[UDP].sport
                dst_port = pkt[UDP].dport
                
                # 3. Attempt DNS Parsing
                if Raw in pkt and (src_port == 53 or dst_port == 53):
                    payload = pkt[Raw].load
                    dns_query = extract_dns_query(payload)
                    if dns_query:
                        app_type = AppType.DNS
                        domain_info = f" (Query: {dns_query})"
                        detected_domains[dns_query] = AppType.DNS

            # If it's a known protocol but signature wasn't found yet, fallback
            if app_type == AppType.UNKNOWN:
                if TCP in pkt: app_type = "TCP Generic"
                elif UDP in pkt: app_type = "UDP Generic"

            # Check policy rules (Blocking Logic)
            if app_type in block_app_list:
                dropped += 1
                status = "[DROPPED]"
            else:
                forwarded += 1
                status = "[FORWARDED]"
                # Keep tracking stats for allowed traffic
                app_stats[app_type] = app_stats.get(app_type, 0) + 1

            # Print realtime log for interesting signature hits or drop behaviors
            if domain_info or status == "[DROPPED]":
                print(f"{status} Packet #{i+1} | {src_ip}:{src_port} -> {dst_ip}:{dst_port} | App: {app_type}{domain_info}")

    # Print Dashboard Report
    print("\n==================================================")
    print("                PROCESSING REPORT                 ")
    print("==================================================")
    print(f"Total Packets: {total_packets}")
    print(f"Total Bytes:   {total_bytes}")
    print(f"TCP Packets:   {tcp_count}")
    print(f"UDP Packets:   {udp_count}")
    print("--------------------------------------------------")
    print(f"Forwarded:     {forwarded}")
    print(f"Dropped:       {dropped}")
    print("--------------------------------------------------")
    print("              APPLICATION BREAKDOWN               ")
    print("--------------------------------------------------")
    for app, count in sorted(app_stats.items(), key=lambda x: x[1], reverse=True):
        percentage = (count / total_packets) * 100
        bar = "#" * int(percentage // 10)
        print(f"{app:<15} {count:<5} {percentage:>5.1f}%  {bar}")
    print("==================================================")

if __name__ == "__main__":
    target_file = "test_dpi.pcap"
    apps_to_block = ["Telegram"]

    # Command line usage: python python_dpi_engine.py <file.pcap> <AppToBlock1> <AppToBlock2>
    if len(sys.argv) > 1:
        target_file = sys.argv[1]
    if len(sys.argv) > 2:
        apps_to_block = sys.argv[2:]
    
    # Alternatively you can hardcode blocks here for testing, e.g., [AppType.YOUTUBE]
    run_dpi_engine(target_file, block_app_list=apps_to_block)