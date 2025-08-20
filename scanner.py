import socket
import time
import re
import sys

# Import Scapy modules
try:
    from scapy.all import IP, TCP, ICMP, sr1, sr, RandShort, Raw
except ImportError:
    print("Scapy is not installed. Please install it using 'pip install scapy'.")
    sys.exit(1)

# --- Configuration and Fingerprint Data ---
# Dictionary to store basic OS characteristics for fingerprinting.
# TTL ranges are approximate base values. Actual received TTL will be lower due to hops.
# Window sizes are common defaults.
# TCP Options: Represented as (kind, value_representation). Order matters within the signature.
#   - 'MSS=VAL': Max Segment Size with specific value (e.g., 'MSS=1460')
#   - 'SACK_OK': SACK Permitted (value is irrelevant)
#   - 'TS': Timestamp (value is dynamic, but presence is key)
#   - 'WS=VAL': Window Scale with specific factor (e.g., 'WS=8' where 8 is the shift count)
#   - 'NOP': No-Operation (value is irrelevant)
#   - 'EOL': End of Option List (value is irrelevant)
OS_FINGERPRINTS = {
    'Linux': {
        'ttl_base_range': (64, 64), # Typical default TTL for Linux
        'window_size_range': [29200, 5840, 4128, 8192, 65535, 14600, 28960, 33600, 42000, 60480, 65160], # Open port SYN-ACK
        'tcp_options_signature': { # Open port SYN-ACK
            # Each signature is a list of (kind, value_representation) tuples, in ORDER
            'Linux_MSS_SACK_TS_WS_NOP_NOP': [
                (2, 'MSS=1460'), (4, 'SACK_OK'), (8, 'TS'), (3, 'WS=8'), (1, 'NOP'), (1, 'NOP')
            ],
            'Linux_MSS_TS_WS_NOP_NOP': [
                (2, 'MSS=1460'), (8, 'TS'), (3, 'WS=8'), (1, 'NOP'), (1, 'NOP')
            ],
            'Linux_MSS_TS_SACK_WS_NOP': [
                (2, 'MSS=1460'), (8, 'TS'), (4, 'SACK_OK'), (3, 'WS=7'), (1, 'NOP')
            ],
            #'Linux_MSS_ONLY': [ # Observed behavior for your Ubuntu 24.04 VM
            #    (2, 'MSS=1460')
            #],
            'Linux_MSS_SACK_TS_WS': [
                (2, 'MSS=1460'), (4, 'SACK_OK'), (8, 'TS'), (3, 'WS=7')
            ]
        },
        'closed_port_window_size_range': [0, 512, 1024, 2048, 4096], # Common for RSTs on Linux
        'closed_port_tcp_options_signature': { # RST packets from closed ports
            'Linux_RST_EmptyOptions': [], # Often no options on RSTs for Linux
            'Linux_RST_MSS': [(2, 'MSS=1460')], # Some Linux kernels might include MSS on RST
            'Linux_RST_NOP_NOP_TS': [(1, 'NOP'), (1, 'NOP'), (8, 'TS')] # Another specific Linux RST pattern
        }
    },
    'Windows': {
        'ttl_base_range': (128, 128), # Typical default TTL for Windows
        'window_size_range': [ 65535, 8192, 16384, 17520, 32768, 65535, 16400], # Open port SYN-ACK    #64240,
        'tcp_options_signature': { # Open port SYN-ACK
            'Windows_MSS_NOP_WS_NOP_NOP_TS': [
                (2, 'MSS=1460'), (1, 'NOP'), (3, 'WS=8'), (1, 'NOP'), (1, 'NOP'), (8, 'TS')
            ],
            'Windows_MSS_TS_SACK_WS': [
                (2, 'MSS=1460'), (8, 'TS'), (4, 'SACK_OK'), (3, 'WS=7')
            ],
            'Windows_MSS_NOP_WS_NOP_TS': [
                (2, 'MSS=1460'), (1, 'NOP'), (3, 'WS=7'), (1, 'NOP'), (8, 'TS')
            ],
            'Windows_MSS1370_SAck_TS_WS': [ # From your debug output
                (2, 'MSS=1370'), (4, 'SACK_OK'), (8, 'TS'), (3, 'WS=7') 
            ],
            'Windows_MSS1370_NOP_WS_NOP_NOP_TS': [ # If it has NOPs with MSS 1370
                (2, 'MSS=1370'), (1, 'NOP'), (3, 'WS=8'), (1, 'NOP'), (1, 'NOP'), (8, 'TS')
            ],
            #
            #'Windows_MSS1370_ONLY': [ # From your debug output (if only MSS is sent)
            #    (2, 'MSS=1370')
            #],
            # 'Windows_MSS_ONLY': [ # This was removed to prevent duplicate matches with Linux_MSS_ONLY
            #     (2, 'MSS=1460')
            #]
        },
        'closed_port_window_size_range': [8192, 16384, 65535], # Common for RSTs on Windows
        'closed_port_tcp_options_signature': { # RST packets from closed ports
            'Windows_RST_EmptyOptions': [], # Some Windows versions send empty options on RST
            'Windows_RST_MSS_NOP_TS': [(2, 'MSS=1460'), (1, 'NOP'), (8, 'TS')], # A common pattern for Windows RSTs
            'Windows_RST_MSS_SACK_TS': [(2, 'MSS=1460'), (4, 'SACK_OK'), (8, 'TS')], # Another pattern
        }
    },
    'Cisco': {
        'ttl_base_range': (255, 255), # Typical default TTL for Cisco routers/devices
        'window_size_range': [16384, 4128], # Common for some network devices
        'tcp_options_signature': { # Open port SYN-ACK
            'Cisco_MSS_NOP_NOP': [ # Simple options set
                (2, 'MSS=1460'), (1, 'NOP'), (1, 'NOP')
            ],
            'Cisco_MSS_NOP': [
                (2, 'MSS=1460'), (1, 'NOP')
            ]
        },
        'closed_port_window_size_range': [4128, 8192, 16384], # Can vary
        'closed_port_tcp_options_signature': { # RST packets from closed ports
            'Cisco_RST_EmptyOptions': [] # Often empty for network devices
        }
    }
}

# Add a list of essential ports to always scan
ESSENTIAL_PORTS = {
    21,   # FTP
    22,   # SSH
    23,   # Telnet
    25,   # SMTP
    53,   # DNS (TCP)
    80,   # HTTP
    110,  # POP3
    139,  # NetBIOS Session Service
    143,  # IMAP
    443,  # HTTPS
    445,  # SMB/CIFS (Common for Windows)
    1433, # Microsoft SQL Server
    1521, # Oracle Listener
    3306, # MySQL
    5432, # PostgreSQL
    5900, # VNC
    8080, # HTTP-alt
}

# --- Helper Function for TCP Options Simplification ---
def _simplify_tcp_options_for_comparison(scapy_options):
    simplified = []
    # print(f"DEBUG_RAW_SCAPY_OPTIONS: {scapy_options}") # Keep this for debugging if needed
    for opt_kind, opt_value in scapy_options:
        # Scapy can return options as (numeric_kind, value) OR (string_label, value)
        
        # Handle known numeric kinds first
        if opt_kind == 2: # Numeric kind for MSS
            simplified.append((2, f'MSS={opt_value}')) 
        elif opt_kind == 4: # Numeric kind for SACK_OK
            simplified.append((4, 'SACK_OK'))
        elif opt_kind == 8: # Numeric kind for Timestamp
            simplified.append((8, 'TS'))
        elif opt_kind == 3: # Numeric kind for Window Scale
            simplified.append((3, f'WS={opt_value}'))
        elif opt_kind == 1: # Numeric kind for NOP
            simplified.append((1, 'NOP'))
        elif opt_kind == 0: # Numeric kind for EOL
            simplified.append((0, 'EOL'))
        
        # Handle string labels for kinds (as seen in some Scapy versions/outputs)
        elif opt_kind == 'MSS': 
            simplified.append((2, f'MSS={opt_value}'))
        elif opt_kind == 'SAckOK': # Scapy uses 'SAckOK' string for SACK Permitted
            simplified.append((4, 'SACK_OK'))
        elif opt_kind == 'Timestamp':
            simplified.append((8, 'TS'))
        elif opt_kind == 'WScale':
            simplified.append((3, f'WS={opt_value}'))
        elif opt_kind == 'NOP':
            simplified.append((1, 'NOP'))
        elif opt_kind == 'EOL':
            simplified.append((0, 'EOL'))
        
        else:
            # Fallback for truly unknown or unexpected options
            simplified.append((opt_kind, f'UNKNOWN_OPT_{str(opt_kind)}_{str(opt_value)}'))
    return simplified


# --- Core Packet Sending Function ---
def send_and_receive_packet(target_ip, port, flags="S", timeout=1, custom_ttl=None):
    """
    Crafts and sends a TCP packet with specified flags, then returns the response.
    """
    try:
        ip_layer = IP(dst=target_ip)
        if custom_ttl is not None:
            ip_layer.ttl = custom_ttl
        
        tcp_layer = TCP(dport=port, flags=flags, sport=RandShort())
        
        response = sr1(ip_layer / tcp_layer, timeout=timeout, verbose=0)
        return response
    except Exception as e:
        # print(f"Error sending packet to {target_ip}:{port} with flags {flags}: {e}", file=sys.stderr)
        return None 


# --- Port Scanning Function ---
def syn_scan(target_ip, ports):
    """
    Perform a TCP SYN (half-open) scan on the given ports.
    """
    open_ports = []
    closed_ports = []
    filtered_ports = []
    # New: Store detailed responses for closed ports
    closed_port_responses_data = {} 
    
    print(f"\n[*] Performing SYN scan on {target_ip} ({len(ports)} ports)...")
    
    for i, port in enumerate(ports):
        sys.stdout.write(f"\rScanning port {port} ({i+1}/{len(ports)})")
        sys.stdout.flush()
        
        response = send_and_receive_packet(target_ip, port, flags="S")
        
        if response:
            if response.haslayer(TCP):
                if response[TCP].flags == 0x12:  # SYN-ACK
                    open_ports.append(port)
                    # Send an RST to gracefully close the connection
                    sr(IP(dst=target_ip)/TCP(dport=port, flags="R", sport=response[TCP].dport, ack=response[TCP].seq + 1), timeout=0.1, verbose=0)
                elif response[TCP].flags == 0x14: # RST-ACK
                    closed_ports.append(port)
                    # Store data for closed port analysis
                    closed_port_responses_data[port] = {
                        'window': response[TCP].window,
                        'options': response[TCP].options
                    }
            elif response.haslayer(ICMP) and response[ICMP].type == 3 and response[ICMP].code in [1, 2, 3, 9, 10, 13]:
                # ICMP Destination Unreachable codes (Host/Port/Admin Filtered)
                filtered_ports.append(port)
            else:
                # Unexpected TCP error or other ICMP error could indicate filtering
                filtered_ports.append(port)
        else:
            # No response usually means the port is filtered by a firewall (packet dropped)
            filtered_ports.append(port)
        
    sys.stdout.write("\r" + " " * 80 + "\r") # Clear the line, increased width for progress
    sys.stdout.flush()
    return open_ports, closed_ports, filtered_ports, closed_port_responses_data
            
                
def stealth_scan(target_ip, ports, scan_type="NULL"):
    """
    Performs NULL, FIN, XMAS scans to bypass simple firewalls or detect their presence.
    Returns Ports that do not send RST-ACK (implying open or filtered).
    """
    open_or_filtered_ports = []
    print(f"\n[*] Performing {scan_type} Scan on {target_ip} ({len(ports)} ports)...")
    
    flags = ""
    if scan_type.upper() == "NULL":
        flags = "" 
    elif scan_type.upper() == "FIN":
        flags = "F"
    elif scan_type.upper() == "XMAS":
        flags = "FPU" 
    
    for i, port in enumerate(ports):
        sys.stdout.write(f"\rScanning port {port} ({i+1}/{len(ports)})")
        sys.stdout.flush()
        
        response = send_and_receive_packet(target_ip, port, flags=flags)
        
        if response:
            if response.haslayer(TCP) and response[TCP].flags == 0x14: # RST-ACK
                pass # Port is normally closed
            else:
                open_or_filtered_ports.append(port)
        else:
            open_or_filtered_ports.append(port)

    sys.stdout.write("\r" + " " * 80 + "\r") # Clear the line
    sys.stdout.flush()   
    return open_or_filtered_ports
    

# --- Banner Grabbing ---
def banner_grab(target_ip, open_ports, timeout=3):
    """
    Connects to open TCP ports and attempts to retrieve service banners.
    """
    service_banners = {}
    print(f"\n[*] Performing banner grabbing on {target_ip} ({len(open_ports)} ports)...")

    for i, port in enumerate(open_ports):
        sys.stdout.write(f"\rGrabbing banner from port {port} ({i+1}/{len(open_ports)})")
        sys.stdout.flush()

        sock = None
        current_port_banner = "" # Store banner for current port

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((target_ip, port))

            # --- Protocol-specific actions (send data if needed) ---
            if port == 80 or port == 443 or port == 8080: # HTTP/HTTPS
                sock.send(f"GET / HTTP/1.1\r\nHost: {target_ip}\r\nUser-Agent: CustomScanner/1.0\r\nConnection: close\r\n\r\n".encode())
            elif port == 21: # FTP
                sock.send(b"HELP\r\n")
            elif port == 25: # SMTP
                sock.send(b"HELO example.com\r\n")
            # For SSH (22), Telnet (23), SMB (445), DNS (53) - no initial send needed, just read what's sent immediately

            # --- Read banner after connection or after sending ---
            full_banner_chunks = []
            while True:
                try:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break # No more data
                    full_banner_chunks.append(chunk)

                    # Heuristic to stop reading if enough data has been collected for typical banners
                    if port == 22 and b'\n' in chunk and len(full_banner_chunks) > 1:
                        break # SSH: stop after getting initial ID + some custom banner
                    if (port == 80 or port == 443 or port == 8080) and b'\r\n\r\n' in chunk:
                        break # HTTP: Stop after headers (double CRLF)
                    if port == 445 and len(full_banner_chunks) > 0 and len(chunk) < 4096: # For SMB, just grab initial bytes if any
                        break # SMB is complex, but often sends initial bytes. Grab them.
                    # For other simple protocols, continue reading until timeout
                except socket.timeout:
                    break # Stop if no data received within timeout
                except Exception as e:
                    # Catch other read errors and break from the read loop
                    break

            # Decode and store the banner
            current_port_banner = b"".join(full_banner_chunks).decode(errors='ignore').strip()
            if current_port_banner:
                service_banners[port] = current_port_banner
            elif port == 445: # Specific message for SMB if nothing decodable
                service_banners[port] = "No readily decodable banner received (SMB needs negotiation)."
            else: # Generic empty response for other ports
                service_banners[port] = "No banner received (empty response)."


        except socket.timeout:
            service_banners[port] = "Timeout during banner grab."
        except ConnectionRefusedError:
            service_banners[port] = "Connection refused during banner grab (port might have closed)."
        except Exception as e:
            service_banners[port] = f"Error during banner grab: {e}"
        finally:
            if sock is not None:
                sock.close()

    sys.stdout.write("\r" + " " * 80 + "\r")
    sys.stdout.flush()
    return service_banners



# --- OS/Version Inference ---
def get_initial_ttl(target_ip):
    """This provides a base TTL value by sending an ICMP echo request."""
    try:
        ans = sr1(IP(dst=target_ip)/ICMP(), timeout=1, verbose=0)
        if ans:
            return ans.ttl
        return None
    except Exception as e:
        return None


def infer_os(target_ip, open_ports, service_banners, closed_port_responses_data):
    """Infer the OS based on TTL, TCP characteristics, and service banners."""
    predicted_os = "Unknown"
    os_clues = []
    confidence_score = 0
    
    conflicting_clues = []

    # 1. TTL Analysis (initial, less precise guess)
    received_ttl = get_initial_ttl(target_ip)
    if received_ttl is not None:
        if received_ttl <= 64:
            os_clues.append(f"TTL ({received_ttl}) is low (likely originated from 64), suggesting Linux/Unix.")
            if "windows" in predicted_os.lower() and confidence_score < 20:
                conflicting_clues.append(f"TTL {received_ttl} conflicts with prior Windows clues.")
            predicted_os = "Linux/Unix"
            confidence_score += 20
        elif 64 < received_ttl <= 128:
            os_clues.append(f"TTL ({received_ttl}) is high (likely originated from 128), suggesting Windows.")
            if "linux" in predicted_os.lower() and confidence_score <20:
                conflicting_clues.append(f"TTL {received_ttl} conflicts with prior Linux clues.")
            predicted_os = "Windows"
            confidence_score += 20
        elif received_ttl > 128:
             os_clues.append(f"TTL ({received_ttl}) is very high (likely originated from 255), suggesting Cisco/Router or older OS.")
             predicted_os = "Cisco/Router" # Provisional guess
             confidence_score += 15
    else:
        os_clues.append("Could not retrieve TTL for initial OS guess.")
        

    if 445 in open_ports: # SMB/CIFS is a very strong Windows indicator
            os_clues.append(f"Port 445 (SMB/CIFS) is open, suggesting Windows.")
            if "linux" in predicted_os.lower() or "unix" in predicted_os.lower():
                conflicting_clues.append(f"Port 445 open conflicts with prior Linux/Unix clues.")
                if predicted_os=="unknown":
                    predicted_os = "Windows" # Provisional strong guess
                    confidence_score += 30 # High confidence for this clue
    

    # 2. OS/Version inference from service banners (High confidence)
    for port, banner in service_banners.items():
        banner_lower = banner.lower()
        
        # Web Servers
        if "apache" in banner_lower:
            os_clues.append(f"Port {port} (HTTP): Apache detected.")
            match = re.search(r"apache/([\d.]+)", banner_lower)
            if match:
                os_clues.append(f"  Version: {match.group(1)}")
            if "windows" in predicted_os.lower() and confidence_score < 50:
                 conflicting_clues.append(f"Apache detected on port {port} conflicts with prior Windows clues.")
            predicted_os = "Linux/Unix (Apache)"
            confidence_score += 50 
            
        elif "nginx" in banner_lower:
            os_clues.append(f"Port {port} (HTTP): Nginx detected.")
            match = re.search(r"nginx/([\d.]+)", banner_lower)
            if match:
                os_clues.append(f"  Version: {match.group(1)}")
            if "windows" in predicted_os.lower() and confidence_score < 50:
                 conflicting_clues.append(f"Nginx detected on port {port} conflicts with prior Windows clues.")
            predicted_os = "Linux/Unix (Nginx)"
            confidence_score += 50
        
        elif "microsoft-iis" in banner_lower or "asp.net" in banner_lower:
            os_clues.append(f"Port {port} (HTTP): Microsoft IIS detected. Strong indicator for Windows.")
            match = re.search(r"microsoft-iis/([\d.]+)", banner_lower)
            if match:
                os_clues.append(f"  Version: {match.group(1)}")
            if "linux" in predicted_os.lower() or "unix" in predicted_os.lower() and confidence_score < 60:
                 conflicting_clues.append(f"Microsoft IIS detected on port {port} conflicts with prior Linux/Unix clues.")
            predicted_os = "Windows (IIS)"
            confidence_score += 60    
        
        # SSH
        if "ssh" in banner_lower:
            os_clues.append(f"Port {port} (SSH): SSH service detected.") 
            match_openssh = re.search(r"openssh/([\d.]+)", banner_lower)
            if match_openssh:
                os_clues.append(f"  OpenSSH Version: {match_openssh.group(1)}")
                
            if "ubuntu" in banner_lower:
                os_clues.append(f"  Distribution: Ubuntu detected from SSH.") 
                predicted_os = "Linux (Ubuntu)"
                confidence_score += 45
            elif "debian" in banner_lower:
                os_clues.append(f"  Distribution: Debian detected from SSH.")
                predicted_os = "Linux (Debian)"
                confidence_score += 45
            elif "redhat" in banner_lower or "rhel" in banner_lower:
                os_clues.append(f"  Distribution: Red Hat/RHEL detected from SSH.")
                predicted_os = "Linux (RedHat)"     
                confidence_score += 45
            elif "centos" in banner_lower:
                os_clues.append(f"  Distribution: CentOS detected from SSH.")
                predicted_os = "Linux (CentOS)"
                confidence_score += 45
            elif "dropbear" in banner_lower:
                os_clues.append("  Service: Dropbear SSH detected (common on embedded Linux/IoT devices).")
                predicted_os = "Linux/Embedded (Dropbear SSH)"
                confidence_score += 45
            elif "freebsd" in banner_lower:
                 os_clues.append(f"  Distribution: FreeBSD detected from SSH.")
                 predicted_os = "FreeBSD"
                 confidence_score += 45
            elif "unknown" in predicted_os.lower() or ("windows" in predicted_os.lower() and confidence_score < 40): 
                 predicted_os = "Linux/Unix"
                 confidence_score += 10
        
        # Database
        if "mysql" in banner_lower:
            os_clues.append(f"Port {port} (MySQL): MySQL detected.")
            match_mysql = re.search(r"mysql.*?([\d.]+)", banner_lower)
            if match_mysql:
                os_clues.append(f"  MySQL version: {match_mysql.group(1)}")
                
            if "unknown" in predicted_os.lower() and confidence_score < 30:
                predicted_os = "Linux/Unix (MySQL)" 
                confidence_score += 10
                
        elif "microsoft sql server" in banner_lower or "ms-sql" in banner_lower or "tds" in banner_lower:
            os_clues.append(f"Port {port} (SQL): Microsoft SQL Server detected. Strong indicator for Windows.")
            if "linux" in predicted_os.lower() and confidence_score < 50:
                 conflicting_clues.append(f"MS SQL detected on port {port} conflicts with prior Linux clues.")
            predicted_os = "Windows (MS SQL)"
            confidence_score += 50
            
        # --- NEW: PostgreSQL and Oracle Database Checks ---
        elif "postgresql" in banner_lower:
            os_clues.append(f"Port {port} (Database): PostgreSQL detected.")
            match_pg = re.search(r"postgresql ([\d.]+)", banner_lower)
            if match_pg:
                os_clues.append(f"  Version: {match_pg.group(1)}")
            # PostgreSQL is strongly associated with Linux
            if "unknown" in predicted_os.lower() :
                predicted_os = "Linux/Unix (PostgreSQL)"
                confidence_score += 10 # Moderate confidence for OS clue, high for service
        
        
        elif "oracle" in banner_lower or "tns" in banner_lower: # TNS is Oracle's listener protocol
            os_clues.append(f"Port {port} (Database): Oracle detected.")
            # Oracle banners can be complex, general detection for now
            if "unknown" in predicted_os.lower() and confidence_score < 30:
                predicted_os = "Unknown (Oracle DB)" # Oracle is cross-platform, so less direct OS clue
                confidence_score += 10 # Low confidence for OS, but high for service detection

            
        # FTP
        if "ftp" in banner_lower:
            os_clues.append(f"Port {port} (FTP) detected.")

            if "microsoft" in banner_lower:
                os_clues.append("  Service: Microsoft FTP service. Likely Windows.")
                if "linux" in predicted_os.lower() and confidence_score <30:
                     conflicting_clues.append(f"Microsoft FTP detected on port {port} conflicts with prior Linux clues.")
                if "unknown" in predicted_os.lower():
                    predicted_os = "Windows (FTP)"
                    confidence_score += 30
                    
            elif "vsftpd" in banner_lower:
                os_clues.append("  Service: vsftpd detected. Likely Linux/Unix.")
                if "windows" in predicted_os.lower() and confidence_score  <30:
                     conflicting_clues.append(f"vsftpd detected on port {port} conflicts with prior Windows clues.")
                if "unknown" in predicted_os.lower():
                    predicted_os = "Linux/Unix (vsftpd)"
                    confidence_score += 30   
                    
            elif "proftpd" in banner_lower:
                os_clues.append("  Service: proftpd detected. Likely Linux/Unix.")
                if "windows" in predicted_os.lower() and confidence_score < 30:
                     conflicting_clues.append(f"proftpd detected on port {port} conflicts with prior Windows clues.")
                if "unknown" in predicted_os.lower():
                    predicted_os = "Linux/Unix (proftpd)"
                    confidence_score += 30      
        
        # DNS (Port 53) - Limited banner info, but some versions expose themselves
        if port == 53 and "bind" in banner_lower: 
            os_clues.append(f"Port {port} (DNS): BIND DNS server detected.")
            if "ubuntu" in banner_lower or "debian" in banner_lower:
                os_clues.append(f"  Distribution: Linux detected from BIND banner.")
                predicted_os = "Linux (BIND DNS)"
                confidence_score += 20
            elif "unknown" in predicted_os.lower() and confidence_score < 20:
                predicted_os = "Linux/Unix"
                confidence_score += 5


        
    # 3. Aggressive OS Fingerprints based on TCP/IP stack behavior (from SYN-ACK from Open Ports)
    for port in open_ports:
        response_synack = send_and_receive_packet(target_ip, port, flags="S") # Re-send to get fresh response if needed
        if response_synack and response_synack.haslayer(TCP) and response_synack[TCP].flags == 0x12: # Check for SYN-ACK
            tcp_response = response_synack[TCP]
            window_size = tcp_response.window
            print(f"DEBUG_RAW_SCAPY_OPEN_OPTIONS for port {port}: {tcp_response.options}")
            
            # --- Open Port SYN-ACK Window Size ---
            if window_size in OS_FINGERPRINTS['Windows']['window_size_range']:
                os_clues.append(f"Port {port} (SYN-ACK Window Size: {window_size}) suggests Windows.")
                if "linux" in predicted_os.lower() and confidence_score < 35: # Simplified this check for clarity
                    conflicting_clues.append(f"Port {port} (WS {window_size}) conflicts with prior Linux clues.")
                    predicted_os = "Windows" 
                    confidence_score += 35 # Increased confidence if it overrides
                elif "unknown" in predicted_os.lower():
                    predicted_os = "Windows"
                    confidence_score += 35
                
            elif window_size in OS_FINGERPRINTS['Linux']['window_size_range']:
                os_clues.append(f"Port {port} (SYN-ACK Window Size: {window_size}) suggests Linux/Unix.")
                if "windows" in predicted_os.lower() and confidence_score <35: # Simplified this check for clarity
                    conflicting_clues.append(f"Port {port} (WS {window_size}) conflicts with prior Windows clues.")
                    predicted_os = "Linux/Unix" 
                    confidence_score += 35
                elif "unknown" in predicted_os.lower():
                    predicted_os = "Linux/Unix"
                    confidence_score += 35
                    
            # --- Open Port TCP Options Signature (Fuzzy Matching) ---
            received_options_formatted = _simplify_tcp_options_for_comparison(tcp_response.options)
            
            # Remove this temporary debug line (if it's still there)
            # if port == 80: # Debugging line for specific port
            #     print(f"DEBUG: Processed options for port {port} (Open): {received_options_formatted}")

            for os_name, data in OS_FINGERPRINTS.items():
                if 'tcp_options_signature' in data: # Check signatures for open ports
                    for sig_name, signature_list in data['tcp_options_signature'].items():
                        score_for_this_signature = 0
                        max_possible_score = len(signature_list) * 2
                        
                        for i, (sig_kind, sig_val_hint) in enumerate(signature_list):
                            if i < len(received_options_formatted): 
                                received_kind, received_val_hint = received_options_formatted[i]
                                
                                if sig_kind == received_kind:
                                    score_for_this_signature += 1 
                                    
                                    if sig_val_hint == received_val_hint or sig_val_hint == 'TS': # 'TS' is dynamic
                                        score_for_this_signature += 1 
                            
                        len_diff = abs(len(received_options_formatted) - len(signature_list))
                        if len_diff > 0:
                            score_for_this_signature -= (len_diff * 0.5) 
                            if score_for_this_signature < 0: score_for_this_signature = 0 

                        if max_possible_score > 0:
                            percentage_match = (score_for_this_signature / max_possible_score) * 100
                        else:
                            percentage_match = 0 

                        if percentage_match >= 75: 
                            os_clues.append(f"Port {port} (Open TCP options '{sig_name}' {percentage_match:.0f}%) suggests {os_name}.")
                            added_confidence = int(percentage_match / 2.5) 
                            
                            # Refined logic: Only update predicted_os if the new clue is significantly stronger
                            # or if the current prediction is 'Unknown'.
                            # Also, prioritize higher-confidence (banner/TTL) clues over lower-level TCP options.
                            
                            # Simple rule: if we found a strong OS clue (banner, TTL) don't easily override
                            # unless this TCP option clue is *very* strong for a different OS.
                            
                            # A simple check to avoid over-reporting conflicting clues from generic signatures
                            if predicted_os.lower() == "unknown" or \
                               (os_name.lower() not in predicted_os.lower() and confidence_score < 70 and added_confidence > (confidence_score / 2)):
                                predicted_os = os_name
                                confidence_score += added_confidence
                                if os_name.lower() not in predicted_os.lower(): 
                                    conflicting_clues.append(f"Port {port} (Open TCP options '{sig_name}' {percentage_match:.0f}%) suggests {os_name}, potentially conflicting with earlier {predicted_os} clues.")
                            else:
                                # If it's the same OS, or not strong enough to override, still add confidence (but less)
                                confidence_score = max(confidence_score, confidence_score + added_confidence / 2) 


    # --- Aggressive OS Fingerprints based on TCP/IP stack behavior (from RST from Closed Ports) ---
    for port, response_data in closed_port_responses_data.items():
        rst_window = response_data['window']
        rst_options = response_data['options']

        # --- Closed Port RST Window Size ---
        if rst_window in OS_FINGERPRINTS['Windows']['closed_port_window_size_range']:
            os_clues.append(f"Port {port} (RST Window Size: {rst_window}) suggests Windows.")
            if "linux" in predicted_os.lower() and confidence_score <25: # Simplified
                conflicting_clues.append(f"Port {port} (RST WS {rst_window}) conflicts with prior Linux clues.")
                predicted_os = "Windows"
                confidence_score += 25 # Slightly lower confidence than SYN-ACK from open
            elif "unknown" in predicted_os.lower():
                predicted_os = "Windows"
                confidence_score += 25
        elif rst_window in OS_FINGERPRINTS['Linux']['closed_port_window_size_range']:
            os_clues.append(f"Port {port} (RST Window Size: {rst_window}) suggests Linux/Unix.")
            if "windows" in predicted_os.lower() and confidence_score <25: # Simplified
                conflicting_clues.append(f"Port {port} (RST WS {rst_window}) conflicts with prior Windows clues.")
                predicted_os = "Linux/Unix"
                confidence_score += 25
            elif "unknown" in predicted_os.lower():
                predicted_os = "Linux/Unix"
                confidence_score += 25
        
        # --- Closed Port TCP Options Signature (Fuzzy Matching) ---
        received_rst_options_formatted = _simplify_tcp_options_for_comparison(rst_options)
        
        # Debugging line for specific port's RST options
        # if port == 22: # Example: if you expect port 22 to be closed
        #     print(f"DEBUG: Processed options for port {port} (Closed RST): {received_rst_options_formatted}")

        for os_name, data in OS_FINGERPRINTS.items():
            if 'closed_port_tcp_options_signature' in data: # Check signatures for closed ports
                for sig_name, signature_list in data['closed_port_tcp_options_signature'].items():
                    score_for_this_signature = 0
                    max_possible_score = len(signature_list) * 2
                    
                    for i, (sig_kind, sig_val_hint) in enumerate(signature_list):
                        if i < len(received_rst_options_formatted): 
                            received_kind, received_val_hint = received_rst_options_formatted[i]
                            
                            if sig_kind == received_kind:
                                score_for_this_signature += 1 
                                
                                if sig_val_hint == received_val_hint or sig_val_hint == 'TS': # 'TS' is dynamic
                                    score_for_this_signature += 1 
                        
                    len_diff = abs(len(received_rst_options_formatted) - len(signature_list))
                    if len_diff > 0:
                        score_for_this_signature -= (len_diff * 0.5) 
                        if score_for_this_signature < 0: score_for_this_signature = 0 

                    if max_possible_score > 0:
                        percentage_match = (score_for_this_signature / max_possible_score) * 100
                    else:
                        percentage_match = 0 

                    if percentage_match >= 75: # Use same threshold for consistency
                        os_clues.append(f"Port {port} (Closed RST options '{sig_name}' {percentage_match:.0f}%) suggests {os_name}.")
                        added_confidence = int(percentage_match / 3) # Slightly lower confidence than open port options
                        
                        if "unknown" in predicted_os.lower() or (os_name.lower() not in predicted_os.lower() and confidence_score < 60 and added_confidence > (confidence_score / 3)):
                            predicted_os = os_name
                            confidence_score += added_confidence
                            if os_name.lower() not in predicted_os.lower(): 
                                conflicting_clues.append(f"Port {port} (Closed RST options '{sig_name}' {percentage_match:.0f}%) suggests {os_name}, potentially conflicting with earlier {predicted_os} clues.")
                        else:
                            confidence_score = max(confidence_score, confidence_score + added_confidence / 2) 


    # Final prediction based on cumulative confidence
    if confidence_score >= 80:
        predicted_os = f"Highly Likely {predicted_os}"
    elif confidence_score >= 50:
        predicted_os = f"Likely {predicted_os}"
    elif confidence_score >= 20:
        predicted_os = f"Possibly {predicted_os}"
    else:
        predicted_os = f"Uncertain ({predicted_os})"
    
    return predicted_os, os_clues, conflicting_clues


# --- Main Scanner Execution ---
def run_comprehensive_scan(target_ip, port_range_start, port_range_end):
    """
    Executes the full sequence of scanning and detection.
    """
    # Create a set of ports from user input range
    user_ports = set(range(port_range_start, port_range_end + 1))
    
    # Combine user-specified ports with essential ports
    # Use a set for efficient union and automatic de-duplication
    ports_to_scan_set = user_ports.union(ESSENTIAL_PORTS)
    
    # Convert back to a sorted list for consistent scanning order
    ports_to_scan = sorted(list(ports_to_scan_set))
    
    print(f"\n[*] Starting comprehensive scan on {target_ip} for {len(ports_to_scan)} ports (range {port_range_start}-{port_range_end} + essential ports).")

    # Step 1: SYN Scan - Now returns closed_port_responses_data
    open_ports, closed_ports, filtered_ports, closed_port_responses_data = syn_scan(target_ip, ports_to_scan)

    print(f"\n--- SYN Scan Results for {target_ip} ---")
    print(f"  Open Ports: {', '.join(map(str, sorted(open_ports))) if open_ports else 'None'}")
    print(f"  Closed Ports: {', '.join(map(str, sorted(closed_ports))) if closed_ports else 'None'}")
    print(f"  Filtered Ports: {', '.join(map(str, sorted(filtered_ports))) if filtered_ports else 'None'}")

    # Step 2: Stealth Scans (using only identified open/filtered ports for efficiency)
    ports_for_stealth = sorted(list(set(open_ports + filtered_ports)))
    
    if ports_for_stealth:
        null_scan_results = stealth_scan(target_ip, ports_for_stealth, "NULL")
        fin_scan_results = stealth_scan(target_ip, ports_for_stealth, "FIN")
        xmas_scan_results = stealth_scan(target_ip, ports_for_stealth, "XMAS")

        print(f"\n--- Stealth Scan Insights ---")
        print(f"  NULL Scan (Open/Filtered): {', '.join(map(str, sorted(null_scan_results))) if null_scan_results else 'None'}")
        print(f"  FIN Scan (Open/Filtered): {', '.join(map(str, sorted(fin_scan_results))) if fin_scan_results else 'None'}")
        print(f"  XMAS Scan (Open/Filtered): {', '.join(map(str, sorted(xmas_scan_results))) if xmas_scan_results else 'None'}")
        print("  (Note: These ports did not respond with RST-ACK, implying they are Open or Filtered by a firewall.)")
    else:
        print("\nNo ports identified for stealth scans (all were closed by SYN scan).")
    
    # Step 3: Banner Grabbing
    service_banners = {}
    if open_ports: 
        service_banners = banner_grab(target_ip, open_ports)
        print(f"\n--- Service Banners for {target_ip} ---")
        if service_banners:
            for port in sorted(service_banners.keys()):
                banner_preview = service_banners[port].splitlines()[0] if service_banners[port] else "No banner detected."
                if len(banner_preview) > 100:
                    banner_preview = banner_preview[:97] + "..."
                print(f"  Port {port}: {banner_preview}")
        else:
            print("  No banners retrieved (services might not send banners or connection issues).")
    else:
        print("\nNo open ports found for banner grabbing.")

    # Step 4: OS and Version Inference - Now passes closed_port_responses_data
    predicted_os, os_clues, conflicting_clues = infer_os(target_ip, open_ports, service_banners, closed_port_responses_data)

    print(f"\n--- OS and Version Inference for {target_ip} ---")
    print(f"  Predicted OS: {predicted_os}")
    print("  OS Clues & Service Details:")
    if os_clues:
        for clue in os_clues:
            print(f"  - {clue}")
    else:
        print("  No specific OS clues found beyond basic scan.")
    
    if conflicting_clues:
        print("\n  Conflicting Clues Detected:")
        for clue in conflicting_clues:
            print(f"  - {clue}")

    print("\n[*] Scan complete.")


# --- Main Entry Point ---
if __name__ == "__main__":
    
    print("--- Python Port Scanning & OS/Version Detector ---")
    print("NOTE: This script requires root privileges to run Scapy's packet crafting functions.")

    target_ip_input = input("Enter the target IP address: ")
    try:
        socket.inet_aton(target_ip_input)
    except socket.error:
        print("Invalid IP address format.")
        sys.exit(1)

    try:
        start_port_input = input("Enter the starting port (e.g., 1): ")
        end_port_input = input("Enter the ending port (e.g., 100): ")
        
        start_port = int(start_port_input)
        end_port = int(end_port_input)

        if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535 and start_port <= end_port):
            raise ValueError("Port numbers must be between 1 and 65535, and start port <= end port.")
    except ValueError as e:
        print(f"Invalid port input: {e}")
        sys.exit(1)

    run_comprehensive_scan(target_ip_input, start_port, end_port)