# Comprehensive Network Scanner & OS Fingerprinting Tool

## Project Overview

This cybersecurity project implements a sophisticated network scanner that combines multiple reconnaissance techniques including port scanning, OS fingerprinting, and service detection. The tool demonstrates advanced network security concepts through practical implementation of various scanning methodologies.

---

## Table of Contents

1. [Architecture Overview](#architecture-overview)
2. [Code Structure Analysis](#code-structure-analysis)
3. [Packet Creation and Manipulation](#packet-creation-and-manipulation)
4. [Scanning Techniques](#scanning-techniques)
5. [OS Fingerprinting Methods](#os-fingerprinting-methods)
6. [Code Flow Analysis](#code-flow-analysis)
7. [Security Implications](#security-implications)
8. [Implementation Details](#implementation-details)

---

## Architecture Overview

### High-Level Design

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   User Input    │───▶│  Main Scanner   │───▶│   Results &     │
│  (IP & Ports)   │    │    Engine       │    │   Analysis      │
└─────────────────┘    └─────────────────┘    └─────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────┐
│                    Core Scanning Modules                        │
├─────────────────┬─────────────────┬─────────────────┬───────────┤
│   SYN Scan      │  Stealth Scans  │ Banner Grabbing │ OS Finger │
│   (TCP Connect) │  (NULL/FIN/XMAS)│   (Service Det) │ printing  │
└─────────────────┴─────────────────┴─────────────────┴───────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────┐
│                    Packet Crafting Layer                        │
│              (Scapy - IP/TCP/ICMP Headers)                     │
└─────────────────────────────────────────────────────────────────┘
```

### Key Components

1. **Packet Crafting Engine**: Uses Scapy for creating custom TCP/IP packets
2. **Multi-Method Scanner**: Implements SYN, NULL, FIN, and XMAS scans
3. **OS Fingerprinting System**: Analyzes TCP stack behaviors and service banners
4. **Service Detection Module**: Grabs banners and identifies running services

---

## Code Structure Analysis

### 1. Import Dependencies and Configuration

```python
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
```

**Purpose**: 
- **Scapy**: Advanced packet manipulation library for crafting custom network packets
- **Socket**: Standard TCP connections for banner grabbing
- **Re**: Regular expressions for banner analysis
- **Sys**: System operations and error handling

### 2. OS Fingerprint Database

The scanner includes a comprehensive fingerprint database:

```python
OS_FINGERPRINTS = {
    'Linux': {
        'ttl_base_range': (64, 64),
        'window_size_range': [29200, 5840, 4128, 8192, 65535, 14600],
        'tcp_options_signature': {
            'Linux_MSS_SACK_TS_WS_NOP_NOP': [
                (2, 'MSS=1460'), (4, 'SACK_OK'), (8, 'TS'), (3, 'WS=8'), (1, 'NOP'), (1, 'NOP')
            ]
        }
    }
}
```

**Analysis**:
- **TTL Values**: Linux typically uses 64, Windows uses 128, Cisco uses 255
- **Window Sizes**: Different OS implementations use characteristic TCP window sizes
- **TCP Options**: The order and combination of TCP options is OS-specific

### 3. Essential Ports Configuration

```python
ESSENTIAL_PORTS = {
    21,   # FTP
    22,   # SSH
    23,   # Telnet
    25,   # SMTP
    53,   # DNS (TCP)
    80,   # HTTP
    443,  # HTTPS
    # ... more critical ports
}
```

**Strategic Importance**: These ports are always scanned regardless of user input, ensuring critical services are never missed during reconnaissance.

---

## Packet Creation and Manipulation

### Core Packet Crafting Function

```python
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
        return None
```

### Packet Structure Analysis

```
┌─────────────────────────────────────────────────────────────┐
│                    IP Header (20 bytes)                     │
├─────────────────────────────────────────────────────────────┤
│ Version │  IHL  │   ToS   │        Total Length            │
├─────────────────────────────────────────────────────────────┤
│      Identification       │ Flags │   Fragment Offset      │
├─────────────────────────────────────────────────────────────┤
│    TTL    │  Protocol  │         Header Checksum          │
├─────────────────────────────────────────────────────────────┤
│                    Source IP Address                        │
├─────────────────────────────────────────────────────────────┤
│                 Destination IP Address                      │
└─────────────────────────────────────────────────────────────┘
┌─────────────────────────────────────────────────────────────┐
│                   TCP Header (20+ bytes)                    │
├─────────────────────────────────────────────────────────────┤
│       Source Port        │      Destination Port           │
├─────────────────────────────────────────────────────────────┤
│                    Sequence Number                          │
├─────────────────────────────────────────────────────────────┤
│                 Acknowledgment Number                       │
├─────────────────────────────────────────────────────────────┤
│Offset │ Res │   Flags   │           Window Size            │
├─────────────────────────────────────────────────────────────┤
│       Checksum           │        Urgent Pointer           │
├─────────────────────────────────────────────────────────────┤
│                    TCP Options (variable)                   │
└─────────────────────────────────────────────────────────────┘
```

### Flag Combinations for Different Scans

| Scan Type | TCP Flags | Binary | Hex | Purpose |
|-----------|-----------|--------|-----|---------|
| SYN | S | 000010 | 0x02 | Connection initiation |
| NULL | (none) | 000000 | 0x00 | Stealth scanning |
| FIN | F | 000001 | 0x01 | Connection termination |
| XMAS | FPU | 101001 | 0x29 | Firewall evasion |
| RST-ACK | RA | 010100 | 0x14 | Connection reset + ack |

---

## Scanning Techniques

### 1. SYN Scan (Half-Open Scan)

```python
def syn_scan(target_ip, ports):
    """
    Perform a TCP SYN (half-open) scan on the given ports.
    """
    open_ports = []
    closed_ports = []
    filtered_ports = []
    closed_port_responses_data = {}
    
    for port in ports:
        response = send_and_receive_packet(target_ip, port, flags="S")
        
        if response:
            if response.haslayer(TCP):
                if response[TCP].flags == 0x12:  # SYN-ACK
                    open_ports.append(port)
                    # Send RST to gracefully close
                    sr(IP(dst=target_ip)/TCP(dport=port, flags="R", 
                       sport=response[TCP].dport, ack=response[TCP].seq + 1), 
                       timeout=0.1, verbose=0)
                elif response[TCP].flags == 0x14: # RST-ACK
                    closed_ports.append(port)
```

**Technical Details**:
- **SYN-ACK (0x12)**: Port is open and listening
- **RST-ACK (0x14)**: Port is closed
- **No Response**: Port is filtered by firewall
- **ICMP Unreachable**: Host/network filtering

### 2. Stealth Scans

```python
def stealth_scan(target_ip, ports, scan_type="NULL"):
    """
    Performs NULL, FIN, XMAS scans to bypass simple firewalls.
    """
    flags = ""
    if scan_type.upper() == "NULL":
        flags = ""  # No flags set
    elif scan_type.upper() == "FIN":
        flags = "F"  # FIN flag only
    elif scan_type.upper() == "XMAS":
        flags = "FPU"  # FIN, PSH, URG flags
```

**Stealth Scan Logic**:
- **NULL Scan**: No TCP flags set - should generate RST if port closed
- **FIN Scan**: FIN flag only - attempts to "close" non-existent connection
- **XMAS Scan**: Multiple flags set - "lights up like Christmas tree"

### 3. Banner Grabbing

```python
def banner_grab(target_ip, open_ports, timeout=3):
    """
    Connects to open TCP ports and attempts to retrieve service banners.
    """
    for port in open_ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((target_ip, port))
        
        if port == 80 or port == 443 or port == 8080:  # HTTP/HTTPS
            sock.send(f"GET / HTTP/1.1\r\nHost: {target_ip}\r\n...".encode())
        elif port == 21:  # FTP
            sock.send(b"HELP\r\n")
        elif port == 25:  # SMTP
            sock.send(b"HELO example.com\r\n")
```

**Protocol-Specific Probes**:
- **HTTP**: Sends GET request to retrieve server information
- **FTP**: Sends HELP command to reveal FTP server details
- **SMTP**: Sends HELO to identify mail server
- **SSH/Telnet**: Often send banner immediately upon connection

---

## OS Fingerprinting Methods

### 1. TTL Analysis

```python
def get_initial_ttl(target_ip):
    """Provides base TTL value by sending ICMP echo request."""
    try:
        ans = sr1(IP(dst=target_ip)/ICMP(), timeout=1, verbose=0)
        if ans:
            return ans.ttl
        return None
    except Exception as e:
        return None
```

**TTL Fingerprinting Logic**:
- **Linux/Unix**: Default TTL = 64
- **Windows**: Default TTL = 128  
- **Cisco/Network Devices**: Default TTL = 255
- **Received TTL**: Original TTL minus hop count

### 2. TCP Window Size Analysis

Different operating systems use characteristic TCP window sizes:

```python
if window_size in OS_FINGERPRINTS['Windows']['window_size_range']:
    os_clues.append(f"Window Size: {window_size} suggests Windows.")
elif window_size in OS_FINGERPRINTS['Linux']['window_size_range']:
    os_clues.append(f"Window Size: {window_size} suggests Linux/Unix.")
```

### 3. TCP Options Fingerprinting

```python
def _simplify_tcp_options_for_comparison(scapy_options):
    """Converts raw TCP options to standardized format for comparison."""
    simplified = []
    for opt_kind, opt_value in scapy_options:
        if opt_kind == 2:  # MSS (Maximum Segment Size)
            simplified.append((2, f'MSS={opt_value}'))
        elif opt_kind == 4:  # SACK_OK (Selective Acknowledgment)
            simplified.append((4, 'SACK_OK'))
        elif opt_kind == 8:  # Timestamp
            simplified.append((8, 'TS'))
        elif opt_kind == 3:  # Window Scale
            simplified.append((3, f'WS={opt_value}'))
        elif opt_kind == 1:  # NOP (No Operation)
            simplified.append((1, 'NOP'))
```

**TCP Options Significance**:
- **MSS (Maximum Segment Size)**: Varies by OS and network configuration
- **SACK_OK**: Selective Acknowledgment support
- **Timestamp**: Used for RTT measurement and PAWS
- **Window Scale**: Allows larger TCP windows
- **NOP**: Padding for alignment

### 4. Service Banner Analysis

```python
# Web Server Detection
if "apache" in banner_lower:
    os_clues.append(f"Apache detected - suggests Linux/Unix")
    predicted_os = "Linux/Unix (Apache)"
    confidence_score += 50

elif "microsoft-iis" in banner_lower:
    os_clues.append(f"Microsoft IIS detected - Strong Windows indicator")
    predicted_os = "Windows (IIS)"
    confidence_score += 60

# SSH Version Detection
if "openssh" in banner_lower:
    if "ubuntu" in banner_lower:
        predicted_os = "Linux (Ubuntu)"
```

---

## Code Flow Analysis

### Main Execution Flow

```
┌─────────────────┐
│   User Input    │
│ (IP, Port Range)│
└─────────┬───────┘
          │
          ▼
┌─────────────────┐
│ Validate Input  │
│ & Merge Ports   │
└─────────┬───────┘
          │
          ▼
┌─────────────────┐
│   SYN Scan      │
│ (Primary Recon) │
└─────────┬───────┘
          │
          ▼
┌─────────────────┐
│ Stealth Scans   │
│(NULL/FIN/XMAS)  │
└─────────┬───────┘
          │
          ▼
┌─────────────────┐
│ Banner Grabbing │
│(Service Detect) │
└─────────┬───────┘
          │
          ▼
┌─────────────────┐
│ OS Fingerprint  │
│  & Analysis     │
└─────────┬───────┘
          │
          ▼
┌─────────────────┐
│ Results Report  │
│ & Confidence    │
└─────────────────┘
```

### Detailed Function Call Hierarchy

```
run_comprehensive_scan()
├── syn_scan()
│   └── send_and_receive_packet()
├── stealth_scan() (×3: NULL, FIN, XMAS)
│   └── send_and_receive_packet()
├── banner_grab()
│   └── socket.connect() [Standard TCP]
└── infer_os()
    ├── get_initial_ttl()
    │   └── sr1(IP/ICMP)
    ├── _simplify_tcp_options_for_comparison()
    └── [Multiple fingerprinting algorithms]
```

### State Management and Data Flow

```python
# Data structures passed between functions:
open_ports = []           # Ports responding with SYN-ACK
closed_ports = []         # Ports responding with RST-ACK  
filtered_ports = []       # No response or ICMP filtered
closed_port_responses_data = {}  # TCP characteristics from closed ports
service_banners = {}      # Banner text from open services
os_clues = []            # Evidence for OS identification
conflicting_clues = []   # Contradictory evidence
```

---

## Security Implications

### Reconnaissance Phase in Cyber Kill Chain

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│ Reconnaissance  │───▶│   Weaponization │───▶│    Delivery     │
│   (This Tool)   │    │                 │    │                 │
└─────────────────┘    └─────────────────┘    └─────────────────┘
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Exploitation  │◄───│ Command Control │◄───│  Installation   │
│                 │    │                 │    │                 │
└─────────────────┘    └─────────────────┘    └─────────────────┘
```

### Attack Surface Discovery

1. **Open Ports**: Potential entry points for exploitation
2. **Service Versions**: Known vulnerabilities in specific versions
3. **OS Information**: Platform-specific exploits
4. **Network Topology**: Understanding of target infrastructure

### Defensive Considerations

**Firewall Evasion Techniques Demonstrated**:
- **Stealth Scans**: Bypass simple stateless firewalls
- **Source Port Randomization**: Avoid detection patterns
- **Timing Variations**: Reduce signature detection

**Detection Avoidance**:
- **Low-profile scanning**: Graceful connection termination
- **Error handling**: Silent failure on network issues
- **Minimal packet volume**: Reduces IDS alert probability

---

## Implementation Details

### Error Handling Strategy

```python
try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((target_ip, port))
    # ... banner grabbing logic
except socket.timeout:
    service_banners[port] = "Timeout during banner grab."
except ConnectionRefusedError:
    service_banners[port] = "Connection refused."
except Exception as e:
    service_banners[port] = f"Error: {e}"
finally:
    if sock is not None:
        sock.close()
```

### Performance Optimizations

1. **Port Set Operations**: Efficient union of user ports and essential ports
2. **Progressive Scanning**: Stealth scans only on identified targets
3. **Timeout Management**: Balanced between thoroughness and speed
4. **Memory Efficiency**: Streaming results rather than large data structures

### Confidence Scoring Algorithm

```python
if confidence_score >= 80:
    predicted_os = f"Highly Likely {predicted_os}"
elif confidence_score >= 50:
    predicted_os = f"Likely {predicted_os}"
elif confidence_score >= 20:
    predicted_os = f"Possibly {predicted_os}"
else:
    predicted_os = f"Uncertain ({predicted_os})"
```

**Scoring Factors**:
- **Service Banners**: +60 points (highest confidence)
- **TCP Window Size**: +35 points
- **TCP Options Match**: +25-40 points (based on accuracy)
- **TTL Analysis**: +20 points
- **Conflict Resolution**: Reduces confidence for contradictory evidence

---

## Conclusion

This network scanner demonstrates sophisticated cybersecurity reconnaissance techniques through practical implementation. The tool combines multiple scanning methodologies, advanced packet crafting, and intelligent OS fingerprinting to provide comprehensive target assessment capabilities. The modular design allows for easy extension and modification for specific security testing requirements.

### Key Technical Achievements

1. **Multi-method Scanning**: Implementation of SYN, NULL, FIN, and XMAS scans
2. **Advanced Fingerprinting**: TCP stack analysis and service banner correlation
3. **Intelligent Analysis**: Confidence scoring and conflict resolution
4. **Production-Ready Code**: Comprehensive error handling and optimization

### Educational Value

This project serves as an excellent demonstration of:
- Network protocol understanding (TCP/IP stack)
- Security reconnaissance methodologies
- Python programming for cybersecurity applications
- Practical implementation of theoretical security concepts

---

*This documentation provides a comprehensive technical analysis suitable for academic presentation and supervisor review.*
