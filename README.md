# Advanced Network Scanner & OS Fingerprinting Tool

## 🔒 Cybersecurity Project Overview

A sophisticated network reconnaissance tool developed as part of our cybersecurity curriculum, demonstrating advanced packet crafting, multiple scanning methodologies, and intelligent OS fingerprinting techniques.

---

## 👥 Team Members & Contributions

**Development Team**: Two cybersecurity students collaborating on advanced network security research

### 🛠️ What We Built Together

This project represents our combined effort to create a production-grade network scanner that goes beyond basic port scanning to provide comprehensive target reconnaissance capabilities.

---

## 🎯 Project Objectives & Achievements

### ✅ Primary Goals Accomplished

1. **Multi-Method Port Scanning**: Implemented SYN, NULL, FIN, and XMAS scan techniques
2. **Advanced OS Fingerprinting**: Developed sophisticated TCP stack analysis
3. **Service Detection**: Created intelligent banner grabbing with protocol-specific probes
4. **Stealth Capabilities**: Built firewall evasion techniques
5. **Professional Code Quality**: Implemented comprehensive error handling and optimization

### 🏆 Technical Achievements

#### 1. **Packet Crafting Mastery**
- **Custom TCP/IP Headers**: Using Scapy for low-level packet manipulation
- **Flag Combinations**: Implemented all major TCP flag variations for different scan types
- **Source Port Randomization**: Enhanced stealth through dynamic source ports
- **TTL Manipulation**: Custom TTL values for advanced fingerprinting

#### 2. **Advanced Scanning Techniques**
```python
# SYN Scan (Half-Open) - Our Implementation
- Graceful connection termination with RST packets
- Real-time progress tracking
- Comprehensive response analysis (SYN-ACK, RST-ACK, ICMP)

# Stealth Scans - Our Firewall Evasion Methods
- NULL Scan: No TCP flags set
- FIN Scan: FIN flag only for connection termination probe
- XMAS Scan: FPU flags combination ("Christmas tree" packet)
```

#### 3. **Intelligent OS Fingerprinting System**
We developed a multi-layered OS detection approach:

- **TTL Analysis**: 
  - Linux/Unix: TTL 64
  - Windows: TTL 128  
  - Cisco/Network Devices: TTL 255

- **TCP Window Size Fingerprinting**:
  - Analyzed characteristic window sizes for different OS implementations
  - Separate analysis for open ports (SYN-ACK) and closed ports (RST-ACK)

- **TCP Options Signature Matching**:
  - MSS (Maximum Segment Size) patterns
  - SACK (Selective Acknowledgment) support
  - Timestamp and Window Scale options
  - NOP (No Operation) padding patterns

#### 4. **Service Detection & Banner Analysis**
```python
# Protocol-Specific Banner Grabbing
HTTP/HTTPS: Custom GET requests with user-agent spoofing
FTP: HELP command probes
SMTP: HELO greeting analysis  
SSH: Immediate banner capture
Database Services: MySQL, PostgreSQL, Oracle, MS SQL detection
```

#### 5. **Comprehensive Database Development**
- **OS Fingerprint Database**: Extensive TCP characteristics for Linux, Windows, and Cisco
- **Essential Ports List**: 17 critical services always scanned
- **Service Signatures**: Pattern matching for web servers, databases, and network services

---

## 🔧 Technical Implementation Details

### **Core Technologies Used**
- **Python 3.x**: Primary development language
- **Scapy**: Advanced packet manipulation and crafting
- **Socket Programming**: Standard TCP connections for banner grabbing
- **Regular Expressions**: Banner parsing and service identification
- **Multi-threading Concepts**: Efficient scanning with timeout management

### **Advanced Features Implemented**

#### 1. **Confidence Scoring Algorithm**
```python
# Our Intelligent Confidence System
if confidence_score >= 80: "Highly Likely"
elif confidence_score >= 50: "Likely" 
elif confidence_score >= 20: "Possibly"
else: "Uncertain"
```

#### 2. **Conflict Resolution System**
- Detects contradictory evidence from different fingerprinting methods
- Prioritizes high-confidence clues (service banners) over low-level TCP characteristics
- Reports conflicting indicators for manual analysis

#### 3. **Progressive Scanning Strategy**
1. **Initial SYN Scan**: Identifies open, closed, and filtered ports
2. **Targeted Stealth Scans**: Only scans promising ports for efficiency
3. **Banner Grabbing**: Connects to confirmed open ports
4. **OS Analysis**: Correlates all collected data

### **Performance Optimizations**
- **Set Operations**: Efficient port list management and deduplication
- **Streaming Results**: Memory-efficient data handling
- **Timeout Management**: Balanced between thoroughness and speed
- **Progress Indicators**: Real-time scanning feedback

---

## 🚀 Key Features & Capabilities

### **Scanning Capabilities**
- ✅ **SYN Scan (Half-Open)**: Stealthy connection attempts
- ✅ **NULL Scan**: Firewall evasion technique
- ✅ **FIN Scan**: Connection termination probe
- ✅ **XMAS Scan**: Advanced firewall detection
- ✅ **Banner Grabbing**: Service identification
- ✅ **ICMP Analysis**: Network filtering detection

### **OS Detection Features**
- ✅ **TTL-based Fingerprinting**: Initial OS classification
- ✅ **TCP Stack Analysis**: Window sizes and option patterns
- ✅ **Service Banner Correlation**: Apache, Nginx, IIS, SSH detection
- ✅ **Distribution Identification**: Ubuntu, Debian, CentOS, RedHat
- ✅ **Database Service Detection**: MySQL, PostgreSQL, Oracle, MS SQL

### **Security & Stealth Features**
- ✅ **Graceful Connection Handling**: Proper RST packet transmission
- ✅ **Source Port Randomization**: Reduced detection patterns
- ✅ **Comprehensive Error Handling**: Silent failure modes
- ✅ **ICMP Unreachable Analysis**: Firewall detection
- ✅ **Essential Ports Integration**: Critical services always scanned

---

## 📊 Example Output & Results

### **Scan Results Format**
```
--- SYN Scan Results for 192.168.1.100 ---
  Open Ports: 22, 80, 443, 3306
  Closed Ports: 21, 23, 25, 139, 445
  Filtered Ports: 135, 1433, 5432

--- Service Banners for 192.168.1.100 ---
  Port 22: SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.3
  Port 80: Apache/2.4.41 (Ubuntu)
  Port 443: Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f
  Port 3306: MySQL 8.0.25-0ubuntu0.20.04.1

--- OS and Version Inference for 192.168.1.100 ---
  Predicted OS: Highly Likely Linux (Ubuntu)
  OS Clues & Service Details:
  - TTL (64) suggests Linux/Unix
  - Port 22 (SSH): OpenSSH detected - Ubuntu distribution
  - Port 80 (HTTP): Apache detected
  - Port 3306 (MySQL): MySQL 8.0.25 detected
```

---

## 🎓 Educational Value & Learning Outcomes

### **Cybersecurity Concepts Demonstrated**
1. **Network Reconnaissance**: First phase of penetration testing
2. **TCP/IP Protocol Understanding**: Deep packet-level analysis
3. **Firewall Evasion**: Multiple stealth scanning techniques
4. **OS Fingerprinting**: Advanced system identification methods
5. **Service Enumeration**: Critical for vulnerability assessment

### **Programming Skills Developed**
- **Low-level Networking**: Packet crafting and analysis
- **Error Handling**: Robust network programming practices
- **Data Structures**: Efficient information management
- **Algorithm Design**: Confidence scoring and pattern matching
- **Code Organization**: Modular, maintainable architecture

### **Security Awareness Gained**
- **Attack Surface Analysis**: Understanding reconnaissance impact
- **Defensive Perspectives**: How to detect and prevent scanning
- **Ethical Considerations**: Responsible security tool development
- **Real-world Applications**: Penetration testing methodologies

---

## 🛡️ Security Implications & Responsible Use

### **Educational Purpose**
This tool was developed strictly for educational purposes to understand:
- Network security fundamentals
- Defensive security measures
- Penetration testing methodologies
- Vulnerability assessment techniques

### **Ethical Guidelines**
- ✅ Only scan networks you own or have explicit permission to test
- ✅ Use for authorized penetration testing and security audits
- ✅ Educational research and cybersecurity skill development
- ❌ Never use against unauthorized targets
- ❌ Respect privacy and legal boundaries

---

## 📋 Requirements & Setup

### **System Requirements**
- **Python 3.6+**
- **Root/Administrator privileges** (required for raw packet creation)
- **Network access** to target systems
- **Linux/Windows/macOS** compatibility

### **Installation & Setup**

#### **Step 1: Create Virtual Environment**
```bash
# Create a new virtual environment
python3 -m venv scanner_env

# Activate the virtual environment
# On Linux/macOS:
source scanner_env/bin/activate

# On Windows:
scanner_env\Scripts\activate
```

#### **Step 2: Install Dependencies**
```bash
# Install required packages
pip install scapy
```

#### **Step 3: Run the Scanner**
```bash
# Execute the scanner (requires root/administrator privileges)
# On Linux/macOS:
sudo python3 simple_scanner.py

# On Windows (run as Administrator):
python3 simple_scanner.py

# Follow interactive prompts for target IP and port range
```

### **Quick Start Commands**
```bash
# Complete setup in one go:
python3 -m venv scanner_env
source scanner_env/bin/activate  # Linux/macOS
pip install scapy
sudo python3 simple_scanner.py
```

---

## 🔬 Technical Documentation

For comprehensive technical analysis and implementation details, see:
- **[Network_Scanner_Documentation.md](Network_Scanner_Documentation.md)**: Complete technical breakdown

---

## 🏅 Project Accomplishments Summary

### **What We Successfully Implemented**
1. **792 lines of production-quality Python code**
2. **4 different scanning methodologies** (SYN, NULL, FIN, XMAS)
3. **Multi-layered OS fingerprinting system** with confidence scoring
4. **17 essential service ports** with protocol-specific banner grabbing
5. **Comprehensive error handling** and performance optimization
6. **Professional documentation** suitable for academic presentation

### **Skills Demonstrated**
- **Advanced Python Programming**: Object-oriented design and error handling
- **Network Security Expertise**: Multiple reconnaissance techniques
- **System Administration**: Understanding of TCP/IP stack behaviors
- **Research Skills**: OS fingerprint database development
- **Professional Development**: Code documentation and presentation

---

## 📈 Future Enhancements

### **Potential Improvements**
- **IPv6 Support**: Extend scanning to IPv6 networks
- **Threading Implementation**: Parallel scanning for improved performance
- **GUI Interface**: User-friendly graphical interface
- **Report Generation**: Automated vulnerability assessment reports
- **Database Integration**: Store and analyze historical scan data

---

## 📚 Academic Context

This project demonstrates practical application of cybersecurity principles learned in our academic curriculum, combining theoretical knowledge with hands-on implementation of industry-standard reconnaissance techniques.

**Course Relevance**: Network Security, Ethical Hacking, Penetration Testing, Cybersecurity Fundamentals

---

*This project represents significant collaborative effort in developing professional-grade cybersecurity tools while maintaining ethical standards and educational focus.*
