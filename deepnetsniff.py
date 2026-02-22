#!/usr/bin/env python3
"""
Deep Packet Analyzer - v1.0
Multi-technology packet analysis tool with live capture and offline pcap analysis
"""

import os
import sys
import time
import json
import socket
import struct
import threading
import subprocess
import tempfile
import re
import base64
from datetime import datetime
from pathlib import Path
from collections import defaultdict
import signal

# Try to import optional dependencies
try:
    from scapy.all import *
    from scapy.layers.inet import TCP, UDP, IP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[!] Scapy not installed. Offline analysis will be limited.")
    print("    Install with: pip install scapy")

try:
    import pyshark
    PWSHARK_AVAILABLE = True
except ImportError:
    PWSHARK_AVAILABLE = False

# ============================================
# Configuration
# ============================================

VERSION = "1.0"
OUTPUT_DIR = "analysis_output"
TEMP_DIR = "temp_capture"
LOG_FILE = None
SESSION_DATA = defaultdict(list)
SUSPICIOUS_COUNT = 0
CAPTURE_PROCESS = None
RUNNING = True

# Create directories
os.makedirs(OUTPUT_DIR, exist_ok=True)
os.makedirs(TEMP_DIR, exist_ok=True)

# ============================================
# Banner and UI Functions
# ============================================

def print_banner():
    """Display welcome banner"""
    banner = """
============================================================
   ██████╗ ███████╗███████╗██████╗     ██████╗  █████╗ 
   ██╔══██╗██╔════╝██╔════╝██╔══██╗    ██╔══██╗██╔══██╗
   ██║  ██║█████╗  █████╗  ██████╔╝    ██████╔╝███████║
   ██║  ██║██╔══╝  ██╔══╝  ██╔═══╝     ██╔═══╝ ██╔══██║
   ██████╔╝███████╗███████╗██║         ██║     ██║  ██║
   ╚═════╝ ╚══════╝╚══════╝╚═╝         ╚═╝     ╚═╝  ╚═╝
============================================================
   DeepNetSniff v{}                                
   Payload inspection & session analysis                   
   Supports live capture & offline pcap analysis           
============================================================
""".format(VERSION)
    print(banner)

def get_user_choice():
    """Get user's choice between live capture and offline analysis"""
    while True:
        print("\nChoose mode:")
        print("1) Live capture (network interface)")
        print("2) Offline analysis (.pcap file)")
        choice = input("Enter choice [1/2]: ").strip()
        
        if choice in ['1', '2']:
            return choice
        print("[!] Invalid choice. Please enter 1 or 2.")

# ============================================
# Common Analysis Functions
# ============================================

def detect_printable_strings(data, min_length=4):
    """Extract printable strings from binary data"""
    if isinstance(data, bytes):
        try:
            # Try to decode as ASCII/UTF-8
            text = data.decode('utf-8', errors='ignore')
            strings = re.findall(r'[ -~]{%d,}' % min_length, text)
            return strings[:10]  # Return first 10 strings
        except:
            return []
    return []

def calculate_entropy(data):
    """Calculate Shannon entropy of data"""
    if not data or len(data) < 10:
        return 0
    
    if isinstance(data, str):
        data = data.encode()
    
    entropy = 0
    for x in range(256):
        p_x = float(data.count(x)) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    
    return entropy

def detect_encryption(data):
    """Detect if payload appears encrypted"""
    if not data or len(data) < 50:
        return False, "Insufficient data"
    
    entropy = calculate_entropy(data)
    
    # High entropy suggests encryption or compression
    if entropy > 7.5:
        return True, f"High entropy ({entropy:.2f}) - possible encryption"
    elif entropy > 6.5:
        return True, f"Medium-high entropy ({entropy:.2f}) - possible compression"
    
    return False, f"Low entropy ({entropy:.2f}) - likely plaintext"

def detect_protocol_headers(payload):
    """Detect common protocol headers"""
    if len(payload) < 20:
        return "Unknown"
    
    # Check for TLS/SSL
    if payload[0] == 0x16 and payload[1] == 0x03:  # TLS handshake
        return "TLS/SSL"
    
    # Check for HTTP
    try:
        if payload.startswith(b'GET ') or payload.startswith(b'POST ') or \
           payload.startswith(b'HTTP/'):
            return "HTTP"
    except:
        pass
    
    # Check for SSH
    if payload.startswith(b'SSH-'):
        return "SSH"
    
    # Check for DNS
    if len(payload) > 12 and (payload[2] & 0x80):  # DNS query/response
        return "DNS"
    
    return "Unknown"

def analyze_payload(payload, src_ip, dst_ip, src_port, dst_port, protocol):
    """Comprehensive payload analysis"""
    result = {
        'timestamp': datetime.now().isoformat(),
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'src_port': src_port,
        'dst_port': dst_port,
        'protocol': protocol,
        'payload_size': len(payload) if payload else 0,
        'printable_strings': [],
        'encryption_detected': False,
        'encryption_details': '',
        'protocol_detected': 'Unknown',
        'suspicious': False,
        'alerts': []
    }
    
    if not payload:
        return result
    
    # Extract printable strings
    strings = detect_printable_strings(payload[:1000])  # Limit for performance
    result['printable_strings'] = strings
    
    # Check for encryption
    is_encrypted, enc_details = detect_encryption(payload)
    result['encryption_detected'] = is_encrypted
    result['encryption_details'] = enc_details
    
    # Detect protocol
    result['protocol_detected'] = detect_protocol_headers(payload[:100])
    
    # Suspicious patterns
    suspicious_patterns = [
        (b'password', 'Password in plaintext'),
        (b'login', 'Login in plaintext'),
        (b'admin', 'Admin credential'),
        (b'\\x00\\x00\\x00\\x00', 'Null padding'),
        (b'cmd.exe', 'Windows command'),
        (b'/bin/sh', 'Shell command'),
        (b'SELECT.*FROM', 'SQL query', re.IGNORECASE),
    ]
    
    for pattern, alert in suspicious_patterns[:3]:  # First 3 patterns
        if isinstance(pattern, bytes):
            if pattern in payload:
                result['suspicious'] = True
                result['alerts'].append(alert)
    
    # Check for base64 (possible encoded data)
    if len(payload) > 50:
        try:
            decoded = base64.b64decode(payload)
            if len(decoded) > len(payload) * 0.75:  # Likely base64
                result['alerts'].append('Possible base64 encoding')
        except:
            pass
    
    return result

# ============================================
# Live Capture with Go/Rust Shim
# ============================================

def create_go_capture_binary():
    """Create a simple Go capture binary if not present"""
    go_code = '''
package main

import (
    "encoding/hex"
    "fmt"
    "net"
    "os"
    "os/signal"
    "syscall"
    "time"
    
    "github.com/google/gopacket"
    "github.com/google/gopacket/layers"
    "github.com/google/gopacket/pcap"
)

func main() {
    if len(os.Args) < 2 {
        fmt.Fprintf(os.Stderr, "Usage: %s <interface>\\n", os.Args[0])
        os.Exit(1)
    }
    
    iface := os.Args[1]
    
    // Open device
    handle, err := pcap.OpenLive(iface, 65536, true, pcap.BlockForever)
    if err != nil {
        fmt.Fprintf(os.Stderr, "Error opening interface: %v\\n", err)
        os.Exit(1)
    }
    defer handle.Close()
    
    // Set filter for TCP/UDP only
    err = handle.SetBPFFilter("tcp or udp")
    if err != nil {
        fmt.Fprintf(os.Stderr, "Error setting filter: %v\\n", err)
        os.Exit(1)
    }
    
    fmt.Fprintf(os.Stderr, "Starting capture on %s...\\n", iface)
    
    // Handle Ctrl+C
    sigChan := make(chan os.Signal, 1)
    signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
    
    packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
    
    for {
        select {
        case packet := <-packetSource.Packets():
            processPacket(packet)
        case <-sigChan:
            fmt.Fprintln(os.Stderr, "\\nStopping capture...")
            return
        }
    }
}

func processPacket(packet gopacket.Packet) {
    // Get timestamp
    timestamp := packet.Metadata().Timestamp.UnixNano()
    
    // Get network layer
    netLayer := packet.NetworkLayer()
    if netLayer == nil {
        return
    }
    
    var srcIP, dstIP string
    switch v := netLayer.(type) {
    case *layers.IPv4:
        srcIP = v.SrcIP.String()
        dstIP = v.DstIP.String()
    case *layers.IPv6:
        srcIP = v.SrcIP.String()
        dstIP = v.DstIP.String()
    default:
        return
    }
    
    // Get transport layer
    transLayer := packet.TransportLayer()
    if transLayer == nil {
        return
    }
    
    var srcPort, dstPort int
    var protocol string
    
    switch v := transLayer.(type) {
    case *layers.TCP:
        srcPort = int(v.SrcPort)
        dstPort = int(v.DstPort)
        protocol = "TCP"
        payload := v.Payload
        
        // Output in a simple format that Python can parse
        fmt.Printf("PACKET|%d|%s|%s|%d|%d|%s|%s\\n", 
            timestamp, srcIP, dstIP, srcPort, dstPort, protocol, 
            hex.EncodeToString(payload))
            
    case *layers.UDP:
        srcPort = int(v.SrcPort)
        dstPort = int(v.DstPort)
        protocol = "UDP"
        payload := v.Payload
        
        fmt.Printf("PACKET|%d|%s|%s|%d|%d|%s|%s\\n", 
            timestamp, srcIP, dstIP, srcPort, dstPort, protocol,
            hex.EncodeToString(payload))
    }
}
'''
    
    binary_path = os.path.join(TEMP_DIR, "gocapture")
    
    # Check if binary already exists
    if os.path.exists(binary_path):
        return binary_path
    
    # Write Go code
    go_file = os.path.join(TEMP_DIR, "capture.go")
    with open(go_file, 'w') as f:
        f.write(go_code)
    
    print("[*] Compiling Go capture binary (this may take a moment)...")
    
    # Try to compile
    try:
        subprocess.run([
            "go", "build", "-o", binary_path, go_file
        ], check=True, capture_output=True)
        print("[+] Go capture binary created successfully")
        return binary_path
    except subprocess.CalledProcessError as e:
        print("[!] Failed to compile Go binary. Using Python fallback.")
        print("    Error:", e.stderr.decode())
        return None
    except FileNotFoundError:
        print("[!] Go compiler not found. Using Python fallback.")
        return None

def python_fallback_capture(interface, output_queue):
    """Fallback capture function using Scapy if Go is not available"""
    print("[!] Using Python fallback capture (slower, may drop packets)")
    
    def packet_handler(pkt):
        if RUNNING and (TCP in pkt or UDP in pkt):
            timestamp = time.time_ns()
            
            if IP in pkt:
                ip = pkt[IP]
                src_ip = ip.src
                dst_ip = ip.dst
                
                if TCP in pkt:
                    tcp = pkt[TCP]
                    payload = bytes(tcp.payload)
                    output_queue.append({
                        'timestamp': timestamp,
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'src_port': tcp.sport,
                        'dst_port': tcp.dport,
                        'protocol': 'TCP',
                        'payload': payload
                    })
                elif UDP in pkt:
                    udp = pkt[UDP]
                    payload = bytes(udp.payload)
                    output_queue.append({
                        'timestamp': timestamp,
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'src_port': udp.sport,
                        'dst_port': udp.dport,
                        'protocol': 'UDP',
                        'payload': payload
                    })
    
    sniff(iface=interface, prn=packet_handler, store=0)

def start_live_capture():
    """Start live capture mode"""
    global CAPTURE_PROCESS, RUNNING, SUSPICIOUS_COUNT
    
    # Get available interfaces
    if SCAPY_AVAILABLE:
        interfaces = get_if_list()
        print("\nAvailable interfaces:")
        for i, iface in enumerate(interfaces, 1):
            print(f"{i}) {iface}")
    
    interface = input("\nEnter interface name (e.g., eth0): ").strip()
    
    if not interface:
        print("[!] No interface specified")
        return
    
    # Setup capture
    print(f"\n[*] Starting live capture on {interface}")
    print("[*] Press Ctrl+C to stop capture and view results\n")
    
    # Packet queue for Python analysis
    packet_queue = []
    RUNNING = True
    
    # Try to use Go binary first
    go_binary = create_go_capture_binary()
    
    if go_binary:
        # Start Go capture process
        CAPTURE_PROCESS = subprocess.Popen(
            [go_binary, interface],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1
        )
        
        # Start analysis thread
        def analyze_go_output():
            global SUSPICIOUS_COUNT
            sessions = {}
            last_display = time.time()
            
            while RUNNING and CAPTURE_PROCESS.poll() is None:
                line = CAPTURE_PROCESS.stdout.readline()
                if line and line.startswith("PACKET|"):
                    parts = line.strip().split('|')
                    if len(parts) == 8:
                        try:
                            timestamp = int(parts[1])
                            src_ip = parts[2]
                            dst_ip = parts[3]
                            src_port = int(parts[4])
                            dst_port = int(parts[5])
                            protocol = parts[6]
                            payload_hex = parts[7]
                            
                            if payload_hex:
                                payload = bytes.fromhex(payload_hex)
                                
                                # Analyze packet
                                result = analyze_payload(
                                    payload, src_ip, dst_ip, 
                                    src_port, dst_port, protocol
                                )
                                
                                # Update session
                                session_key = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
                                if session_key not in sessions:
                                    sessions[session_key] = {
                                        'packets': 0,
                                        'bytes': 0,
                                        'suspicious': 0,
                                        'first_seen': timestamp,
                                        'last_seen': timestamp,
                                        'alerts': []
                                    }
                                
                                sessions[session_key]['packets'] += 1
                                sessions[session_key]['bytes'] += len(payload)
                                sessions[session_key]['last_seen'] = timestamp
                                
                                if result['suspicious']:
                                    sessions[session_key]['suspicious'] += 1
                                    SUSPICIOUS_COUNT += 1
                                    sessions[session_key]['alerts'].extend(result['alerts'])
                                
                                # Display updates every 2 seconds
                                if time.time() - last_display > 2:
                                    display_live_sessions(sessions)
                                    last_display = time.time()
                        except Exception as e:
                            pass
            
            # Final display
            if sessions:
                display_live_sessions(sessions, final=True)
                save_live_results(sessions)
        
        analysis_thread = threading.Thread(target=analyze_go_output)
        analysis_thread.daemon = True
        analysis_thread.start()
        
    else:
        # Use Python fallback
        analysis_thread = threading.Thread(
            target=lambda: analyze_python_capture(packet_queue)
        )
        analysis_thread.daemon = True
        analysis_thread.start()
        
        capture_thread = threading.Thread(
            target=python_fallback_capture,
            args=(interface, packet_queue)
        )
        capture_thread.daemon = True
        capture_thread.start()
    
    try:
        while RUNNING:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n\n[*] Stopping capture...")
        RUNNING = False
        if CAPTURE_PROCESS:
            CAPTURE_PROCESS.terminate()
            CAPTURE_PROCESS.wait()

def display_live_sessions(sessions, final=False):
    """Display live session summary"""
    os.system('clear' if os.name == 'posix' else 'cls')
    print_banner()
    print("\n=== LIVE CAPTURE - ACTIVE SESSIONS ===\n")
    
    # Sort by last seen
    sorted_sessions = sorted(
        sessions.items(),
        key=lambda x: x[1]['last_seen'],
        reverse=True
    )[:20]  # Show top 20
    
    print(f"{'Session':<50} {'Packets':<8} {'Bytes':<10} {'Status':<10}")
    print("-" * 80)
    
    for session_key, data in sorted_sessions:
        src_dst = session_key.replace('-', ' → ')
        status = "SUSPICIOUS" if data['suspicious'] > 0 else "Normal"
        
        print(f"{src_dst:<50} {data['packets']:<8} {data['bytes']:<10} {status:<10}")
        
        if data['alerts'] and not final:
            for alert in data['alerts'][:2]:  # Show first 2 alerts
                print(f"  ⚠ {alert}")
    
    print(f"\n[+] Total sessions: {len(sessions)}")
    print(f"[!] Suspicious payloads: {SUSPICIOUS_COUNT}")
    print("\nPress Ctrl+C to stop capture...")

def save_live_results(sessions):
    """Save live capture results"""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_file = os.path.join(OUTPUT_DIR, f"live_analysis_{timestamp}.txt")
    json_file = os.path.join(OUTPUT_DIR, f"live_analysis_{timestamp}.json")
    
    with open(report_file, 'w') as f:
        f.write("=" * 80 + "\n")
        f.write("DEEP PACKET ANALYZER - LIVE CAPTURE REPORT\n")
        f.write(f"Generated: {datetime.now().isoformat()}\n")
        f.write("=" * 80 + "\n\n")
        
        for session_key, data in sessions.items():
            src_dst = session_key.replace('-', ' → ')
            f.write(f"Session: {src_dst}\n")
            f.write(f"  Packets: {data['packets']}\n")
            f.write(f"  Bytes: {data['bytes']}\n")
            f.write(f"  Suspicious: {data['suspicious']}\n")
            if data['alerts']:
                f.write(f"  Alerts: {', '.join(data['alerts'])}\n")
            f.write("\n")
        
        f.write("=" * 80 + "\n")
        f.write(f"Total sessions: {len(sessions)}\n")
        f.write(f"Suspicious payloads: {SUSPICIOUS_COUNT}\n")
    
    # Save JSON
    json_data = {
        'timestamp': timestamp,
        'total_sessions': len(sessions),
        'suspicious_count': SUSPICIOUS_COUNT,
        'sessions': sessions
    }
    
    with open(json_file, 'w') as f:
        json.dump(json_data, f, indent=2, default=str)
    
    print(f"\n[+] Report saved: {report_file}")
    print(f"[+] JSON data saved: {json_file}")

# ============================================
# Offline Analysis
# ============================================

def analyze_offline_pcap():
    """Analyze offline pcap file"""
    global SUSPICIOUS_COUNT
    
    if not SCAPY_AVAILABLE:
        print("[!] Scapy is required for offline analysis.")
        print("    Install with: pip install scapy")
        return
    
    # Get pcap file path
    while True:
        pcap_path = input("\nEnter path to .pcap file: ").strip()
        
        if not pcap_path:
            print("[!] No file specified")
            continue
        
        path = Path(pcap_path)
        if not path.exists():
            print(f"[!] File not found: {pcap_path}")
            continue
        
        if not path.is_file():
            print(f"[!] Not a file: {pcap_path}")
            continue
        
        break
    
    print(f"\n[*] Analyzing {pcap_path}...")
    print("[*] Reconstructing sessions and analyzing payloads...\n")
    
    sessions = {}
    
    try:
        # Read pcap file
        packets = rdpcap(str(path))
        
        for i, packet in enumerate(packets):
            if i % 100 == 0:
                print(f"\r[*] Processed {i}/{len(packets)} packets...", end='', flush=True)
            
            if IP in packet:
                ip = packet[IP]
                
                if TCP in packet:
                    tcp = packet[TCP]
                    payload = bytes(tcp.payload)
                    
                    if payload:
                        result = analyze_payload(
                            payload, ip.src, ip.dst,
                            tcp.sport, tcp.dport, 'TCP'
                        )
                        
                        session_key = f"{ip.src}:{tcp.sport}-{ip.dst}:{tcp.dport}-TCP"
                        
                        if session_key not in sessions:
                            sessions[session_key] = {
                                'packets': 0,
                                'bytes': 0,
                                'suspicious': 0,
                                'alerts': [],
                                'printable_strings': [],
                                'encryption': set(),
                                'protocols': set()
                            }
                        
                        sessions[session_key]['packets'] += 1
                        sessions[session_key]['bytes'] += len(payload)
                        
                        if result['suspicious']:
                            sessions[session_key]['suspicious'] += 1
                            SUSPICIOUS_COUNT += 1
                            sessions[session_key]['alerts'].extend(result['alerts'])
                        
                        if result['printable_strings']:
                            sessions[session_key]['printable_strings'].extend(
                                result['printable_strings'][:5]
                            )
                        
                        sessions[session_key]['encryption'].add(
                            result['encryption_details']
                        )
                        
                        if result['protocol_detected'] != 'Unknown':
                            sessions[session_key]['protocols'].add(
                                result['protocol_detected']
                            )
                
                elif UDP in packet:
                    udp = packet[UDP]
                    payload = bytes(udp.payload)
                    
                    if payload:
                        result = analyze_payload(
                            payload, ip.src, ip.dst,
                            udp.sport, udp.dport, 'UDP'
                        )
                        
                        session_key = f"{ip.src}:{udp.sport}-{ip.dst}:{udp.dport}-UDP"
                        
                        if session_key not in sessions:
                            sessions[session_key] = {
                                'packets': 0,
                                'bytes': 0,
                                'suspicious': 0,
                                'alerts': [],
                                'printable_strings': [],
                                'encryption': set(),
                                'protocols': set()
                            }
                        
                        sessions[session_key]['packets'] += 1
                        sessions[session_key]['bytes'] += len(payload)
                        
                        if result['suspicious']:
                            sessions[session_key]['suspicious'] += 1
                            SUSPICIOUS_COUNT += 1
                            sessions[session_key]['alerts'].extend(result['alerts'])
                        
                        if result['printable_strings']:
                            sessions[session_key]['printable_strings'].extend(
                                result['printable_strings'][:5]
                            )
                        
                        sessions[session_key]['encryption'].add(
                            result['encryption_details']
                        )
                        
                        if result['protocol_detected'] != 'Unknown':
                            sessions[session_key]['protocols'].add(
                                result['protocol_detected']
                            )
        
        print()  # New line after progress
        
        # Display results
        display_offline_results(sessions, pcap_path)
        save_offline_results(sessions, pcap_path)
        
    except Exception as e:
        print(f"\n[!] Error analyzing pcap: {e}")
        import traceback
        traceback.print_exc()

def display_offline_results(sessions, pcap_file):
    """Display offline analysis results"""
    print("\n" + "=" * 80)
    print("OFFLINE ANALYSIS RESULTS")
    print("=" * 80)
    print(f"PCAP File: {pcap_file}")
    print(f"Total Sessions: {len(sessions)}")
    print(f"Suspicious Sessions: {SUSPICIOUS_COUNT}")
    print("-" * 80)
    
    # Sort sessions by packet count
    sorted_sessions = sorted(
        sessions.items(),
        key=lambda x: x[1]['packets'],
        reverse=True
    )[:30]  # Show top 30
    
    for i, (session_key, data) in enumerate(sorted_sessions, 1):
        src_dst = session_key.replace('-', ' → ')
        print(f"\n{i}. {src_dst}")
        print(f"   Packets: {data['packets']}, Bytes: {data['bytes']}")
        
        if data['suspicious'] > 0:
            print(f"   ⚠ SUSPICIOUS: {data['suspicious']} suspicious packets")
        
        if data['alerts']:
            unique_alerts = list(set(data['alerts']))[:5]
            print(f"   Alerts: {', '.join(unique_alerts)}")
        
        if data['printable_strings']:
            unique_strings = list(set(data['printable_strings']))[:3]
            if unique_strings:
                print(f"   Strings: {', '.join(unique_strings)}")
        
        if data['encryption']:
            enc_info = ', '.join(list(data['encryption'])[:2])
            print(f"   Encryption: {enc_info}")
        
        if data['protocols']:
            print(f"   Protocols: {', '.join(data['protocols'])}")
    
    print("\n" + "=" * 80)

def save_offline_results(sessions, pcap_file):
    """Save offline analysis results"""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_file = os.path.join(OUTPUT_DIR, f"offline_analysis_{timestamp}.txt")
    json_file = os.path.join(OUTPUT_DIR, f"offline_analysis_{timestamp}.json")
    
    pcap_name = os.path.basename(pcap_file)
    
    with open(report_file, 'w') as f:
        f.write("=" * 80 + "\n")
        f.write("DEEP PACKET ANALYZER - OFFLINE ANALYSIS REPORT\n")
        f.write(f"Generated: {datetime.now().isoformat()}\n")
        f.write(f"PCAP File: {pcap_name}\n")
        f.write("=" * 80 + "\n\n")
        
        for session_key, data in sessions.items():
            src_dst = session_key.replace('-', ' → ')
            f.write(f"Session: {src_dst}\n")
            f.write(f"  Packets: {data['packets']}\n")
            f.write(f"  Bytes: {data['bytes']}\n")
            f.write(f"  Suspicious: {data['suspicious']}\n")
            
            if data['alerts']:
                f.write(f"  Alerts: {', '.join(list(set(data['alerts']))[:10])}\n")
            
            if data['printable_strings']:
                unique_strings = list(set(data['printable_strings']))[:5]
                f.write(f"  Printable content: {', '.join(unique_strings)}\n")
            
            if data['encryption']:
                f.write(f"  Encryption: {', '.join(data['encryption'])}\n")
            
            if data['protocols']:
                f.write(f"  Detected protocols: {', '.join(data['protocols'])}\n")
            
            f.write("\n")
        
        f.write("=" * 80 + "\n")
        f.write(f"Total sessions: {len(sessions)}\n")
        f.write(f"Suspicious payloads: {SUSPICIOUS_COUNT}\n")
    
    # Save JSON
    json_data = {
        'timestamp': timestamp,
        'pcap_file': pcap_name,
        'total_sessions': len(sessions),
        'suspicious_count': SUSPICIOUS_COUNT,
        'sessions': {k: {**v, 'encryption': list(v['encryption']), 
                        'protocols': list(v['protocols'])} 
                    for k, v in sessions.items()}
    }
    
    with open(json_file, 'w') as f:
        json.dump(json_data, f, indent=2, default=str)
    
    print(f"\n[+] Report saved: {report_file}")
    print(f"[+] JSON data saved: {json_file}")

# ============================================
# Main Execution
# ============================================

def cleanup():
    """Clean up temporary files and processes"""
    global RUNNING, CAPTURE_PROCESS
    
    RUNNING = False
    
    if CAPTURE_PROCESS:
        try:
            CAPTURE_PROCESS.terminate()
            CAPTURE_PROCESS.wait(timeout=5)
        except:
            CAPTURE_PROCESS.kill()
    
    # Clean temp files
    try:
        for f in os.listdir(TEMP_DIR):
            if f.endswith('.go') or f == 'gocapture':
                os.remove(os.path.join(TEMP_DIR, f))
    except:
        pass
    
    print("\n============================================================")
    print("Deep Packet Analyzer: Analysis Complete")
    print(f"Total sessions processed: {len(SESSION_DATA) if SESSION_DATA else 0}")
    print(f"Suspicious payloads found: {SUSPICIOUS_COUNT}")
    print(f"Reports saved in: {OUTPUT_DIR}/")
    print("============================================================")

def signal_handler(sig, frame):
    """Handle Ctrl+C gracefully"""
    print("\n\n[*] Received interrupt signal...")
    cleanup()
    sys.exit(0)

def main():
    """Main entry point"""
    # Set up signal handling
    signal.signal(signal.SIGINT, signal_handler)
    
    # Import math for entropy calculation
    global math
    import math
    
    # Display banner
    print_banner()
    
    # Get user choice
    choice = get_user_choice()
    
    # Execute based on choice
    if choice == '1':
        start_live_capture()
    else:
        analyze_offline_pcap()
    
    # Clean up
    cleanup()

if __name__ == "__main__":
    main()