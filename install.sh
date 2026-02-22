#!/bin/bash
# Installation script for DeepNetSniff

echo "=================================================="
echo "Deep Packet Analyzer - Installation Script"
echo "=================================================="

# Check Python version
python_version=$(python3 --version 2>&1 | grep -Po '(?<=Python )\d+\.\d+')
if [[ -z "$python_version" ]]; then
    echo "[-] Python 3 not found. Please install Python 3.6 or higher."
    exit 1
fi

echo "[+] Python $python_version detected"

# Function to install Python dependencies with multiple fallbacks
install_python_deps() {
    echo "[*] Attempting to install Python dependencies..."

    # Option 1: User install
    if pip3 install --user scapy pyshark; then
        echo "[+] Installed Python dependencies with --user option."
        return 0
    else
        echo "[!] Option 1 failed: --user installation blocked."
    fi

    # Option 2: Virtual environment
    echo "[*] Creating Python virtual environment..."
    python3 -m venv venv
    if [[ $? -ne 0 ]]; then
        echo "[-] Failed to create virtual environment."
    else
        source venv/bin/activate
        echo "[*] Installing dependencies inside virtual environment..."
        pip install --upgrade pip
        if pip install scapy pyshark; then
            echo "[+] Installed Python dependencies in virtual environment."
            return 0
        else
            echo "[!] Option 2 failed: installation inside venv failed."
        fi
    fi

    # Option 3: pipx (if installed)
    if command -v pipx &> /dev/null; then
        echo "[*] Attempting to install dependencies using pipx..."
        if pipx install scapy && pipx install pyshark; then
            echo "[+] Installed Python dependencies using pipx."
            return 0
        else
            echo "[!] Option 3 failed: pipx installation failed."
        fi
    else
        echo "[!] pipx not found. Skipping pipx option."
    fi

    # Option 4: Force installation (least recommended)
    echo "[*] Attempting force-install with --break-system-packages..."
    if pip3 install --break-system-packages scapy pyshark; then
        echo "[+] Installed Python dependencies using forced system install."
        return 0
    else
        echo "[-] All installation options failed. Please check your environment."
        exit 1
    fi
}

# Run the Python dependencies installer
install_python_deps

# Check for Go (optional)
if command -v go &> /dev/null; then
    go_version=$(go version | grep -Po '(?<=go)\d+\.\d+')
    echo "[+] Go $go_version detected"
    
    # Install Go dependencies for capture
    echo "[*] Installing Go dependencies..."
    go get github.com/google/gopacket
    go get github.com/google/gopacket/layers
    go get github.com/google/gopacket/pcap
else
    echo "[!] Go not found. Will use Python fallback for live capture."
    echo "    For better performance, install Go from https://golang.org/"
fi

# Create output directories
echo "[*] Creating output directories..."
mkdir -p analysis_output
mkdir -p temp_capture

# Make main script executable
chmod +x deepnetsniff.py

echo ""
echo "[+] Installation complete!"
echo ""
echo "To run the analyzer:"

# Detect whether venv was created
if [[ -d "venv" ]]; then
    echo "  source venv/bin/activate"
    echo "  ./deepnetsniff.py"
else
    echo "  ./deepnetsniff.py"
fi

echo ""
echo "Or with Python directly:"
echo "  python3 deepnetsniff.py"
echo "=================================================="
