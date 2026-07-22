# DPI Engine - Deep Packet Inspection System


This document explains **everything** about this project - from basic networking concepts to the complete code architecture. After reading this, you should understand exactly how packets flow through the system without needing to read the code.

---

## Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [File Structure](#4-file-structure)
5. [The Journey of a Packet](#5-the-journey-of-a-packet)
6. [Deep Dive: Components](#6-deep-dive-components)
7. [How SNI Extraction Works](#7-how-sni-extraction-works)
8. [How Blocking Works](#8-how-blocking-works)
9. [Building and Running](#9-building-and-running)
10. [Understanding the Output](#10-understanding-the-output)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** is a technology used to examine the contents of network packets as they pass through a checkpoint. Unlike simple firewalls that only look at packet headers (source/destination IP), DPI looks *inside* the packet payload.

### Real-World Uses
* **ISPs**: Throttle or block certain applications (e.g., BitTorrent).
* **Enterprises**: Block social media on office networks.
* **Parental Controls**: Block inappropriate websites.
* **Security**: Detect malware or intrusion attempts.

### What Our DPI Engine Does
```text
User Traffic (PCAP) → [Python DPI Engine] → Terminal Analysis & Filtering
                           ↓
                    - Identifies apps (YouTube, Facebook, etc.)
                    - Blocks based on rules
                    - Generates reports
---

## 2. Networking Background

### The Network Stack (Layers)

When you visit a website, data travels through multiple "layers":

```
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS               │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast)   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IP addresses (routing)       │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local network)│
└─────────────────────────────────────────────────────────┘
```

### A Packet's Structure

Every network packet is like a **Russian nesting doll** - headers wrapped inside headers:

```
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                                       │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IP Header (20 bytes)                                         │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP Header (20 bytes)                                    │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload (Application Data)                           │ │ │ │
│ │ │ │ e.g., TLS Client Hello with SNI                      │ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### The Five-Tuple

A **connection** (or "flow") is uniquely identified by 5 values:

| Field | Example | Purpose |
|-------|---------|---------|
| Source IP | 192.168.1.100 | Who is sending |
| Destination IP | 172.217.14.206 | Where it's going |
| Source Port | 54321 | Sender's application identifier |
| Destination Port | 443 | Service being accessed (443 = HTTPS) |
| Protocol | TCP (6) | TCP or UDP |

**Why is this important?** 
- All packets with the same 5-tuple belong to the same connection
- If we block one packet of a connection, we should block all of them
- This is how we "track" conversations between computers

### What is SNI?

**Server Name Indication (SNI)** is part of the TLS/HTTPS handshake. When you visit `https://www.youtube.com`:

1. Your browser sends a "Client Hello" message
2. This message includes the domain name in **plaintext** (not encrypted yet!)
3. The server uses this to know which certificate to send

```
TLS Client Hello:
├── Version: TLS 1.2
├── Random: [32 bytes]
├── Cipher Suites: [list]
└── Extensions:
    └── SNI Extension:
        └── Server Name: "www.youtube.com"  ← We extract THIS!
```

**This is the key to DPI**: Even though HTTPS is encrypted, the domain name is visible in the first packet!

---

## 3. Project Overview

### What This Project Does

┌─────────────┐     ┌───────────────┐     ┌───────────────┐
│ Wireshark   │     │ Python Engine │     │ Terminal      │
│ Capture     │ ──► │               │ ──► │ Output        │
│ (input.pcap)│     │ - Parse       │     │ (Live logs)   │
└─────────────┘     │ - Classify    │     └───────────────┘
                    │ - Block       │
                    │ - Report      │
                    └───────────────┘

## 3. File Structure

```text
PACKET_ANALYZER-MAIN/
├── pcaps/                     # Directory for PCAP files (optional organization)
├── venv/                      # Python virtual environment (keeps dependencies isolated)
├── python_dpi_engine.py       # Main DPI Engine implementation
├── generate_test_pcap.py      # Creates test data
└── README.md                  # This file!
```

---

## 5. The Journey of a Packet (Simple Version)

Let's trace a single packet through `python_dpi_engine.py`:

### Step 1: Read PCAP File

packets = rdpcap('pcap_filename')

**What happens:**
Scapy opens the file and parses the global and packet headers automatically, converting the binary data into a list of accessible Python objects.

### Step 2: Parse Protocol Headers

if IP in pkt:
    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    if TCP in pkt:
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport

**What happens:**

Scapy provides easy access to the IP, TCP, and UDP layers. We extract the 5-tuple connection details directly from the packet properties.

### Step 3: Extract SNI (Deep Packet Inspection)

```
if Raw in pkt:
    payload = pkt[Raw].load
    sni = extract_tls_sni(payload)
    if sni:
        app_type = sni_to_app_type(sni) # e.g., AppType.YOUTUBE
```

**What happens:**

1. We grab the raw application payload.
2. We pass it to our custom byte-parsing function to look for TLS Client Hello signatures and extract the SNI.

### Step 4: Check Blocking Rules

```python
if app_type in block_app_list:
    dropped += 1
    status = "[DROPPED]"
```

**What happens:**

If the identified application matches a target in our block list (e.g., "YouTube"), we flag the packet as dropped and increment our drop counter.

## 6. Deep Dive: Components

### Scapy Packet Parsing

Purpose: Extract protocol fields from raw bytes.

Instead of dealing with network byte order and bitwise math manually, Scapy handles the translation. We simply check for layer existence (if TCP in pkt:) and access attributes (pkt[TCP].dport).

### Application Classification

Purpose: Define data structures used throughout.

class AppType:
    UNKNOWN = "Unknown"
    YOUTUBE = "YouTube"
    FACEBOOK = "Facebook"
    # ... more apps

**SNI & Host Extraction:**

Purpose: Extract domain names from TLS and HTTP.

Our engine includes dedicated functions (extract_tls_sni, extract_http_host, extract_dns_query) that process the Raw byte arrays to find plaintext identifiers before encryption takes over.

## 7. How SNI Extraction Works

#### The TLS Handshake

When you visit https://www.youtube.com:

┌──────────┐                              ┌──────────┐
│  Browser │                              │  Server  │
└────┬─────┘                              └────┬─────┘
     │                                         │
     │ ──── Client Hello ─────────────────────►│
     │      (includes SNI: [www.youtube.com](https://www.youtube.com))    │
     │                                         │
     │ ◄─── Server Hello ───────────────────── │
     │      (includes certificate)             │
     │                                         │
     │ ──── Key Exchange ─────────────────────►│
     │                                         │
     │ ◄═══ Encrypted Data ══════════════════► │
     │      (from here on, everything is       │
     │       encrypted - we can't see it)      │

     We can only extract SNI from the Client Hello!

#### Our Extraction Code (Python)

```python
def extract_tls_sni(payload: bytes) -> str:
    # 1. Check TLS record header (0x16 for Handshake)
    if len(payload) < 6 or payload[0] != 0x16:
        return None
        
    # 2. Check Handshake Protocol (0x01 for Client Hello)
    if payload[5] != 0x01:
        return None
        
    # 3. Skip Session ID, Cipher Suites, Compression Methods
    # 4. Read Extensions Length
    # 5. Search for SNI extension (Type 0x0000)
    # 6. Extract and decode the hostname string
```

## 8: How Blocking Works

The Blocking Flow

Packet arrives
      │
      ▼
┌─────────────────────────────────┐
│ Extract Layer 7 Payload String │
└───────────────┬─────────────────┘
                │
                ▼
┌─────────────────────────────────┐
│ Does string map to blocked App?│──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
            FORWARD

        
 **Why this approach?**

1. We can't identify the app until we see the Client Hello.
2. Once identified, we flag the traffic and update our reporting metrics to simulate a firewall drop.

## 9. Building and Running

**Prerequisites**

1. Python 3 installed.
2. Scapy library installed.

**Setup Command:**

pip install scapy

**Creating Test Data**

python generate_test_pcap.py

(Creates test_dpi.pcap with sample traffic)

## Running the Engine

**Basic usage:**

python python_dpi_engine.py test_dpi.pcap

**With active blocking:**

python python_dpi_engine.py test_dpi.pcap YouTube Facebook



## 10. Understanding the Output

### Sample Output

```
==================================================
      PYTHON DEEP PACKET INSPECTION ENGINE        
==================================================
[Rules] Blocking Applications: YouTube
--------------------------------------------------
[FORWARDED] Packet #1 | 192.168.1.100:54321 -> 142.250.185.206:443 | App: Google (SNI: [www.google.com](https://www.google.com))
[DROPPED] Packet #2 | 192.168.1.100:54322 -> 142.250.185.110:443 | App: YouTube (SNI: [www.youtube.com](https://www.youtube.com))
...

==================================================
                PROCESSING REPORT                 
==================================================
Total Packets: 77
Total Bytes:   5738
TCP Packets:   73
UDP Packets:   4
--------------------------------------------------
Forwarded:     73
Dropped:       4
--------------------------------------------------
              APPLICATION BREAKDOWN               
--------------------------------------------------
HTTPS           39    50.6%  #####
Unknown         16    20.8%  ##
DNS             4     5.2%   
Google          2     2.5%   
==================================================
```

### What Each Section Means

| Section | Meaning |
|---------|---------|
| Rules | Which blocking rules are active |
| Live Logs | Real-time status, 5-tuple, and DPI result per packet |
| Total Packets | Packets read from input file |
| Forwarded | Packets allowed through |
| Dropped | Packets blocked (not written) |
| Thread Statistics | Work distribution across threads |
| Application Breakdown | Traffic classification results |
| Detected SNIs | Actual domain names found |

---

## 11. Extending the Project

### Ideas for Improvement

1. **Add More App Signatures**
   ``````python
   # Inside your sni_to_app_type function
   if "twitch" in sni.lower():
       return AppType.TWITCH
   ```

2. **Add Bandwidth Throttling**
   ```python
   import time

  # Instead of dropping the packet, artificially delay it
if should_throttle(app_type):
    time.sleep(0.01) # 10ms delay

   ```

3. **Add Live Statistics Dashboard**
   ```python
   import threading
   import time

# Run a background thread to print stats every second
def stats_thread():
    while engine_running:
        print_current_stats()
        time.sleep(1)
   ```

4. **Add QUIC/HTTP3 Support**
   - QUIC uses UDP on port 443
   - The SNI is still there in the Initial packet, but it is encrypted differently (requiring more advanced Scapy parsing).

5. **Add Persistent Rules**
   - Save your block lists (like ["YouTube", "Facebook"]) to a JSON file.
   - Have the Python script load those rules automatically on startup.
---

## Summary

This Python-based DPI engine demonstrates:

1. **Network Protocol Parsing** - Understanding packet structure and using Scapy to navigate layers.
2. **Deep Packet Inspection** - Looking inside the Raw application payload of encrypted connections.
3. **Traffic Classification** - Mapping raw byte strings to known human-readable applications.
4. **Traffic Filtering** - Programmatically simulating firewall drops based on Layer 7 data.

The key insight is that even HTTPS traffic leaks the destination domain in the initial TLS handshake, allowing network operators to easily identify and control application usage using just a few lines of Python!

---