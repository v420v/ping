# Ping

Implementation of the **ping** command, built from scratch using Ethernet frames. It performs MAC address resolution via ARP, then constructs and sends/receives IPv4 and ICMP headers. It bypasses the kernel's IP stack, directly handling packets using raw sockets (AF_PACKET).

- Ethernet frame construction and parsing
- Default route resolution
- ARP:
  - Packet format implementation
  - Send/receive handling
  - ARP cache with timeout and aging
  - Re-ARP and conflict handling
- IPv4:
  - Header construction
  - Checksum calculation
  - DF bit handling
  - Fragment reassembly
  - ICMP Fragmentation Needed (Type 3 Code 4) generation
- ICMP Echo:
  - Echo request construction
  - Reply parsing
- Ping loop:
  - 1-second interval
  - Packet loss statistics
  - Graceful termination with Ctrl+C

## Usage
```bash
gcc -o ping ping.c
sudo ./ping <target_ip>
```
