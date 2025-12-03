# Kaminsky DNS Cache Poisoning Attack

## Project Overview
This project demonstrates a full implementation of the **Kaminsky DNS Cache Poisoning Attack**, targeting a BIND9 DNS resolver (version 9.4.1). The goal of the exploit is to force the resolver to cache a malicious IP address (`6.6.6.6`) for a legitimate domain (`www.example1.cybercourse.example.com`), effectively hijacking network traffic.

The attack bypasses the standard TTL waiting period by querying random subdomains (e.g., `ww1.target.com`, `ww2.target.com`), allowing for continuous spoofing attempts (races) against the resolver's source port and transaction ID (TXID).

## Architecture

The project consists of two custom components built in **C**:

### 1. Attacker's Authoritative Name Server (`ex2_server.c`)
* **Role:** Acts as the authoritative server for the attacker's domain.
* **Functionality:**
    * Listens for DNS queries on UDP port 53.
    * Captures the **source port** of the victim resolver when it queries the attacker's domain.
    * Establishes a side-channel TCP connection to the Attacker Client to leak this crucial source port.
    * Responds with legitimate A records to keep the resolver engaged.

### 2. Attacker Client (`ex2_client.c`)
* **Role:** Performs the actual poisoning attack.
* **Functionality:**
    * **Reconnaissance:** Triggers an initial query to the Attacker Server to learn the resolver's randomized source port via the side channel.
    * **Flooding:** Executes a multi-round attack. In each round:
        1.  Sends a legitimate recursive query for a random subdomain (e.g., `ww[rnd].target.com`).
        2.  [cite_start]Immediately floods the network with thousands of spoofed UDP packets.
        3.  [cite_start]**Payload:** The spoofed packets contain a malicious **NS record** pointing to the attacker's IP and a **Glue record** mapping the target domain to the poisoned IP (`6.6.6.6`).
    * **Packet Injection:** Uses `libpcap` to construct raw Ethernet/IP/UDP frames, ensuring the spoofed packets appear to come from the legitimate Root Name Server (`192.168.1.204`).

## Technical Highlights
* **Packet Injection:** Manual construction of raw Ethernet frames using `libpcap` to spoof source IP addresses.
* **LDNS Library:** utilized for precise DNS packet crafting (A records, NS records, and Glue records).
* [cite_start]**Network Synchronization:** Implemented a TCP control channel to synchronize the attacker server and client for precise source-port targeting.
* [cite_start]**Optimization:** Configured `setsockopt` with `SO_REUSEADDR` and `SO_REUSEPORT` for high-performance socket handling[cite: 208].

## Usage (Educational Sandbox)
This project was developed for a controlled Docker environment.

1.  **Compile the Attacker Server:**
    ```bash
    gcc -Wall -Wextra -Werror -Wconversion ex2_server.c -lldns -o attacker_server
    ```
2.  **Compile the Attacker Client:**
    ```bash
    gcc -Wall -Wextra -Werror -Wconversion ex2_client.c -lldns -lpcap -o attacker_client
    ```
3.  **Execution:**
    * Run `./attacker_server` on the designated authoritative container.
    * Run `./attacker_client` on the client container to initiate the poisoning race.

## Disclaimer
This software was developed for **academic and research purposes only** as part of a cybersecurity curriculum. It demonstrates vulnerabilities in older DNS configurations. Do not use this code on public networks or unauthorized systems.
