# StealthRoute — Decentralized VPN Mesh

> Not a traditional VPN. A peer-to-peer encrypted mesh where users route each other's traffic. No central server, no central logging. Open protocol. Anyone can run a node. Exit nodes earn credits. The mesh IS the network.

## Concept
Traditional VPNs are centralized: one company sees all your traffic, logs everything, and can be subpoena'd or hacked. StealthRoute flips this: traffic is routed through a distributed mesh of peer nodes, each only seeing encrypted fragments. No single point of failure. No single entity in control. The Tor of commercial VPNs — but with economic incentives for nodes and a usable UX.

## Architecture
- Protocol: Custom WireGuard-based mesh overlay (like Nebula + Tailscale)
- Node discovery: Distributed hash table (Kademlia), not a central server
- Traffic: Multi-hop routing with onion encryption (3 layers)
- Exit nodes: Special nodes that provide internet egress, paid in credits
- Credits: Earned by running relay nodes, spent to use exit node bandwidth
- Identity: Cryptographic node IDs, no email required to join mesh
- Obfuscation: Traffic looks like WebRTC or TLS — DPI-resistant

## Features
- [ ] Mesh VPN client (WireGuard-based overlay)
- [ ] Multi-hop routing (3-hop default, configurable)
- [ ] Node discovery (Kademlia DHT)
- [ ] Exit node network (incentivized bandwidth)
- [ ] Traffic obfuscation (looks like WebRTC to DPI)
- [ ] Credit system (relay earns, exit spends)
- [ ] Self-hosted relay nodes (Docker one-command deploy)
- [ ] Mobile clients (iOS, Android)
- [ ] Open protocol spec (anyone can build compatible nodes)
- [ ] Cryptographic identity (no email/phone required)

## Revenue
- Free tier: 1 GB/mo through community relays
- Pro $8/mo: 50 GB/mo, priority exit nodes, no relay commitment
- Node operator: earn credits by running relay, get paid to run exit
