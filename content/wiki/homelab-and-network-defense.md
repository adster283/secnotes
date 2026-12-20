---
title: "Homelab & Network Defense"
shortTitle: "Homelab Defense"
icon: "⬡"
weight: 7
description: "Open-source SIEMs, firewalls, IDS/IPS, Sysmon telemetry configs, VPN mesh tools, and automated security lab builders."
groups:
  - name: "Self-Hosted SIEM, IDS & Endpoint Telemetry"
    items:
      - name: "Wazuh"
        url: "https://wazuh.com/"
        desc: "Full-featured open-source SIEM + XDR platform with FIM, vulnerability detection, log analysis, and active response."
        tags: ["free", "oss", "self-hosted"]
        star: true
      - name: "Security Onion"
        url: "https://securityonionsolutions.com/"
        desc: "Turnkey open-source threat hunting, NSM (Zeek + Suricata), full PCAP, and Elastic/Kibana platform for home & enterprise."
        tags: ["free", "oss", "self-hosted"]
        star: true
      - name: "Sysmon Modular (Olaf Hartong)"
        url: "https://github.com/olafhartong/sysmon-modular"
        desc: "Gold-standard modular Sysmon XML configuration mapped to MITRE ATT&CK with minimal noise."
        tags: ["free", "oss", "windows"]
        star: true
      - name: "Suricata"
        url: "https://suricata.io/"
        desc: "High-performance open-source IDS/IPS and network security monitoring engine with Emerging Threats rules."
        tags: ["free", "oss", "self-hosted"]
      - name: "Zeek"
        url: "https://zeek.org/"
        desc: "Rich network telemetry framework producing structured conn, dns, http, ssl, and smb logs for hunting."
        tags: ["free", "oss", "self-hosted"]
      - name: "CrowdSec"
        url: "https://www.crowdsec.net/"
        desc: "Modern collaborative IPS (think Fail2Ban + community threat intel) for protecting exposed homelab reverse proxies."
        tags: ["free", "oss", "self-hosted"]
        star: true
  - name: "Virtualization, Firewalls & Zero-Trust Networking"
    items:
      - name: "Proxmox VE"
        url: "https://www.proxmox.com/en/products/proxmox-virtual-environment"
        desc: "Rock-solid open-source Type-1 hypervisor (KVM + LXC) — the backbone of most security homelabs."
        tags: ["free", "oss", "self-hosted"]
        star: true
      - name: "OPNsense"
        url: "https://opnsense.org/"
        desc: "Open-source FreeBSD firewall/router with built-in WireGuard, Suricata IDS/IPS, VLAN segmentation, and CrowdSec plugin."
        tags: ["free", "oss", "self-hosted"]
        star: true
      - name: "Tailscale"
        url: "https://tailscale.com/"
        desc: "Zero-config WireGuard mesh VPN for securely reaching your homelab without exposing ports to the public internet."
        tags: ["free", "vpn"]
        star: true
      - name: "AdGuard Home / Pi-hole"
        url: "https://github.com/AdguardTeam/AdGuardHome"
        desc: "Self-hosted DNS sinkhole blocking malicious domains, telemetry, and ads across your entire lab network."
        tags: ["free", "oss", "self-hosted"]
      - name: "Ludus"
        url: "https://ludus.cloud/"
        desc: "Proxmox-native cyber range automation tool to spin up repeatable Active Directory + SIEM + red/blue labs in YAML."
        tags: ["free", "oss", "self-hosted"]
        star: true
---
