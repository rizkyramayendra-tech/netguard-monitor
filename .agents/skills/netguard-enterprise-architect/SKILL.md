---
name: netguard-enterprise-architect
description: Enterprise product design and network security engineering standards for NetGuard Monitor. Always apply when modifying UI, scanner, blocker, or AI analyst modules.
---

# NetGuard Monitor — Enterprise Architecture & Design System

## 1. Anti-AI-Slop Visual & UI Rules (`frontend/index.html`)
- **Zero Emojis:** NEVER use emojis in any web UI button, tab, heading, badge, table cell, modal, or toast. Use crisp `1.5px`-stroke monochrome vector SVG icons (`Lucide` style) and the custom geometric SVG shield-radar brand logo.
- **Enterprise Color Palette (No Rainbow Neon):**
  - **Light Mode (Crisp Alabaster):** `#F8FAFC` canvas, `#FFFFFF` cards, `#E2E8F0` 1px hairline borders, `#0F172A` primary ink, `#2563EB` Enterprise Cobalt accent.
  - **Dark Mode (Deep Obsidian):** `#090D16` canvas, `#0F1624` / `#151E30` layered cards, `#1E293B` hairline borders, `#F1F5F9` pearl text, `#3B82F6` Sapphire accent.
  - **Semantic Status Pills:** Muted emerald only for Online/Normal, amber for Warning, rose only for Blocked/Unknown.
- **Typography & Layout:** `Plus Jakarta Sans` for UI + `JetBrains Mono` (`tabular-nums`) for IPs, MACs, latencies, and speeds. Maintain clean progressive-disclosure tabs so the default view never feels cluttered.

## 2. Network Accuracy & Blocker Engineering
- **Sub-1.5s Scanning (`agent/scanner.py`):** Always use parallel `ThreadPoolExecutor` sweeps fused with OS ARP tables and cached static OUI/fingerprint lookups. Include MikroTik ports (`8291`, `8728`, `53`) in latency probes.
- **Smart Identity Continuity:** Match normalized DHCP/mDNS/NetBIOS hostnames against existing `is_known=1` SQLite devices so phones rotating randomized MAC addresses retain their trusted status and custom alias.
- **Hybrid Blocker Verification (`agent/blocker.py`, `agent/router_control.py`):** Match MikroTik rules by both `src-mac-address` and `src-address`, fail over to Active LAN ARP Isolation when Npcap/Scapy is present, and remove ALL matching rules on unblock.

## 3. Language & Security Hygiene
- Keep all user-facing UI labels, alerts, and Telegram/AI responses in natural, professional Bahasa Indonesia.
- Never commit `netguard_settings.json` or `netguard.db` to Git.