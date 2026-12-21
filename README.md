cd ~/IP-chaker-Pro- || exit 1

cat > README.md <<'EOF'
<div align="center">

# 🛡️ IP GUARDIAN PRO

### ADVANCED IP REPUTATION & NETWORK DIAGNOSTICS

**Developed by MUBIN BRO**

[![Python](https://img.shields.io/badge/Python-3.x-blue?style=for-the-badge&logo=python)](https://python.org)
[![Platform](https://img.shields.io/badge/Platform-Termux-green?style=for-the-badge)](https://termux.dev/)
[![API](https://img.shields.io/badge/API-AbuseIPDB-orange?style=for-the-badge)](https://www.abuseipdb.com/)
[![License](https://img.shields.io/badge/License-MIT-purple?style=for-the-badge)](LICENSE)

**A powerful terminal-based IP reputation checker built for Termux.**

</div>

---

## ⚡ FEATURES

- 🌐 Public IP Detection
- 🔍 IP Reputation Scanner
- 🛡️ AbuseIPDB API Integration
- 📊 Abuse Confidence Score
- 📌 Reports & Distinct Reporters
- 🌍 Country & ISP Information
- 🔗 Reverse DNS Lookup
- 🧅 Tor Exit Node Detection
- 📡 Network Information
- 🗃️ SQLite Scan History
- 📄 JSON Report Export
- 🎨 Rich Terminal Interface
- 🔐 Local API Key Storage

## 📋 REQUIREMENTS

- Android with Termux
- Python 3
- Internet connection
- AbuseIPDB API Key

## 🚀 INSTALLATION

```bash
pkg update && pkg upgrade -y
pkg install python git -y
git clone https://github.com/mubin-bro/IP-chaker-Pro-.git
cd IP-chaker-Pro-
pip install -r requirements.txt
python ip_condition.py
