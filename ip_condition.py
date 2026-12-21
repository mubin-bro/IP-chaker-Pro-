#!/usr/bin/env python3
# IP GUARDIAN PRO — Dev by MUBIN BRO
# Termux IP reputation and connectivity checker.
# API keys are stored locally in SQLite (not encrypted). Protect your device/database.

import os
import re
import sys
import json
import time
import socket
import sqlite3
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlencode

try:
    import requests
except ImportError:
    print("Missing dependency. Run: pip install requests rich")
    sys.exit(1)

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.prompt import Prompt, Confirm
    from rich import box
    from rich.text import Text
except ImportError:
    print("Missing dependency. Run: pip install requests rich")
    sys.exit(1)

APP_DIR = os.path.join(os.path.expanduser("~"), ".ip_guardian_pro")
DB_PATH = os.path.join(APP_DIR, "guardian.db")
TIMEOUT = 15
console = Console()
session = requests.Session()
session.headers.update({"User-Agent": "IP-Guardian-Pro/1.0"})

os.makedirs(APP_DIR, mode=0o700, exist_ok=True)
try:
    os.chmod(APP_DIR, 0o700)
except OSError:
    pass

db = sqlite3.connect(DB_PATH)
db.row_factory = sqlite3.Row
db.execute("""CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY, value TEXT NOT NULL
)""")
db.execute("""CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL, scanned_at TEXT NOT NULL,
    score INTEGER, reports INTEGER, distinct_users INTEGER,
    country TEXT, isp TEXT, usage_type TEXT, tor INTEGER,
    status TEXT NOT NULL, raw_json TEXT
)""")
db.commit()
try:
    os.chmod(DB_PATH, 0o600)
except OSError:
    pass


def get_setting(key, default=""):
    row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(key, value):
    db.execute(
        "INSERT INTO settings(key,value) VALUES(?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )
    db.commit()


def pause():
    console.input("\n[dim]Press Enter to continue...[/dim]")


def header():
    console.clear()
    console.print(Panel.fit(
        "[bold bright_cyan]IP GUARDIAN PRO[/bold bright_cyan]\n"
        "[dim]IP REPUTATION • NETWORK DIAGNOSTICS • SCAN HISTORY[/dim]\n"
        "[bold]Dev by MUBIN BRO[/bold]",
        border_style="bright_cyan",
        box=box.DOUBLE,
    ))


def valid_ip(value, public_only=False):
    try:
        obj = ipaddress.ip_address(value.strip())
        if public_only and not obj.is_global:
            return None
        return obj
    except ValueError:
        return None


def get_public_ip():
    for url in ("https://api.ipify.org", "https://checkip.amazonaws.com"):
        try:
            r = session.get(url, timeout=TIMEOUT)
            r.raise_for_status()
            candidate = r.text.strip()
            if valid_ip(candidate, public_only=True):
                return candidate
        except requests.RequestException:
            continue
    return None


def configure_api_key():
    header()
    current = get_setting("abuseipdb_key")
    console.print("[bold]AbuseIPDB API configuration[/bold]")
    console.print("Get a key: [link=https://www.abuseipdb.com/account/api/keys]https://www.abuseipdb.com/account/api/keys[/link]")
    if current:
        console.print("[green]An API key is already saved.[/green]")
        if Confirm.ask("Replace the saved key?", default=False):
            key = Prompt.ask("Paste your new API key", password=True).strip()
            if key:
                set_setting("abuseipdb_key", key)
                console.print("[green]API key updated.[/green]")
    else:
        key = Prompt.ask("Paste your AbuseIPDB API key", password=True).strip()
        if key:
            set_setting("abuseipdb_key", key)
            console.print("[green]API key saved locally.[/green]")
    console.print("\n[dim]Storage note: the key is stored in your private Termux app directory, "
                  "but SQLite storage is not encrypted. Do not share guardian.db.[/dim]")
    pause()


def show_api_key():
    header()
    key = get_setting("abuseipdb_key")
    if not key:
        console.print("[yellow]No API key saved yet.[/yellow]")
    else:
        console.print("[bold]Saved AbuseIPDB key[/bold]")
        console.print(key)
        console.print("[dim]Anyone with access to this Termux app data/database may be able to read it.[/dim]")
    pause()


def save_my_ip():
    header()
    console.print("[bold]Save this network's public IP[/bold]")
    ip = get_public_ip()
    if not ip:
        console.print("[red]Could not detect public IP. Check your internet connection.[/red]")
    else:
        old = get_setting("saved_ip")
        console.print(f"Detected public IP: [bold cyan]{ip}[/bold cyan]")
        if Confirm.ask("Save this as your reference IP?", default=True):
            set_setting("saved_ip", ip)
            console.print("[green]Reference IP saved.[/green]")
        if old and old != ip:
            console.print(f"[yellow]Previous saved IP was {old}. Your public IP may change on mobile networks.[/yellow]")
    pause()


def classify(score, reports):
    if reports == 0:
        return "NO REPORTS FOUND"
    if score >= 75:
        return "HIGH RISK"
    if score >= 25:
        return "ELEVATED"
    return "LOW / LIMITED REPORTS"


def abuse_check(ip):
    key = get_setting("abuseipdb_key")
    if not key:
        raise RuntimeError("No AbuseIPDB API key saved. Open API Manager first.")
    url = "https://api.abuseipdb.com/api/v2/check"
    params = {"ipAddress": ip, "maxAgeInDays": "90", "verbose": ""}
    response = session.get(
        url, params=params,
        headers={"Key": key, "Accept": "application/json"},
        timeout=TIMEOUT,
    )
    if response.status_code == 401:
        raise RuntimeError("API authentication failed. Check or replace your API key.")
    if response.status_code == 429:
        raise RuntimeError("API rate limit reached. Try again later.")
    if response.status_code == 422:
        raise RuntimeError("AbuseIPDB rejected this IP/query. Check the address.")
    response.raise_for_status()
    payload = response.json()
    if "data" not in payload:
        raise RuntimeError("Unexpected API response: " + json.dumps(payload)[:300])
    return payload["data"]


def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return "No PTR hostname found"


def scan_ip(ip):
    header()
    obj = valid_ip(ip, public_only=True)
    if not obj:
        console.print("[red]Enter a valid public IP address. Private/reserved IPs are not checked.[/red]")
        pause()
        return
    ip = str(obj)
    console.print(Panel(f"[bold cyan]Scanning {ip}[/bold cyan]\n[dim]AbuseIPDB • reverse DNS • local report[/dim]",
                        border_style="cyan"))
    try:
        data = abuse_check(ip)
    except requests.Timeout:
        console.print("[red]Request timed out. Check your connection and retry.[/red]")
        pause()
        return
    except requests.RequestException as exc:
        console.print(f"[red]Network/API error: {exc}[/red]")
        pause()
        return
    except (RuntimeError, ValueError) as exc:
        console.print(f"[red]{exc}[/red]")
        pause()
        return

    score = int(data.get("abuseConfidenceScore") or 0)
    reports = int(data.get("totalReports") or 0)
    users = int(data.get("numDistinctUsers") or 0)
    country = data.get("countryCode") or "Unknown"
    isp = data.get("isp") or "Unknown"
    usage = data.get("usageType") or "Unknown"
    tor = bool(data.get("isTor"))
    status = classify(score, reports)
    ptr = reverse_dns(ip)

    table = Table(title="IP REPUTATION REPORT", box=box.ROUNDED, header_style="bold cyan")
    table.add_column("Check", style="dim")
    table.add_column("Result", overflow="fold")
    table.add_row("IP address", ip)
    table.add_row("Abuse confidence", f"[bold {'red' if score >= 75 else 'yellow' if score >= 25 else 'green'}]{score}/100[/]")
    table.add_row("Reports (90 days)", str(reports))
    table.add_row("Distinct reporters", str(users))
    table.add_row("Country", country)
    table.add_row("ISP", isp)
    table.add_row("Usage type", usage)
    table.add_row("Tor exit node", "Yes" if tor else "No reported Tor flag")
    table.add_row("Reverse DNS", ptr)
    table.add_row("Reputation summary", f"[bold]{status}[/bold]")
    console.print(table)

    if reports == 0:
        console.print("[green]GOOD: AbuseIPDB returned zero reports for its selected lookback window.[/green]")
    else:
        console.print("[yellow]NOTE: Reports are allegations/signals, not proof that this IP is currently blocked.[/yellow]")
    if tor:
        console.print("[yellow]FLAG: AbuseIPDB identifies this address as a Tor exit node.[/yellow]")
    console.print("[dim]This scan does not test every website's firewall or every blacklist.[/dim]")

    scanned_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db.execute("""INSERT INTO scans
        (ip,scanned_at,score,reports,distinct_users,country,isp,usage_type,tor,status,raw_json)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        (ip, scanned_at, score, reports, users, country, isp, usage, int(tor),
         status, json.dumps(data)))
    db.commit()

    if Confirm.ask("Export this report as JSON?", default=False):
        export_report(ip, scanned_at, data, status)
    pause()


def export_report(ip, scanned_at, data, status):
    safe_ip = ip.replace(":", "_").replace(".", "_")
    filename = f"ip_guardian_{safe_ip}_{int(time.time())}.json"
    path = os.path.join(APP_DIR, filename)
    report = {
        "tool": "IP GUARDIAN PRO",
        "developer": "MUBIN BRO",
        "scanned_at_utc": scanned_at,
        "ip": ip,
        "summary": status,
        "abuseipdb": data,
        "disclaimer": "Abuse reports do not prove that an IP is blocked by a particular service."
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    console.print(f"[green]Report exported:[/green] {path}")


def scan_menu():
    header()
    saved = get_setting("saved_ip")
    if saved:
        console.print(f"Saved reference IP: [cyan]{saved}[/cyan]")
    console.print("1. Scan saved reference IP")
    console.print("2. Scan another public IP")
    choice = Prompt.ask("Select", choices=["1", "2"], default="1")
    if choice == "1":
        if not saved:
            console.print("[yellow]No saved IP. Save your public IP first.[/yellow]")
            pause()
        else:
            scan_ip(saved)
    else:
        value = Prompt.ask("Enter public IP").strip()
        scan_ip(value)


def history():
    header()
    rows = db.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 25").fetchall()
    if not rows:
        console.print("[yellow]No scan history yet.[/yellow]")
    else:
        table = Table(title="LAST 25 SCANS", box=box.SIMPLE)
        table.add_column("Date (UTC)", style="dim")
        table.add_column("IP", style="cyan")
        table.add_column("Score", justify="right")
        table.add_column("Reports", justify="right")
        table.add_column("Status")
        for row in rows:
            table.add_row(row["scanned_at"][:19], row["ip"],
                          str(row["score"] if row["score"] is not None else "-"),
                          str(row["reports"] if row["reports"] is not None else "-"),
                          row["status"])
        console.print(table)
    pause()


def network_info():
    header()
    saved = get_setting("saved_ip")
    detected = get_public_ip()
    table = Table(title="NETWORK SNAPSHOT", box=box.ROUNDED)
    table.add_column("Field", style="dim")
    table.add_column("Value")
    table.add_row("Detected public IP", detected or "Unavailable")
    table.add_row("Saved reference IP", saved or "Not saved")
    table.add_row("IP changed since save",
                  "Yes" if saved and detected and saved != detected else
                  "No / unknown" if saved else "Not applicable")
    table.add_row("Database", DB_PATH)
    console.print(table)
    console.print("[dim]Mobile ISP addresses can change; re-detect and save when your network changes.[/dim]")
    pause()


def main():
    while True:
        header()
        saved = get_setting("saved_ip")
        key = get_setting("abuseipdb_key")
        console.print(f"[dim]Reference IP: {saved or 'not saved'}   |   AbuseIPDB API: {'configured' if key else 'not configured'}[/dim]\n")
        menu = Table(box=box.ROUNDED, show_header=False, expand=True)
        menu.add_column("Option", style="bold cyan", width=8)
        menu.add_column("Action")
        menu.add_row("1", "Save / refresh my public IP")
        menu.add_row("2", "Scan IP reputation")
        menu.add_row("3", "API Manager — save / replace key")
        menu.add_row("4", "View saved API key")
        menu.add_row("5", "Network information")
        menu.add_row("6", "Scan history")
        menu.add_row("7", "Exit")
        console.print(menu)
        choice = Prompt.ask("Choose an option", choices=[str(i) for i in range(1, 8)])
        if choice == "1":
            save_my_ip()
        elif choice == "2":
            scan_menu()
        elif choice == "3":
            configure_api_key()
        elif choice == "4":
            show_api_key()
        elif choice == "5":
            network_info()
        elif choice == "6":
            history()
        elif choice == "7":
            console.print("[bold cyan]IP GUARDIAN PRO closed. Stay safe.[/bold cyan]")
            break


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopped by user.[/yellow]")
    finally:
        db.close()
