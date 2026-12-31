# Nxva Cleaner

Nothing stays on your PC until you say yes.

Nxva Cleaner is a free Windows app that checks your downloads, turns up the protection built into Windows, and clears out junk.

## Features

- **Download guard:** locks each new file in your Downloads folder, scans it, then asks if you want to keep it
- **Strict protection:** turns on tougher Microsoft Defender and firewall settings in one click
- **Junk cleaner:** clears temp files, browser cache, crash reports and graphics cache, and shows sizes first
- **Scans:** quick or full PC scan with Microsoft Defender
- **New IP request:** asks your router for a new address, no VPN
- **Runs in the background:** starts with Windows, and you can turn that off in Tools

## Install

1. Install [Python](https://www.python.org/downloads/) 3.9 or newer
2. Download `nxva_cleaner.pyw` and put it in a folder you'll keep (not Downloads)
3. Double-click it

Works on Windows 10 and 11. No other installs needed.

## Good to know

- Virus detection is done by Microsoft Defender. Nxva Cleaner is not a replacement for antivirus.
- No software can block everything. The guard only watches your Downloads folder.
- Clicking No on a download deletes it. Detected threats are deleted automatically.
- Strict protection can block some mods and older programs. Undo it in **Tools**.
- Closing the window keeps the app running. To stop it, use **Tools > Quit completely**.
- Your internet provider decides whether your public IP changes.

## Privacy

No account and no tracking. The app contacts api.ipify.org to show your public IP, only when you use Change IP. Strict protection lets Microsoft Defender send suspicious file samples to Microsoft.
