# WoLoW Linux Listener (Shutdown / Reboot / Lock + WoL keep-enabled)

This project makes **WoLoW (iOS)** able to **Shutdown / Reboot / Lock** an **Linux PC** on your home network.

WoLoW already supports **Wake-on-LAN**. Linux does not understand WoLoW’s other buttons by default, so this adds a small listener service.

## What it does

When you press a button in WoLoW, your iPhone sends a UDP packet like:

`{"MacAddress":"<PC-MAC>","Command":0}`

This listener runs on Linux and executes:

- **Command 0 → Shutdown**
- **Command 1 → Reboot**
- **Command 3 → Lock**

It also installs two helper services that keep **Wake-on-LAN enabled** on Linux:
- enable WoL at **boot**
- enable WoL again during **shutdown** (Linux can turn WoL off while shutting down)

## Requirements (must be true)

- iPhone and Linux PC are on the **same LAN / same Wi‑Fi network**
- WoLoW iOS app is configured for the target PC
- iPhone has a **stable IP** on that Wi‑Fi (Manual/Static), because iOS can rotate Wi‑Fi MAC addresses
- Router DHCP pool does **not** include the iPhone’s static IP

## Install

```bash
chmod +x wolow_install.sh
sudo ./wolow_install.sh
```

During install you will press **one WoLoW button once**.  
The script uses that packet to auto-detect the correct UDP port and settings.

## Check

```bash
systemctl status wolow-listener.service
sudo journalctl -u wolow-listener.service -f
```

WoL status:

```bash
sudo ethtool <your-interface> | grep -i wake-on
```

## FAQ

### Does Sleep work?
No. WoLoW can send a sleep command, but Linux suspend behavior depends on hardware/firmware and was unreliable here, so sleep is not included.

### Will this work from outside my home?
WoLoW uses LAN/broadcast packets. That means it works only when your phone is on the same LAN (unless you use a VPN into your home network).

### WoL works on Windows but not on Linux
If your Ethernet LEDs go dark after OS shutdown, firmware is cutting power to the NIC. Check BIOS/UEFI settings like **ErP / Deep Sleep / Wake from S5 / Power on by PCI‑E / Wake on LAN**.
