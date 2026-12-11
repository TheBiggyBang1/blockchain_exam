# How to use: two computers or two VMs (Windows / Linux)

This guide runs the voting app on **two machines**. Each machine keeps its own full copy of the blockchain. The machines can be:

* two physical PCs on the same Wi-Fi or network cable,
* two virtual machines (VirtualBox, VMware or Hyper-V),
* any mix: Windows + Windows, Linux + Linux, Windows + Linux, a PC + a VM.

Both machines run **exactly the same code**. Only the IP addresses in the start command change.

---

## Contents

1. [Before you start](#1-before-you-start)
2. [Copy the project to each machine](#2-copy-the-project-to-each-machine)
3. [Install Python packages](#3-install-python-packages)
4. [VM only: set up the network](#4-vm-only-set-up-the-network)
5. [Find each machine's IP address](#5-find-each-machines-ip-address)
6. [Open port 5000 in the firewall](#6-open-port-5000-in-the-firewall)
7. [Start the two nodes](#7-start-the-two-nodes)
8. [Check that the nodes talk to each other](#8-check-that-the-nodes-talk-to-each-other)
9. [Open the web page and vote](#9-open-the-web-page-and-vote)
10. [Edit a block, validate and repair](#10-edit-a-block-validate-and-repair)
11. [Stop, restart, reset](#11-stop-restart-reset)
12. [Troubleshooting](#12-troubleshooting)

---

## 1. Before you start

| Need | Details |
|---|---|
| Python | 3.9 or newer on both machines |
| Network | both machines on the **same network** (same Wi-Fi, same switch, or the same VM network) |
| Port | TCP **5000** free and allowed through the firewall |
| Browser | a browser **on each machine** for voting (a headless Linux server can use an SSH tunnel; see [section 9](#9-open-the-web-page-and-vote)) |

**Leader and follower.** The machine with the **lowest IP address** becomes the **leader**, which writes the blocks. The other is the **follower**: it forwards votes to the leader and keeps a validated copy of the chain. You don't choose; both machines work it out the same way.

---

## 2. Copy the project to each machine

Copy **only these two items** to each machine:

```
blockchain_exam/
├── app.py
└── templates/
    └── index.html
```

> ⚠️ **Do not copy `node_data_5000/`** (or any `node_data_*` folder), and **do not clone a VM after running the app in it**.
> That folder holds the node's **private key**. If both machines end up with the same key, they refuse to pair ("the peer sent OUR OWN public key").
> Fix: delete `node_data_5000` on **one** machine and restart it.

Ways to copy: USB stick, shared folder, `git clone`, or `scp`:

```bash
scp -r app.py templates user@192.168.1.11:~/blockchain_exam/
```

---

## 3. Install Python packages

### Windows (PowerShell)

```powershell
python --version
python -m pip install flask cryptography
```

If `python` is not found, install it from python.org and tick **"Add python.exe to PATH"**.

### Linux (Ubuntu / Debian)

Recent Ubuntu/Debian block `pip install` system-wide, so use a virtual environment:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
cd ~/blockchain_exam
python3 -m venv venv
source venv/bin/activate
pip install flask cryptography
```

Run `source venv/bin/activate` again in every new terminal before starting the app.

### Linux (Fedora / RHEL / Rocky)

```bash
sudo dnf install -y python3 python3-pip
cd ~/blockchain_exam
python3 -m venv venv
source venv/bin/activate
pip install flask cryptography
```

---

## 4. VM only: set up the network

Skip this section for two physical PCs.

The VMs must be on a **shared network** where they can reach each other. The default mode often prevents this.

### VirtualBox

| Adapter mode | Do VMs see each other? | When to use |
|---|---|---|
| **NAT** (default) | ❌ **No**: each VM is isolated | do not use |
| **Bridged Adapter** | ✅ yes, VMs get IPs on your real network | easiest if your Wi-Fi allows it |
| **Host-only Adapter** | ✅ yes (usually `192.168.56.x`) | works without any real network; best for a classroom |
| **NAT Network** | ✅ yes | VMs need internet *and* to see each other |

How to change it: **VM → Settings → Network → Adapter 1 → Attached to:** choose *Bridged Adapter* or *Host-only Adapter* → OK. Restart the VM.

### VMware Workstation / Player

| Mode | Do VMs see each other? |
|---|---|
| **NAT (VMnet8)** | ✅ yes, VMs on the same NAT network can talk |
| **Host-only (VMnet1)** | ✅ yes |
| **Bridged** | ✅ yes, on your real network |

Put **both VMs on the same mode**.

### Hyper-V

Connect both VMs to the **same virtual switch**: *Default Switch*, or an *External* switch to join your real network.

### Cloned VMs: two extra checks

1. **New MAC address.** VirtualBox: when cloning, choose *"Generate new MAC addresses for all network adapters"*. Otherwise both VMs may get the same IP.
2. **Delete `node_data_5000`** in the clone if the original VM had already run the app (see [section 2](#2-copy-the-project-to-each-machine)).

---

## 5. Find each machine's IP address

### Windows

```powershell
ipconfig
```

Look at the adapter you actually use: **"Wireless LAN adapter Wi-Fi"**, **"Ethernet adapter"**, or the VM's adapter. Use its `IPv4 Address`, e.g. `192.168.1.10`.

### Linux

```bash
hostname -I
```

or, more detailed:

```bash
ip -4 addr
```

Ignore `127.0.0.1` and Docker addresses such as `172.17.x.x`. Use the address on the shared network.

**Check:** the two IPs should start with the same first three numbers, e.g. `192.168.56.101` and `192.168.56.102`. If they don't, the machines are probably on different networks; recheck [section 4](#4-vm-only-set-up-the-network).

In the rest of this guide:

| | Machine A | Machine B |
|---|---|---|
| IP | `192.168.1.10` | `192.168.1.11` |
| Role | leader (lower IP) | follower |

Replace these with your own IPs.

---

## 6. Open port 5000 in the firewall

Do this on **both** machines.

### Windows (PowerShell **as Administrator**)

```powershell
New-NetFirewallRule -DisplayName "Blockchain Voting 5000" -Direction Inbound -Protocol TCP -LocalPort 5000 -Action Allow -Profile Any
```

Windows may also show an "Allow Python through the firewall" pop-up on the first start. Allow it on **Private and Public** networks.

To remove the rule after the demo:

```powershell
Remove-NetFirewallRule -DisplayName "Blockchain Voting 5000"
```

### Linux: Ubuntu / Debian (ufw)

```bash
sudo ufw status
sudo ufw allow 5000/tcp
```

If `ufw status` says `inactive`, nothing is blocked and you can skip this.

### Linux: Fedora / RHEL / Rocky (firewalld)

```bash
sudo firewall-cmd --add-port=5000/tcp --permanent
sudo firewall-cmd --reload
```

---

## 7. Start the two nodes

The order doesn't matter. Each node keeps retrying the other every 3 seconds.

### Machine A (`192.168.1.10`)

Windows:

```powershell
cd C:\path\to\blockchain_exam
python app.py --host 192.168.1.10 --peer 192.168.1.11
```

Linux:

```bash
cd ~/blockchain_exam
source venv/bin/activate
python3 app.py --host 192.168.1.10 --peer 192.168.1.11
```

### Machine B (`192.168.1.11`)

Windows:

```powershell
cd C:\path\to\blockchain_exam
python app.py --host 192.168.1.11 --peer 192.168.1.10
```

Linux:

```bash
cd ~/blockchain_exam
source venv/bin/activate
python3 app.py --host 192.168.1.11 --peer 192.168.1.10
```

**Rule to remember:** on each machine, `--host` is **my** IP and `--peer` is **the other machine's** IP.

### Optional flags

| Flag | Default | Use |
|---|---|---|
| `--port` | 5000 | this node's port |
| `--peer-port` | 5000 | the other node's port |
| `--data-dir` | `node_data_<port>` | where keys and `blockchain.json` are stored |

If port 5000 is already used, pick another port on both machines, e.g. `--port 5050 --peer-port 5050`, and open that port in the firewall instead.

---

## 8. Check that the nodes talk to each other

### In the terminals

Within a few seconds, each terminal prints:

```
[12:00:03] Peer node_xxxxxxxx (follower) is ONLINE
[12:00:03] Key exchange: stored the public key of peer node_xxxxxxxx
```

### From the command line

From machine B, test machine A (and the reverse):

Windows:

```powershell
Test-NetConnection 192.168.1.10 -Port 5000
curl.exe http://192.168.1.10:5000/health
```

Linux:

```bash
curl http://192.168.1.10:5000/health
```

`"peer_online": true` in the JSON means the two nodes can see each other.

> Windows blocks `ping` by default, so a failed `ping` proves nothing. Use the port test above.

### On the web page

In the **Network status** card, check for:

* Peer status: 🟢 **online**
* Peer key: `node_xxxxxxxx (public key stored)`
* In sync: 🟢 **yes, same last hash**

---

## 9. Open the web page and vote

| From where | URL | What works |
|---|---|---|
| **The node's own machine** | `http://127.0.0.1:5000` | everything: vote, Edit, Decrypt, Validate & repair |
| Another machine on the network | `http://192.168.1.10:5000` | view only (results, chain, status) |

Why voting needs `127.0.0.1`: the browser encrypts the vote before sending it, using Web Crypto. Browsers only allow Web Crypto on `https://` or on `localhost` / `127.0.0.1`. On any other address, the page turns voting off rather than send an unencrypted vote over the network.

### Linux VM without a desktop (server / headless)

Use an **SSH tunnel** from a machine that has a browser. The browser then sees the node as `127.0.0.1`:

```bash
ssh -L 6000:127.0.0.1:5000 user@192.168.1.11
```

Keep that SSH window open, then open **`http://127.0.0.1:6000`** in the browser on your own computer. Voting, Edit and Decrypt all work.

The tunnel uses port 6000 so it doesn't clash with a node already running on port 5000 on your own computer. Windows 10/11 has `ssh` built in. On the Linux VM, install the SSH server if needed:

```bash
sudo apt install -y openssh-server
```

---

## 10. Edit a block, validate and repair

This demonstrates tamper detection and automatic repair from the other node.

1. Cast a few votes first, so the chain has some blocks.
2. On one machine, open `http://127.0.0.1:5000` and scroll to **Blockchain**.
3. Click **Edit** on a block. Change something, for example the `timestamp` or one character of `donnees`.
   * Optional: tick **"Also recalculate this block's hash"** to play a smarter attacker. The next block's link then breaks instead.
4. Click **Save edited block**. This writes the change to `node_data_5000/blockchain.json`.
   * The badge turns **✘ INVALID**, with the reason, e.g. `Block 2: stored hash does not match the recalculated SHA-256 hash`.
   * Results and new votes are blocked on this machine.
5. Click **Validate & repair**. You'll see:
   ```
   ✘ Problem found: Block 2: stored hash does not match ...
   ✔ Repaired: chain replaced (the local chain was invalid); now N blocks
   ```
   The node downloaded the other machine's copy, **validated every block**, and replaced its own. The tampered file is kept as `blockchain.corrupted-<date>.json`.

You can also edit `node_data_5000/blockchain.json` by hand in Notepad, `nano` or `vim`. The page detects the change within 3 seconds.

Repair needs the other machine to be **online** and its chain to be **valid**. Otherwise the page says "Repair failed".

---

## 11. Stop, restart, reset

| Action | How |
|---|---|
| Stop a node | `Ctrl+C` in its terminal |
| Restart | run the same start command again. The chain and keys are reloaded from `node_data_5000/`, and missing blocks are downloaded from the peer |
| Start a **new election** | stop **both** nodes, delete `node_data_5000` on **both** machines, start both again |

> ⚠️ Do not delete `node_data_5000` on only **one** machine while keeping the votes. That machine gets a new key, re-downloads the chain, but can't decrypt the old votes: its results show "N block(s) could not be decrypted".

---

## 12. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Peer stays **offline** | firewall | redo [section 6](#6-open-port-5000-in-the-firewall) on **both** machines |
| Peer stays **offline** on VMs | VirtualBox **NAT** mode | switch to Host-only / Bridged / NAT Network ([section 4](#4-vm-only-set-up-the-network)) |
| Peer stays **offline** on university/public Wi-Fi | the network blocks device-to-device traffic ("client isolation") | use a **phone hotspot**, or connect both machines by cable/switch |
| Yellow **"Configuration mismatch"** banner | the two start commands don't mirror each other | on each machine, `--host` = my IP, `--peer` = the other's IP |
| `the peer sent OUR OWN public key` | `node_data_5000` was copied, or the VM was cloned after running | delete `node_data_5000` on one machine and restart it |
| "Voting is disabled on this page" | page opened through the network IP | open `http://127.0.0.1:5000` on that machine, or use an SSH tunnel |
| "Leader unavailable: vote rejected" | the leader (lower IP) is stopped or unreachable | start the leader; the follower never writes blocks on its own (by design) |
| "The follower's public key is not known yet" | the follower has never been online since the leader started | start the follower once so the keys are exchanged |
| `Address already in use` / port error | something else uses port 5000 | use `--port 5050 --peer-port 5050` on both machines |
| Linux: `error: externally-managed-environment` | system pip is locked | use the `venv` steps in [section 3](#3-install-python-packages) |
| Linux: `ModuleNotFoundError: flask` | venv not activated | `source venv/bin/activate`, then start again |
| Results differ between machines | not synced yet | wait 3 s; if still different, click **Validate & repair** on the follower |
| IP changed after a reboot (DHCP) | new IP from the router | restart both nodes with the new IPs. Keys are tied to the machine, not the IP, so old votes still decrypt |

---

## Quick reference

```text
Machine A:  python app.py --host <A_IP> --peer <B_IP>      (Linux: python3)
Machine B:  python app.py --host <B_IP> --peer <A_IP>
Vote at:    http://127.0.0.1:5000   on each machine
View from:  http://<IP>:5000        on any machine
Check:      curl http://<OTHER_IP>:5000/health
```

> This is an educational prototype. The nodes talk over plain HTTP: vote contents are encrypted, but the requests themselves are not authenticated. See the Limitations section in `README.md`.
