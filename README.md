# Blockchain Voting: educational two-node prototype

The same `app.py` and `templates/index.html` run on both computers. Only the IP addresses in the start command change.

```
blockchain_exam/
├── app.py                 all Python: blockchain, hybrid encryption, networking, Flask API
├── templates/index.html   frontend (HTML/CSS/vanilla JS + Web Crypto)
└── node_data_5000/        created at first start: private_key.pem, public_key.pem,
                           peer_public_key.pem, blockchain.json
```

> This is a teaching prototype, **not** a real election system. See [Limitations](#limitations).

**Running on two PCs or two VMs (Windows or Linux)?** Follow the step-by-step guide in [HOW_TO_USE.md](HOW_TO_USE.md).

---

## 1. Install (both computers, ~1 min)

```powershell
python -m pip install flask cryptography
```

## 2. Find each computer's IPv4 address

```powershell
ipconfig
```

Look under **"Wireless LAN adapter Wi-Fi"** → `IPv4 Address`, e.g. `192.168.1.10`.

## 3. Open port 5000 in the Windows firewall (both computers, admin PowerShell)

```powershell
New-NetFirewallRule -DisplayName "Blockchain Voting 5000" -Direction Inbound -Protocol TCP -LocalPort 5000 -Action Allow -Profile Any
```

Windows may also show an "Allow Python through the firewall" pop-up on first start. Tick both **Private** and **Public** networks.

To remove the rule after the demo:

```powershell
Remove-NetFirewallRule -DisplayName "Blockchain Voting 5000"
```

## 4. Start the nodes

Computer A (`192.168.1.10`):

```powershell
python app.py --host 192.168.1.10 --peer 192.168.1.11
```

Computer B (`192.168.1.11`):

```powershell
python app.py --host 192.168.1.11 --peer 192.168.1.10
```

The node with the **lowest IP** becomes the **leader** (here A). Both computers compute this the same way, so they always agree.

Optional flags: `--port`, `--peer-port` (default 5000) and `--data-dir`.

## 5. Open the frontend

| Where | URL | What works |
|---|---|---|
| On the node's own computer | `http://127.0.0.1:5000` | everything, including **voting** and **Decrypt** |
| From any computer on the Wi-Fi | `http://192.168.1.10:5000` | results, blockchain, status (voting disabled) |

Why voting needs `127.0.0.1`: browsers only enable Web Crypto (`crypto.subtle`) on `https://` or `localhost`. The page encrypts the vote **in the browser** before sending it. Rather than send a plaintext vote over Wi-Fi, the page disables voting when Web Crypto is unavailable.

## 6. Check that the nodes communicate

1. Each terminal prints `Peer node_xxxxxxxx (leader/follower) is ONLINE` and `Key exchange: stored the public key of peer ...`.
2. On the web page, **Network status** shows a green "online" and the peer's key ID.
3. From the other computer:

```powershell
Test-NetConnection 192.168.1.10 -Port 5000
```

```powershell
curl.exe http://192.168.1.10:5000/health
```

If `TcpTestSucceeded : False`, check the firewall rule first. Many university/public Wi-Fi networks block device-to-device traffic ("client isolation"). If so, connect both laptops to a **phone hotspot**.

A yellow **Configuration mismatch** banner means the two start commands do not mirror each other.

---

## 7. Demonstration scenario (~10 min)

**Step 1: Start node A.** Run the A command. The terminal shows `role: LEADER` and "Peer offline".

**Step 2: Start node B.** Run the B command. Both terminals print "ONLINE" and the key exchange. Open `http://127.0.0.1:5000` on each computer.

**Step 3: Vote from A.** Enter `Ali` / `Ben Salah` / Candidate A → *Submit vote*. The message says "Vote recorded in block #1". Open *What the browser actually sent* to show that only an encrypted envelope left the browser.

**Step 4: Check it on B.** Within ~3 s, B's page shows block #1 and the same results. B's terminal shows `Received from leader: block 1 added`.

**Step 5: Vote from B.** Enter `Sara` / `Trabelsi` / Candidate B. B (follower) decrypts the browser envelope, **re-encrypts it for the leader's public key**, and forwards it over Wi-Fi. The message says "Vote forwarded to the leader and recorded in block #2".

**Step 6: Check it on A.** A shows block #2 and 2 votes in total. Both pages show identical results and the same last hash ("In sync: yes").

**Step 7: Show the encrypted blockchain data.** Open `node_data_5000\blockchain.json` in Notepad, or:

```powershell
Get-Content node_data_5000\blockchain.json
```

```powershell
Select-String -Path node_data_5000\blockchain.json -Pattern "Ali","Candidate"
```

The second command finds nothing. Each block holds only `donnees` (AES ciphertext), `nonce`, and `cles` (the AES key wrapped by RSA once per node).

**Step 8: Decrypt with each node's private key.** On A's page (`127.0.0.1`), click **Decrypt** on block #1. The output shows:
* `step_1_rsa`: A's **private** key unwraps the 256-bit AES key from `cles["node_A-id"]`.
* `step_2_aes`: that AES key decrypts and authenticates `donnees`.
* `plaintext_vote`: the original vote.

Do the same on B's page. B uses **its own** key entry and private key, and gets the same vote. Neither private key ever left its computer.

**Step 9: Try to vote twice.** Vote again as `ali` / `BEN SALAH`, with any candidate. Result: `Duplicate vote: ... has already voted.` Names are normalized (case, extra spaces, accents) before comparison. The leader decrypts the existing blocks to perform this check.

**Step 10: Tamper with a stored block.** On B, open `node_data_5000\blockchain.json`, change one character inside a `"donnees"` value of block 1, and save. Within 3 s B's page shows:
* a red **✘ INVALID** badge: `Block 1: stored hash does not match the recalculated SHA-256 hash`
* results blocked: "The blockchain is invalid, so the results cannot be trusted"
* votes refused on that node until repair

Variant: also replace that block's `"hash"` with a recalculated value. Block 2's link then breaks: `previous_hash does not match the hash of block 1`.

You can also edit a block from the page: click **Edit** on a row, change a field, and click **Save edited block**.

Repair: click **Validate & repair**. The node downloads the peer's chain, validates every block, adopts it, and keeps a copy of the tampered file as `blockchain.corrupted-<date>.json`.

### Extra: synchronization after a disconnection
1. Stop B (Ctrl+C).
2. Vote on A. The message says "follower offline: it will catch up later".
3. Restart B. Within 3 s, B downloads the missing block and both show the same results.
4. Stop A, then try to vote on B. The vote is **rejected** ("Leader unavailable"), so two different chains can never exist.

---

## 8. API

| Method | Path | Purpose |
|---|---|---|
| GET | `/` | frontend |
| GET | `/health` | node status, role, chain tip, peer status |
| GET | `/public-key` | this node's RSA public key + node ID |
| POST | `/vote` | `{"envelope": …}` encrypted by the browser for this node |
| POST | `/forward-vote` | internal: follower → leader, envelope encrypted for the leader |
| POST | `/receive-block` | internal: leader → follower, new block |
| GET | `/chain` | the full blockchain |
| GET | `/validate` | re-read `blockchain.json` from disk and validate it; `?repair=1` also repairs from the peer |
| POST | `/tamper` | demo: overwrite one stored block (only from 127.0.0.1) |
| GET | `/results` | counts derived by decrypting every block |
| GET | `/sync` | synchronize / repair from the peer |
| GET | `/decrypt/<n>` | step-by-step decryption of block n (only from 127.0.0.1) |

## 9. How it works

* **Block** = `index`, `timestamp`, `encrypted_vote`, `previous_hash`, `hash`. The hash is SHA-256 over deterministic JSON (sorted keys, no spaces). Each block stores the previous block's hash, which links the chain.
* **Hybrid encryption**: AES-256-GCM encrypts the vote, because it is fast, handles any size, and detects tampering. RSA-OAEP-SHA256 encrypts only the 32-byte AES key, once per node, because RSA solves key distribution but is slow and limited to small data. A fresh AES key and nonce are used for every envelope.
* **Node IDs** are `node_` + 8 hex digits of SHA-256(public key). The IDs do not depend on IP addresses, so a new DHCP address does not break decryption.
* **Leader/follower**: only the leader writes blocks, and it pushes each block to the follower. Every 3 s each node checks its peer and downloads missing blocks. A valid chain is never replaced by a shorter one, and an invalid chain is never accepted.
* **Counting**: no plaintext tally is stored. Results are recomputed by decrypting every block with the node's own private key.

## Limitations

* **Plain HTTP between the two nodes.** Vote contents are always inside encrypted envelopes. However, requests are not authenticated with TLS or signatures. `/receive-block` and `/forward-vote` only check the sender's IP, which can be spoofed on a shared network. A production system would use TLS and sign blocks with the leader's private key.
* **Public keys are trusted on first use**: there is no certificate authority.
* **The duplicate check is only by name.** It does not prove identity or prevent impersonation.
* **Private keys are stored unencrypted** in `node_data_*`. Do not delete them: a new key cannot read old votes.
* **Single leader, no consensus.** If the leader is offline, voting stops by design.
* Flask's built-in development server is used.

## Run both nodes on ONE computer (for testing)

```powershell
python app.py --host 127.0.0.1 --port 5000 --peer 127.0.0.1 --peer-port 5001
```

```powershell
python app.py --host 127.0.0.1 --port 5001 --peer 127.0.0.1 --peer-port 5000
```

Each node uses its own `node_data_<port>` folder.
