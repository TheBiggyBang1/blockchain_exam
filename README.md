# Web3 DApp for student grades management

A decentralized grades application. 5 nodes run on 5 ports of the same machine; each hosts one actor and keeps its own blockchain. The teacher publishes grades as signed transactions, each mined into a block with **proof of work (difficulty 4)** and broadcast to every node. Each actor consults, from their own node, only what they are allowed to see.

| Port | Actor | Can write? | Can consult |
|---|---|---|---|
| 5000 | Teacher | yes: publishes grades | all the grades they published |
| 5001 | Student (**your full name**) | no | only their own grades |
| 5002 | Student "Sami" | no | only their own grades |
| 5003 | Registrar | no | all the grades |
| 5004 | Dean | no | the list (student, course), not the values |

## Run (~1 min)

```powershell
python -m pip install flask cryptography
```

```powershell
powershell -ExecutionPolicy Bypass -File start_nodes.ps1 -FullName "Your Full Name"
```

This opens 5 node windows and 5 browser tabs (`http://127.0.0.1:5000` … `:5004`). To start one node by hand:

```powershell
python app.py --port 5001 --role student --name "Your Full Name"
```

Data per node: `grades_data_<port>/` (private key, directory of public keys, `blockchain.json`). Delete these folders to reset.

## How the requirements are met

**Decentralized:** 5 nodes, 5 separate blockchains, the same code. Nodes discover each other's public identities (role, name, RSA public key) and gossip them.

**Proof of work:** a block's hash is `SHA-256(index|timestamp|previous_hash|SHA-256(transactions)|nonce)`. The nonce is increased until the hash starts with `0000`.

**Consensus:** every 3 s, each node asks its peers for their chain length and adopts the **longest valid chain**. A chain is valid only if every hash, proof of work, signature and link checks out.

**Business rule:** each grade carries `record_id = SHA-256(student|course)`. A second grade for the same student and course is refused by the teacher's node, and by every node during validation.

### Confidentiality: hybrid encryption (AES-256-GCM + RSA-OAEP)
Each grade transaction holds two envelopes. The data is encrypted with a fresh AES key, and that key is encrypted with the RSA public key of each authorised reader:

| Envelope | Content | Authorised readers |
|---|---|---|
| `info` | student, course | teacher, the student, registrar, dean |
| `grade` | student, course, grade | teacher, the student, registrar |

Access control is cryptographic. The other student holds no key for either envelope, so they see only ciphertext. The dean can open `info` but not `grade`.

### Integrity: four protections, checked on every node
1. **SHA-256 hash** of each block: any change no longer matches the stored hash.
2. **Proof of work**: a recalculated hash no longer starts with `0000`.
3. **Teacher's RSA-PSS digital signature** on each grade: even if the proof of work is redone, a modified or forged grade, or a grade attributed to a false author, fails verification. Only the teacher's key (pinned in the directory) is accepted.
4. **Chain links** (`previous_hash`): changing a block breaks the link to the next block.

Received blocks failing any check are **refused**. A locally modified chain is **detected** (red INVALID), and its data is no longer used.

### Availability
Each node holds a full copy. A stopped node does not stop the others: the teacher still publishes and broadcasts to the nodes that are online. A restarted node downloads the up-to-date chain from its peers (longest valid chain).

## Screenshots to take (the page clock shows the date and time, top right)

**Confidentiality**
1. Teacher tab (5000): publish **Sami / Blockchain / 14**.
2. Registrar tab (5003), table *Records stored on this node*: `Sami | Blockchain | 14/20`.
3. Your student tab (5001): the same record shows `🔒 unreadable` + ciphertext.
4. Dean tab (5004): `Sami | Blockchain | 🔒 unreadable` (no value).

**Integrity**
1. On any node, click **Edit** on a block, change one character of `grade` → `donnees`, then **Save modified block**. The card turns red: *stored hash does not match…*
2. Optional: tick *also recalculate the block hash* (detected as *invalid proof of work*), or *also redo the proof of work* (detected as *INVALID DIGITAL SIGNATURE*).
3. Click **Validate & repair**. The node adopts the longest valid chain from its peers.

**Availability**
1. Close the Dean window (node 5004). The *Network* table on the other tabs shows `5004 offline`.
2. Teacher publishes a new grade: "broadcast to 3/4 nodes", and the other nodes show it.
3. Restart the dean: `python app.py --port 5004 --role dean --name "Dean"`. Its window prints *adopted the longest valid chain (1 new block(s))*, and its tab shows the new record.

## Deploy on Render (5 web services)
`render.yaml` is a Render Blueprint that creates the 5 nodes as 5 independent web services. They reach each other through their public `https://….onrender.com` URLs.

1. Generate one private key per node (kept locally in `render_keys/`, which is git-ignored):
   ```
   python make_keys.py
   ```
2. Push the repository to GitHub, then in Render: **New → Blueprint** → pick the repository.
3. Render asks for `NODE_PRIVATE_KEY` for each service: paste the content of `render_keys/<service>.txt` (or the `.pem`).
4. Open `https://handous-grades-teacher.onrender.com` and publish a grade. The other 4 URLs show it.

If Render gives a service another URL (name already taken), edit `PEERS` in the environment group **handous-grades-shared**.

Every option can also be set with an environment variable, which is how Render configures the nodes:

| Variable | Meaning |
|---|---|
| `PORT` | listening port (set by Render) |
| `NODE_ROLE`, `NODE_NAME` | role and actor name |
| `HOST` | `0.0.0.0` to accept connections from other machines |
| `PEERS` | comma list of peer URLs; the node skips its own |
| `PUBLIC_URL` | URL the other nodes use for this one (Render sets `RENDER_EXTERNAL_URL`, used automatically) |
| `NODE_PRIVATE_KEY` | the node's RSA private key (PEM, real newlines or `\n`) |
| `PEER_TIMEOUT_SCALE` | multiplies peer timeouts (`3` over the Internet) |

**Why the key is an env var:** Render's free disk is wiped at every restart. With the key in a secret, a restarted node keeps its identity, and its blockchain is downloaded again from its peers (the availability mechanism). Without it, a restarted teacher would get a new key, and the other nodes would refuse it, because the first teacher key a node sees is pinned.

**Limits of the free plan:** the nodes ping each other every 3 s, so they never sleep. 5 always-on services use the 750 free hours a month in about 6 days. If all 5 restart at the same time (for example after a redeploy), the chain is lost, because no peer still holds it. A paid plan with a persistent disk (`DATA_DIR`) avoids that. There is no login: anyone with the teacher URL can publish.

## API
| Method | Path | Purpose |
|---|---|---|
| GET | `/status` | actor, chain length/validity, peers online/offline |
| GET | `/identity`, `/directory` | public identities (gossip) |
| GET | `/chain` | raw blockchain |
| GET | `/records` | records as this actor can decrypt them |
| POST | `/publish` | teacher only: `{student_id, course, grade}` |
| POST | `/receive-block` | block broadcast (fully validated) |
| GET | `/validate` (`?repair=1`) | re-read the file, validate, repair from peers |
| GET | `/sync` | adopt the longest valid chain now |
| POST | `/tamper` | integrity demo: overwrite a stored block |

Educational prototype: nodes talk over local HTTP, and private keys are stored unencrypted in `grades_data_<port>/`.
