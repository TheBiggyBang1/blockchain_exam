"""
=====================================================================
 Web3 DApp for student grades management  (Blockchain practical exam)
=====================================================================
Every actor runs the SAME file on its own port, with its own blockchain:

    python app.py --port 5000 --role teacher   --name "Eng. Teacher"
    python app.py --port 5001 --role student   --name "Your Full Name"
    python app.py --port 5002 --role student   --name "Sami"
    python app.py --port 5003 --role registrar --name "Registrar"
    python app.py --port 5004 --role dean      --name "Dean"

(or simply:  powershell -ExecutionPolicy Bypass -File start_nodes.ps1 -FullName "Your Full Name")

THE THREE PILLARS
  Confidentiality - each grade record holds two hybrid envelopes (AES-256-GCM
      data + AES key wrapped with RSA-OAEP for each authorised reader):
        info  = {student, course}         -> teacher, the student, registrar, dean
        grade = {student, course, grade}  -> teacher, the student, registrar
      The other student is in neither list: on its node the record is
      unreadable ciphertext. The dean can open "info" but not "grade".
  Integrity - every block is protected four ways: SHA-256 hash of its content,
      proof of work (hash must start with 0000), the link to the previous
      block's hash, and the TEACHER'S RSA DIGITAL SIGNATURE on each grade
      (so a grade cannot be forged or attributed to a false author).
      Invalid blocks are refused; a modified local chain is detected.
  Availability - 5 independent nodes, each with a full copy. If a node stops,
      the others keep working; when it restarts it downloads the up-to-date
      chain (consensus rule: adopt the LONGEST VALID chain).

Sections: 1. crypto  2. transactions & blocks (PoW)  3. blockchain storage
          4. node (directory of actors, sync, publishing, views)  5. Flask API  6. start-up
"""

import argparse
import base64
import hashlib
import json
import logging
import os
import re
import shutil
import threading
import time
import unicodedata
import urllib.error
import urllib.request
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

ROLES = ("teacher", "student", "registrar", "dean")
DIFFICULTY = 4                      # proof of work: the hash must start with "0000"
TARGET = "0" * DIFFICULTY
SYNC_INTERVAL_SECONDS = 3
# Multiplies every peer timeout: 1 on localhost, larger over the Internet (e.g. 3 on Render).
PEER_TIMEOUT_SCALE = float(os.environ.get("PEER_TIMEOUT_SCALE", "1"))
DEFAULT_PORTS = "5000,5001,5002,5003,5004"


def log(message):
    print(time.strftime("[%Y-%m-%d %H:%M:%S]"), message, flush=True)


def now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def canonical(obj):
    """Deterministic JSON bytes: same object -> same bytes on every node (needed for hashes and signatures)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def normalize(text):
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c))
    return " ".join(text.casefold().split())


# =====================================================================
# 1. CRYPTOGRAPHY
# =====================================================================
# Hybrid encryption (confidentiality): AES-256-GCM encrypts the data (fast,
# any size, detects modification); the random AES key is then encrypted with
# the RSA public key of EACH authorised reader (RSA-OAEP/SHA-256). Only a
# reader holding the matching RSA private key can recover the AES key.
# Digital signature (integrity + authenticity): the teacher signs each grade
# with its RSA private key (RSA-PSS/SHA-256); every node verifies it with the
# teacher's public key, so nobody else can publish or alter a grade.

OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


class EnvelopeError(Exception):
    pass


def b64e(data):
    return base64.b64encode(data).decode("ascii")


def b64d(text):
    return base64.b64decode(text.encode("ascii"), validate=True)


def public_key_to_pem(public_key):
    return public_key.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def generate_rsa_keypair(private_path):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with open(private_path, "wb") as f:
        f.write(private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return private_key


def load_private_key(path):
    with open(path, "rb") as f:
        return private_key_from_pem(f.read())


def private_key_from_pem(pem):
    if isinstance(pem, str):
        # Env vars may hold the PEM on one line with literal "\n" (hosting dashboards).
        pem = pem.strip().replace("\\n", "\n").encode("ascii")
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("not an RSA private key")
    return key


def load_public_key(pem):
    if isinstance(pem, str):
        pem = pem.encode("ascii")
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("expected an RSA public key of at least 2048 bits")
    return key


def node_id_for(public_key):
    """Node/actor ID = 'node_' + first 10 hex digits of SHA-256(public key)."""
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return "node_" + hashlib.sha256(der).hexdigest()[:10]


def create_envelope(message, recipients):
    """Encrypt `message` (bytes) for every {name: rsa_public_key} recipient."""
    aes_key = AESGCM.generate_key(bit_length=256)    # fresh key per envelope
    nonce = os.urandom(12)                            # fresh nonce per envelope
    donnees = AESGCM(aes_key).encrypt(nonce, message, None)
    cles = {name: b64e(pub.encrypt(aes_key, OAEP)) for name, pub in recipients.items()}
    return {"donnees": b64e(donnees), "nonce": b64e(nonce), "cles": cles}


def envelope_ok(env):
    return (isinstance(env, dict) and set(env) == {"donnees", "nonce", "cles"}
            and isinstance(env["donnees"], str) and isinstance(env["nonce"], str)
            and isinstance(env["cles"], dict) and env["cles"]
            and all(isinstance(k, str) and isinstance(v, str) for k, v in env["cles"].items()))


def open_envelope(env, recipient_id, private_key):
    if not envelope_ok(env):
        raise EnvelopeError("malformed envelope")
    if recipient_id not in env["cles"]:
        raise EnvelopeError("not an authorised reader")
    try:
        aes_key = private_key.decrypt(b64d(env["cles"][recipient_id]), OAEP)     # RSA step
        return AESGCM(aes_key).decrypt(b64d(env["nonce"]), b64d(env["donnees"]), None)  # AES step
    except InvalidTag:
        raise EnvelopeError("AES-GCM authentication failed (data modified)") from None
    except ValueError as e:
        raise EnvelopeError(f"cannot decrypt ({e})") from None


def sign(private_key, data):
    return b64e(private_key.sign(data, PSS, hashes.SHA256()))


def verify_signature(public_key, data, signature_b64):
    try:
        public_key.verify(b64d(signature_b64), data, PSS, hashes.SHA256())
        return True
    except (InvalidSignature, ValueError):
        return False


# =====================================================================
# 2. TRANSACTIONS AND BLOCKS (proof of work)
# =====================================================================
# A grade TRANSACTION:
#   type              "GRADE"
#   record_id         SHA-256("grade|student|course"): lets EVERY node enforce
#                     "one grade per student per course" without reading it
#   info              envelope {student, course}        (teacher, student, registrar, dean)
#   grade             envelope {student, course, grade} (teacher, student, registrar)
#   author_id/author_name/author_public_key   who published it (must be the teacher)
#   published_at      time of publication
#   signature         teacher's RSA-PSS signature over all the fields above
#
# A BLOCK: index, timestamp, transactions, previous_hash, nonce, hash.
#   hash = SHA-256(index|timestamp|previous_hash|SHA-256(transactions)|nonce)
#   Proof of work: increase the nonce until the hash starts with "0000"
#   (~65,000 attempts on average). Changing anything in a block changes its
#   hash, which then no longer starts with 0000 and no longer matches the
#   next block's previous_hash.

TX_FIELDS = {"type", "record_id", "info", "grade", "author_id", "author_name",
             "author_public_key", "published_at", "signature"}
BLOCK_FIELDS = {"index", "timestamp", "transactions", "previous_hash", "nonce", "hash"}
HEX64 = re.compile(r"[0-9a-f]{64}")


def record_id_for(student, course):
    return hashlib.sha256(("grade|" + normalize(student) + "|" + normalize(course)).encode("utf-8")).hexdigest()


def tx_problem(tx, teacher_id):
    """Why a transaction must be refused, or None if it is valid."""
    if not isinstance(tx, dict) or set(tx) != TX_FIELDS:
        return "a transaction must have exactly the fields " + ", ".join(sorted(TX_FIELDS))
    if tx["type"] != "GRADE":
        return "unknown transaction type"
    if not isinstance(tx["record_id"], str) or not HEX64.fullmatch(tx["record_id"]):
        return "record_id must be a SHA-256 hex digest"
    if not envelope_ok(tx["info"]) or not envelope_ok(tx["grade"]):
        return "the encrypted fields are malformed"
    if not all(isinstance(tx[k], str) for k in ("author_id", "author_name", "author_public_key",
                                                 "published_at", "signature")):
        return "author fields must be text"
    try:
        author_key = load_public_key(tx["author_public_key"])
    except Exception:
        return "the author's public key is invalid"
    if node_id_for(author_key) != tx["author_id"]:
        return "author_id does not match the author's public key (false author)"
    if teacher_id is None:
        return "the teacher's identity is not known yet"
    if tx["author_id"] != teacher_id:
        return f"published by {tx['author_name']} ({tx['author_id']}), who is not the teacher: refused"
    unsigned = {k: v for k, v in tx.items() if k != "signature"}
    if not verify_signature(author_key, canonical(unsigned), tx["signature"]):
        return "INVALID DIGITAL SIGNATURE: the grade was modified or forged after the teacher signed it"
    return None


def tx_digest(transactions):
    return hashlib.sha256(canonical(transactions)).hexdigest()


def calculate_hash(block):
    header = f'{block["index"]}|{block["timestamp"]}|{block["previous_hash"]}|{tx_digest(block["transactions"])}|'
    return hashlib.sha256((header + str(block["nonce"])).encode("utf-8")).hexdigest()


def mine_block(index, timestamp, transactions, previous_hash):
    """Proof of work: try nonce = 0, 1, 2, ... until the hash starts with TARGET."""
    header = f"{index}|{timestamp}|{previous_hash}|{tx_digest(transactions)}|"
    nonce = 0
    while True:
        digest = hashlib.sha256((header + str(nonce)).encode("utf-8")).hexdigest()
        if digest.startswith(TARGET):
            return {"index": index, "timestamp": timestamp, "transactions": transactions,
                    "previous_hash": previous_hash, "nonce": nonce, "hash": digest}
        nonce += 1


# Fixed content -> every node mines the identical genesis block.
GENESIS = mine_block(0, "2026-01-01T00:00:00+00:00", [], "0" * 64)


def validate_chain(chain, teacher_id):
    """Check every block (fields, hash, proof of work, signatures, uniqueness, links).
    Returns (is_valid, explanation)."""
    if not isinstance(chain, list) or not chain:
        return False, "the blockchain is empty or is not a list"
    if chain[0] != GENESIS:
        return False, "Block 0: the genesis block is not the expected genesis block"
    seen_records = set()
    for i in range(1, len(chain)):
        block, previous = chain[i], chain[i - 1]
        if not isinstance(block, dict) or set(block) != BLOCK_FIELDS:
            return False, f"Block {i}: a block must have exactly the fields " + ", ".join(sorted(BLOCK_FIELDS))
        if (type(block["index"]) is not int or type(block["nonce"]) is not int
                or not isinstance(block["timestamp"], str) or not isinstance(block["transactions"], list)
                or not block["transactions"] or not isinstance(block["previous_hash"], str)
                or not isinstance(block["hash"], str)):
            return False, f"Block {i}: a field has the wrong type"
        if block["index"] != i:
            return False, f"Block {i}: index says {block['index']}"
        if block["hash"] != calculate_hash(block):
            return False, f"Block {i}: stored hash does not match the recalculated SHA-256 hash (the block was modified)"
        if not block["hash"].startswith(TARGET):
            return False, f"Block {i}: invalid proof of work (the hash does not start with {TARGET})"
        for tx in block["transactions"]:
            problem = tx_problem(tx, teacher_id)
            if problem:
                return False, f"Block {i}: {problem}"
            if tx["record_id"] in seen_records:
                return False, f"Block {i}: this student already has a grade for this course (a grade cannot be replaced)"
            seen_records.add(tx["record_id"])
        if block["previous_hash"] != previous["hash"]:
            return False, f"Block {i}: previous_hash does not match the hash of block {i - 1} (broken link)"
    return True, f"valid chain of {len(chain)} blocks (proof of work difficulty {DIFFICULTY})"


# =====================================================================
# 3. BLOCKCHAIN STORAGE (one JSON file per node)
# =====================================================================
class Blockchain:
    def __init__(self, path, teacher_id_fn):
        self.path = path
        self.teacher_id_fn = teacher_id_fn
        self.lock = threading.RLock()
        self.chain = []
        self.valid, self.status = False, "not loaded"
        if not os.path.exists(path):
            self.chain = [GENESIS]
            self.save()
        self.reload_from_disk()

    def validate(self, chain):
        return validate_chain(chain, self.teacher_id_fn())

    def revalidate(self):
        with self.lock:
            self.valid, self.status = self.validate(self.chain)

    def get_chain(self):
        with self.lock:
            return list(self.chain)

    def tip(self):
        with self.lock:
            last = self.chain[-1] if self.chain else None
            return len(self.chain), (last.get("hash", "") if isinstance(last, dict) else "")

    def record_ids(self):
        with self.lock:
            return {tx.get("record_id") for b in self.chain[1:] if isinstance(b, dict)
                    for tx in b.get("transactions", []) if isinstance(tx, dict)}

    def add_block(self, block):
        """Validate a new block on top of our chain, then append and save. Returns (ok, message)."""
        with self.lock:
            if not self.valid:
                return False, "the local blockchain is invalid; repair it first"
            if not isinstance(block, dict) or type(block.get("index")) is not int:
                return False, "invalid block"
            n = len(self.chain)
            if block["index"] < n:
                if self.chain[block["index"]] == block:
                    return True, f"block {block['index']} already present"
                return False, f"conflicting block at index {block['index']}"
            if block["index"] > n:
                return False, f"missing blocks: expected index {n}, received {block['index']}"
            ok, message = self.validate(self.chain + [block])
            if not ok:
                return False, f"block refused: {message}"
            self.chain.append(block)
            self.save()
            return True, f"block {n} added"

    def adopt_if_better(self, remote):
        """Consensus rule: adopt the remote chain if it is VALID and LONGER than ours
        (or if ours is invalid). Returns (changed, message)."""
        ok, why = self.validate(remote)
        if not ok:
            return False, f"peer chain refused: {why}"
        with self.lock:
            if self.valid and len(remote) <= len(self.chain):
                return False, "our chain is already the longest valid chain"
            if not self.valid:
                self.backup_corrupted_file()
            reason = "local chain was invalid" if not self.valid else f"{len(remote) - len(self.chain)} new block(s)"
            self.chain = remote
            self.valid, self.status = self.validate(self.chain)
            self.save()
            return True, f"adopted the longest valid chain ({reason}); now {len(self.chain)} blocks"

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.chain, f, indent=2)
        os.replace(tmp, self.path)

    def reload_from_disk(self):
        """Re-read blockchain.json: a hand-made modification is detected at the next validation."""
        with self.lock:
            try:
                with open(self.path, encoding="utf-8") as f:
                    data = json.load(f)
            except (OSError, ValueError) as e:
                self.valid, self.status = False, f"blockchain file missing or unreadable ({e.__class__.__name__})"
                return self.valid, self.status
            self.chain = data if isinstance(data, list) else []
            self.valid, self.status = self.validate(self.chain)
            return self.valid, self.status

    def backup_corrupted_file(self):
        if os.path.exists(self.path):
            backup = self.path.replace(".json", time.strftime(".corrupted-%Y%m%d-%H%M%S.json"))
            shutil.copyfile(self.path, backup)
            log(f"Saved a copy of the invalid chain as {backup}")


# =====================================================================
# 4. NODE: identity, directory of actors, synchronisation, publishing, views
# =====================================================================
class PeerUnavailable(Exception):
    pass


class AppError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class Node:
    def __init__(self, host, port, role, name, peers, data_dir, public_url=None, private_key_pem=None):
        self.host, self.port, self.role, self.name = host, port, role, name
        self.url = public_url or f"http://{host}:{port}"
        self.peers = peers
        os.makedirs(data_dir, exist_ok=True)
        if private_key_pem:
            # Hosted deployment (e.g. Render): the disk is wiped on restart, so the
            # key comes from a secret env var and the node keeps the same identity.
            try:
                self.private_key = private_key_from_pem(private_key_pem)
            except (ValueError, TypeError) as e:
                raise SystemExit(f"ERROR: NODE_PRIVATE_KEY is not a valid RSA private key ({e}).")
            log("Identity: RSA private key loaded from the NODE_PRIVATE_KEY environment variable")
        else:
            key_path = os.path.join(data_dir, "private_key.pem")
            if not os.path.exists(key_path):
                log("First start: generating this actor's RSA-2048 key pair")
                generate_rsa_keypair(key_path)
            try:
                self.private_key = load_private_key(key_path)
            except (OSError, ValueError, TypeError) as e:
                raise SystemExit(f"ERROR: {key_path} is corrupted ({e}). Restore it or delete the data folder.")
        self.public_key = self.private_key.public_key()
        self.node_id = node_id_for(self.public_key)

        # Directory of actors: node_id -> {node_id, role, name, url, public_key}
        self.directory_path = os.path.join(data_dir, "directory.json")
        self.directory = {}
        self._dir_lock = threading.Lock()
        self._load_directory()
        self.merge_identity(self.identity())

        self.blockchain = Blockchain(os.path.join(data_dir, "blockchain.json"), lambda: self.teacher_id)
        self.peer_status = {url: {"url": url, "online": False} for url in peers}
        self._cache = {}

    # ---------------------------------------------------------- identity and directory
    def identity(self):
        return {"node_id": self.node_id, "role": self.role, "name": self.name, "url": self.url,
                "public_key": public_key_to_pem(self.public_key)}

    @property
    def teacher_id(self):
        for ident in self.directory.values():
            if ident["role"] == "teacher":
                return ident["node_id"]
        return None

    def actors(self, role):
        return [i for i in self.directory.values() if i["role"] == role]

    def public_key_of(self, node_id):
        return load_public_key(self.directory[node_id]["public_key"])

    def _load_directory(self):
        try:
            with open(self.directory_path, encoding="utf-8") as f:
                for ident in json.load(f):
                    self.merge_identity(ident, save=False)
        except (OSError, ValueError):
            pass

    def merge_identity(self, ident, save=True):
        """Add an actor's PUBLIC identity. The node_id must match the public key, and
        the first teacher seen is pinned (another 'teacher' key is ignored)."""
        try:
            if ident["role"] not in ROLES or not isinstance(ident["name"], str):
                return False
            key = load_public_key(ident["public_key"])
            if node_id_for(key) != ident["node_id"]:
                return False
        except (KeyError, TypeError, ValueError):
            return False
        with self._dir_lock:
            if ident["role"] == "teacher" and self.teacher_id not in (None, ident["node_id"]):
                return False
            old = self.directory.get(ident["node_id"])
            clean = {k: ident[k] for k in ("node_id", "role", "name", "url", "public_key")}
            if old == clean:
                return False
            self.directory[ident["node_id"]] = clean
            if save:
                with open(self.directory_path, "w", encoding="utf-8") as f:
                    json.dump(list(self.directory.values()), f, indent=2)
        if not old:
            log(f"Directory: learned the public key of {clean['role']} '{clean['name']}' ({clean['node_id']})")
        return True

    # ---------------------------------------------------------- peer HTTP
    def peer_request(self, url, method, path, payload=None, timeout=2):
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with NO_PROXY_OPENER.open(req, timeout=timeout * PEER_TIMEOUT_SCALE) as resp:
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
        except (urllib.error.URLError, OSError) as e:
            raise PeerUnavailable(str(e)) from None
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except ValueError:
            body = {}
        return status, body

    def network_tick(self):
        """Every few seconds: check every peer, exchange public identities (gossip),
        and adopt the longest valid chain if a peer has one."""
        teacher_before = self.teacher_id
        longer = []
        length, _ = self.blockchain.tip()
        for url in self.peers:
            try:
                status, st = self.peer_request(url, "GET", "/status", timeout=1.5)
                if status != 200:
                    raise PeerUnavailable(f"HTTP {status}")
                _, directory = self.peer_request(url, "GET", "/directory", timeout=1.5)
            except PeerUnavailable:
                if self.peer_status[url].get("online"):
                    log(f"Peer {url} ({self.peer_status[url].get('name')}) went OFFLINE")
                self.peer_status[url] = {"url": url, "online": False,
                                         "role": self.peer_status[url].get("role"),
                                         "name": self.peer_status[url].get("name")}
                continue
            if not self.peer_status[url].get("online"):
                log(f"Peer {url} ({st.get('name')}, {st.get('role')}) is ONLINE")
            self.peer_status[url] = {"url": url, "online": True, "role": st.get("role"), "name": st.get("name"),
                                     "chain_length": st.get("chain_length"), "chain_valid": st.get("chain_valid")}
            for ident in directory.get("actors", []):
                self.merge_identity(ident)
            if st.get("chain_valid") and isinstance(st.get("chain_length"), int) and st["chain_length"] > length:
                longer.append(url)
        if teacher_before is None and self.teacher_id is not None:
            self.blockchain.revalidate()
        if longer and self.blockchain.valid:
            self.sync_with_peers(longer)

    def sync_with_peers(self, urls=None, verbose=False):
        """Consensus: download the chains, keep the LONGEST VALID one. Returns (changed, message)."""
        best = None
        for url in urls or self.peers:
            try:
                status, body = self.peer_request(url, "GET", "/chain", timeout=4)
            except PeerUnavailable:
                continue
            chain = body.get("chain")
            if status == 200 and isinstance(chain, list) and (best is None or len(chain) > len(best)):
                if self.blockchain.validate(chain)[0]:
                    best = chain
        if best is None:
            return False, "no peer has a valid chain to offer (are the other nodes online?)"
        changed, message = self.blockchain.adopt_if_better(best)
        if changed or verbose:
            log(f"Sync: {message}")
        return changed, message

    def broadcast(self, block):
        reached = []
        for url in self.peers:
            try:
                status, _ = self.peer_request(url, "POST", "/receive-block", {"block": block}, timeout=3)
                if status == 200:
                    reached.append(url)
            except PeerUnavailable:
                pass
        return reached

    # ---------------------------------------------------------- publishing (teacher only)
    def publish_grade(self, student_id, course, grade):
        if self.role != "teacher":
            raise AppError("Only the teacher can publish grades.", 403)
        student = self.directory.get(student_id)
        if not student or student["role"] != "student":
            raise AppError("Unknown student: start that student's node so its public key is known.")
        course = " ".join(str(course or "").split())
        if not course or len(course) > 60:
            raise AppError("Enter a course name (max 60 characters).")
        try:
            value = float(grade)
        except (TypeError, ValueError):
            raise AppError("The grade must be a number.") from None
        if not 0 <= value <= 20:
            raise AppError("The grade must be between 0 and 20.")
        grade_text = f"{value:g}/20"
        registrars, deans = self.actors("registrar"), self.actors("dean")
        if not registrars or not deans:
            raise AppError("The registrar's and the dean's public keys are needed: start their nodes first.", 503)

        self.sync_with_peers()            # build on the latest chain (avoid forks)
        record_id = record_id_for(student["name"], course)
        with self.blockchain.lock:
            if not self.blockchain.valid:
                raise AppError("The teacher's blockchain is invalid; repair it first.", 409)
            if record_id in self.blockchain.record_ids():
                raise AppError(f"{student['name']} already has a grade in {course}: "
                               "a published grade cannot be replaced.", 409)
            me = {self.node_id: self.public_key}
            st = {student_id: self.public_key_of(student_id)}
            reg = {r["node_id"]: self.public_key_of(r["node_id"]) for r in registrars}
            dean = {d["node_id"]: self.public_key_of(d["node_id"]) for d in deans}
            info = create_envelope(canonical({"student": student["name"], "course": course}), {**me, **st, **reg, **dean})
            secret = create_envelope(canonical({"student": student["name"], "course": course, "grade": grade_text}),
                                     {**me, **st, **reg})
            tx = {"type": "GRADE", "record_id": record_id, "info": info, "grade": secret,
                  "author_id": self.node_id, "author_name": self.name,
                  "author_public_key": public_key_to_pem(self.public_key), "published_at": now_iso()}
            tx["signature"] = sign(self.private_key, canonical(tx))
            started = time.time()
            last = self.blockchain.chain[-1]
            block = mine_block(len(self.blockchain.chain), now_iso(), [tx], last["hash"])
            seconds = time.time() - started
            ok, message = self.blockchain.add_block(block)
            if not ok:
                raise AppError(f"Could not add the block: {message}", 500)
        log(f"Published {student['name']} / {course}: block {block['index']} mined "
            f"(nonce {block['nonce']}, {seconds:.2f} s)")
        reached = self.broadcast(block)
        return {"ok": True, "block_index": block["index"], "nonce": block["nonce"], "hash": block["hash"],
                "mining_seconds": round(seconds, 2), "broadcast_to": len(reached), "peers": len(self.peers),
                "message": f"Grade published in block #{block['index']} (proof of work: nonce {block['nonce']}, "
                           f"{seconds:.2f} s) and broadcast to {len(reached)}/{len(self.peers)} nodes."}

    # ---------------------------------------------------------- what THIS actor can see
    def _open(self, block_hash, which, env):
        key = (block_hash, which)
        if key not in self._cache:
            try:
                self._cache[key] = json.loads(open_envelope(env, self.node_id, self.private_key))
            except (EnvelopeError, ValueError):
                self._cache[key] = None
        return self._cache[key]

    def records(self):
        """Every grade record of the chain, as THIS node can read it. Access control is
        cryptographic: a field is shown only if this actor's private key opens it."""
        with self.blockchain.lock:
            if not self.blockchain.valid:
                return None
            chain = list(self.blockchain.chain)
        out = []
        for block in chain[1:]:
            for tx in block["transactions"]:
                info = self._open(block["hash"], "info", tx["info"])
                secret = self._open(block["hash"], "grade", tx["grade"])
                out.append({
                    "block": block["index"], "published_at": tx["published_at"], "author": tx["author_name"],
                    "signature_ok": True,   # the chain is valid, so every signature was verified
                    "student": info and info.get("student"), "course": info and info.get("course"),
                    "grade": secret and secret.get("grade"),
                    "info_cipher": tx["info"]["donnees"][:28] + "...", "grade_cipher": tx["grade"]["donnees"][:28] + "...",
                    "own": bool(secret) and self.role == "student",
                })
        return out


# =====================================================================
# 5. FLASK API
# =====================================================================
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2_000_000
node = None


def error(status, message):
    return jsonify({"ok": False, "error": message}), status


def json_body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


@app.errorhandler(HTTPException)
def http_error(e):
    return error(e.code, e.description)


@app.errorhandler(Exception)
def unexpected_error(e):
    log(f"Unexpected error: {e!r}")
    return error(500, f"Internal error: {e}")


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/identity")
def identity():
    return jsonify(node.identity())


@app.get("/directory")
def directory():
    return jsonify({"actors": list(node.directory.values())})


@app.get("/status")
def status():
    length, last_hash = node.blockchain.tip()
    return jsonify({
        "ok": True, "node_id": node.node_id, "role": node.role, "name": node.name, "url": node.url,
        "port": node.port, "chain_length": length, "last_hash": last_hash,
        "chain_valid": node.blockchain.valid, "chain_status": node.blockchain.status,
        "difficulty": DIFFICULTY, "teacher_known": node.teacher_id is not None,
        "students": [{"node_id": s["node_id"], "name": s["name"]} for s in node.actors("student")],
        "peers": list(node.peer_status.values()),
        "server_time": now_iso(),
    })


@app.get("/chain")
def chain():
    blocks = node.blockchain.get_chain()
    return jsonify({"length": len(blocks), "chain": blocks})


@app.get("/records")
def records():
    rows = node.records()
    if rows is None:
        return error(409, "The blockchain of this node is invalid: data cannot be trusted. Click 'Validate & repair'.")
    return jsonify({"ok": True, "role": node.role, "name": node.name, "records": rows})


@app.post("/publish")
def publish():
    data = json_body()
    try:
        return jsonify(node.publish_grade(data.get("student_id"), data.get("course"), data.get("grade")))
    except AppError as e:
        return error(e.status, str(e))


@app.post("/receive-block")
def receive_block():
    """A block broadcast by the teacher: fully validated (hash, PoW, signature, rule) before storing."""
    block = json_body().get("block")
    ok, message = node.blockchain.add_block(block)
    if not ok:
        if "missing blocks" in message or "conflicting" in message:
            threading.Thread(target=node.sync_with_peers, daemon=True).start()
        log(f"Refused a received block: {message}")
        return error(400, message)
    log(f"Received from the network: {message}")
    return jsonify({"ok": True, "message": message})


@app.get("/validate")
def validate():
    """Re-read blockchain.json and validate it; with ?repair=1 an invalid chain is
    replaced by the longest VALID chain found on the other nodes."""
    valid, message = node.blockchain.reload_from_disk()
    result = {"valid": valid, "message": message}
    if not valid and request.args.get("repair") == "1":
        log(f"Integrity check FAILED ({message}) - repairing from the other nodes")
        repaired, repair_message = node.sync_with_peers(verbose=True)
        result.update(problem=message, repaired=repaired, repair_message=repair_message,
                      valid=node.blockchain.valid, message=node.blockchain.status)
    result["length"] = node.blockchain.tip()[0]
    return jsonify(result)


@app.get("/sync")
def sync():
    changed, message = node.sync_with_peers(verbose=True)
    return jsonify({"ok": True, "changed": changed, "message": message, "length": node.blockchain.tip()[0]})


@app.post("/tamper")
def tamper():
    """INTEGRITY DEMO ONLY: overwrite one stored block of THIS node, like editing the file by hand."""
    data = json_body()
    index, block = data.get("index"), data.get("block")
    if type(index) is not int or not isinstance(block, dict):
        return error(400, "index (integer) and block (object) are required")
    with node.blockchain.lock:
        chain = node.blockchain.chain
        if not 0 <= index < len(chain):
            return error(404, f"No block #{index}")
        try:
            if data.get("remine"):            # attacker even redoes the proof of work
                mined = mine_block(block["index"], block["timestamp"], block["transactions"], block["previous_hash"])
                block["nonce"], block["hash"] = mined["nonce"], mined["hash"]
            elif data.get("recalculate_hash"):
                block["hash"] = calculate_hash(block)
        except (KeyError, TypeError):
            return error(400, "cannot recompute: the block is missing fields")
        chain[index] = block
        node.blockchain.save()
        valid, message = node.blockchain.validate(chain)
        node.blockchain.valid, node.blockchain.status = valid, message
    log(f"TAMPER DEMO: block {index} edited by hand -> {message}")
    return jsonify({"ok": True, "valid": valid, "message": message})


# =====================================================================
# 6. START-UP
# =====================================================================
def background_loop():
    while True:
        time.sleep(SYNC_INTERVAL_SECONDS)
        try:
            node.network_tick()
        except Exception as e:
            log(f"Background sync error: {e!r}")


def main():
    global node
    # Every option can also come from an environment variable, so the same
    # command ("python app.py") runs on a hosting service such as Render.
    env = os.environ.get
    parser = argparse.ArgumentParser(description="Grades DApp node")
    parser.add_argument("--port", type=int, default=int(env("PORT", 0)) or None,
                        help="listening port (env PORT)")
    parser.add_argument("--role", default=env("NODE_ROLE"), choices=ROLES, help="env NODE_ROLE")
    parser.add_argument("--name", default=env("NODE_NAME"), help="actor's full name, e.g. \"Sami\" (env NODE_NAME)")
    parser.add_argument("--host", default=env("HOST", "127.0.0.1"), help="0.0.0.0 to accept remote peers (env HOST)")
    parser.add_argument("--peers", default=env("PEERS", DEFAULT_PORTS),
                        help="comma list of peer ports, host:port or full URLs "
                             "(https://x.onrender.com); this node itself is skipped (env PEERS)")
    parser.add_argument("--public-url", default=env("PUBLIC_URL") or env("RENDER_EXTERNAL_URL"),
                        help="URL other nodes use to reach this one (env PUBLIC_URL; set by Render automatically)")
    parser.add_argument("--data-dir", default=env("DATA_DIR"))
    args = parser.parse_args()
    for option, variable in (("port", "PORT"), ("role", "NODE_ROLE"), ("name", "NODE_NAME")):
        if not getattr(args, option):
            parser.error(f"--{option} is required (or set the {variable} environment variable)")
    if args.role not in ROLES:
        parser.error(f"role must be one of {', '.join(ROLES)}")
    public_url = (args.public_url or "").rstrip("/") or None

    peers = []
    for item in args.peers.split(","):
        item = item.strip().rstrip("/")
        if not item:
            continue
        if item.startswith(("http://", "https://")):
            url = item
        else:
            host, _, port = item.rpartition(":")
            url = f"http://{host or args.host}:{int(port)}"
        if url not in (public_url, f"http://{args.host}:{args.port}") and url not in peers:
            peers.append(url)
    data_dir = args.data_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), f"grades_data_{args.port}")

    node = Node(args.host, args.port, args.role, args.name, peers, data_dir,
                public_url=public_url, private_key_pem=env("NODE_PRIVATE_KEY"))
    print("=" * 70)
    print(f" {args.role.upper()}: {args.name}   ({node.node_id})")
    print(f" Web interface : {node.url}")
    print(f" Peers         : {', '.join(peers)}")
    print(f" Blockchain    : {node.blockchain.status}")
    print("=" * 70, flush=True)
    node.network_tick()                       # learn identities, catch up with the longest chain
    threading.Thread(target=background_loop, daemon=True).start()
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    app.run(host=args.host, port=args.port, threaded=True)


if __name__ == "__main__":
    main()
