"""
=====================================================================
 Blockchain Voting - an educational two-node prototype
=====================================================================
The SAME file runs on both computers. Only the command-line IPs change:

    Computer A:  python app.py --host 192.168.1.10 --peer 192.168.1.11
    Computer B:  python app.py --host 192.168.1.11 --peer 192.168.1.10

File layout:
  1. Hybrid encryption (AES-256-GCM + RSA-OAEP): the "digital envelope"
  2. Blockchain: blocks linked by SHA-256 hashes
  3. Node: keys, peer networking, voting, duplicate check, counting
  4. Flask API
  5. Start-up

THIS IS A TEACHING PROTOTYPE, NOT A REAL ELECTION SYSTEM.
Known limitations (also listed in README.md):
  * The two nodes talk over plain HTTP. Votes travel inside encrypted
    envelopes, but the HTTP requests themselves are not authenticated (no TLS).
  * "Same first + last name" is not a real voter identity check.
  * Private keys are stored unencrypted in the node's data folder.
"""

import argparse
import base64
import hashlib
import ipaddress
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

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

# The candidates. Both nodes run the same code, so both have the same list.
# The browser receives it through /health, so the form always matches.
CANDIDATES = ["Candidate A", "Candidate B", "Candidate C"]

SYNC_INTERVAL_SECONDS = 3


def log(message):
    print(time.strftime("[%H:%M:%S]"), message, flush=True)


# =====================================================================
# 1. HYBRID ENCRYPTION - the digital envelope
# =====================================================================
# Goal: a vote that BOTH nodes, and nobody else, can read.
#
#  * AES (symmetric) is fast and encrypts data of any size, but sender and
#    receiver must share the same secret key. How do we deliver that key?
#  * RSA (asymmetric) solves key delivery: anyone can encrypt with a PUBLIC
#    key, only the owner of the matching PRIVATE key can decrypt. But RSA is
#    slow and can only encrypt ~190 bytes (RSA-2048 with OAEP/SHA-256).
#
# Hybrid encryption uses each algorithm for what it does best:
#   1. Generate a fresh random 256-bit AES key and a fresh 96-bit nonce.
#   2. Encrypt the vote with AES-256-GCM                       -> "donnees"
#      (GCM adds an authentication tag: any modification of the ciphertext
#      makes decryption fail, so tampering is detected).
#   3. Encrypt ("wrap") the small AES key once per recipient with that
#      recipient's RSA public key (RSA-OAEP + SHA-256)          -> "cles"
#   4. The envelope is {"donnees", "nonce", "cles"}.
# To open it, a recipient unwraps the AES key with its RSA PRIVATE key, then
# decrypts "donnees" with AES. This is the same idea as the Ali / Scolarite
# exercise, with the two nodes as the two authorised recipients.

OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(), label=None)


class EnvelopeError(Exception):
    """The envelope is malformed, not addressed to us, or was tampered with."""


def b64e(data):
    return base64.b64encode(data).decode("ascii")


def b64d(text):
    return base64.b64decode(text.encode("ascii"), validate=True)


def public_key_to_pem(public_key):
    return public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def generate_rsa_keypair(private_path, public_path):
    """Create an RSA-2048 key pair and save both halves as PEM files.
    The private key never leaves this computer; only the public key is shared."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with open(private_path, "wb") as f:
        f.write(private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
    with open(public_path, "w", encoding="ascii") as f:
        f.write(public_key_to_pem(private_key.public_key()))
    return private_key


def load_private_key(path):
    """Read this node's RSA private key from its PEM file."""
    with open(path, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("not an RSA private key")
    return key


def load_public_key(pem):
    """Parse an RSA public key from PEM text (e.g. the peer's key received over Wi-Fi)."""
    if isinstance(pem, str):
        pem = pem.encode("ascii")
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("expected an RSA public key of at least 2048 bits")
    return key


def node_id_for(public_key):
    """A node's name is 'node_' + the first 8 hex digits of SHA-256(public key).
    It comes from the key itself, so both computers compute the same name, and
    it does not change if the Wi-Fi gives the computer another IP address."""
    der = public_key.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
    return "node_" + hashlib.sha256(der).hexdigest()[:8]


def create_envelope(message, recipients):
    """Encrypt `message` so that every recipient in {name: rsa_public_key} can read it."""
    if isinstance(message, str):
        message = message.encode("utf-8")
    aes_key = AESGCM.generate_key(bit_length=256)   # fresh key for EVERY envelope
    nonce = os.urandom(12)                           # fresh nonce: never reused with a key
    donnees = AESGCM(aes_key).encrypt(nonce, message, None)
    cles = {name: b64e(public_key.encrypt(aes_key, OAEP))
            for name, public_key in recipients.items()}
    return {"donnees": b64e(donnees), "nonce": b64e(nonce), "cles": cles}


def envelope_is_well_formed(envelope):
    return (isinstance(envelope, dict)
            and set(envelope) == {"donnees", "nonce", "cles"}
            and isinstance(envelope["donnees"], str) and 0 < len(envelope["donnees"]) <= 20000
            and isinstance(envelope["nonce"], str) and 0 < len(envelope["nonce"]) <= 100
            and isinstance(envelope["cles"], dict) and 0 < len(envelope["cles"]) <= 10
            and all(isinstance(name, str) and isinstance(key, str) and 0 < len(key) <= 2000
                    for name, key in envelope["cles"].items()))


def open_envelope(envelope, recipient_name, private_key):
    """Return the plaintext bytes, or raise EnvelopeError."""
    if not envelope_is_well_formed(envelope):
        raise EnvelopeError("malformed envelope")
    if recipient_name not in envelope["cles"]:
        raise EnvelopeError(f"envelope has no key for {recipient_name}")
    try:
        # Step 1 (RSA): unwrap the AES key with OUR private key.
        aes_key = private_key.decrypt(b64d(envelope["cles"][recipient_name]), OAEP)
        # Step 2 (AES): decrypt and authenticate the data.
        return AESGCM(aes_key).decrypt(b64d(envelope["nonce"]), b64d(envelope["donnees"]), None)
    except InvalidTag:
        raise EnvelopeError("AES-GCM authentication failed: the encrypted data was modified") from None
    except ValueError as e:
        raise EnvelopeError(f"cannot decrypt ({e})") from None


# =====================================================================
# 2. BLOCKCHAIN
# =====================================================================
# A BLOCK is one record of the ledger. Here each block holds ONE encrypted vote:
#   index           position in the chain (0 = genesis block)
#   timestamp       when the leader created it (UTC, ISO-8601 text)
#   encrypted_vote  the hybrid envelope (never a plaintext name or candidate)
#   previous_hash   the hash of the block just before it
#   hash            SHA-256 of the four fields above
#
# HOW BLOCKS ARE LINKED: each block stores the hash of its predecessor, and
# its own hash covers that value. Change one character of block 3 and its
# recalculated hash no longer matches the stored one; "fix" the stored hash
# and block 4's previous_hash no longer matches. validate_chain() finds both.
#
# There is no mining / Proof-of-Work: only the leader writes blocks, so two
# writers never compete and there is nothing to settle.

BLOCK_FIELDS = {"index", "timestamp", "encrypted_vote", "previous_hash", "hash"}
HEX64 = re.compile(r"[0-9a-f]{64}")
GENESIS_TIMESTAMP = "2026-01-01T00:00:00+00:00"


def block_problem(block):
    """Return a description of what is wrong with a block's structure, or None."""
    if not isinstance(block, dict) or set(block) != BLOCK_FIELDS:
        return "a block must have exactly the fields " + ", ".join(sorted(BLOCK_FIELDS))
    if type(block["index"]) is not int or block["index"] < 1:
        return "index must be a positive integer"
    if not isinstance(block["timestamp"], str):
        return "timestamp must be text"
    for field in ("previous_hash", "hash"):
        if not isinstance(block[field], str) or not HEX64.fullmatch(block[field]):
            return f"{field} must be 64 hexadecimal characters"
    if not envelope_is_well_formed(block["encrypted_vote"]):
        return "encrypted_vote is not a valid hybrid envelope"
    return None


class Blockchain:
    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()   # one writer at a time (votes, sync, reload)
        self.chain = []
        self.valid, self.status = False, "not loaded"
        if not os.path.exists(path):
            self.chain = [self.create_genesis_block()]
            self.save()
        self.reload_from_disk()

    @staticmethod
    def calculate_hash(block):
        # Deterministic JSON: sorted keys, no spaces. Both computers produce the
        # exact same bytes for the same block, so they compute the same hash.
        content = {k: block[k] for k in ("index", "timestamp", "encrypted_vote", "previous_hash")}
        serialized = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    @staticmethod
    def make_block(index, timestamp, encrypted_vote, previous_hash):
        block = {"index": index, "timestamp": timestamp,
                 "encrypted_vote": encrypted_vote, "previous_hash": previous_hash}
        block["hash"] = Blockchain.calculate_hash(block)
        return block

    @staticmethod
    def create_genesis_block():
        # Fixed content -> both computers create the identical first block.
        return Blockchain.make_block(0, GENESIS_TIMESTAMP, "GENESIS", "0" * 64)

    @staticmethod
    def validate_chain(chain):
        """Check every block and every link. Returns (is_valid, explanation)."""
        if not isinstance(chain, list) or not chain:
            return False, "the blockchain is empty or is not a list"
        if chain[0] != Blockchain.create_genesis_block():
            return False, "Block 0: the genesis block is not the expected genesis block"
        for i in range(1, len(chain)):
            block, previous = chain[i], chain[i - 1]
            problem = block_problem(block)
            if problem:
                return False, f"Block {i}: {problem}"
            if block["index"] != i:
                return False, f"Block {i}: index says {block['index']}"
            if block["hash"] != Blockchain.calculate_hash(block):
                return False, (f"Block {i}: stored hash does not match the recalculated "
                               "SHA-256 hash (the block content was modified)")
            if block["previous_hash"] != previous["hash"]:
                return False, f"Block {i}: previous_hash does not match the hash of block {i - 1} (broken link)"
        return True, f"valid chain of {len(chain)} blocks"

    def get_chain(self):
        with self.lock:
            return list(self.chain)

    def tip(self):
        """(length, hash of the last block) - a cheap way to compare two chains."""
        with self.lock:
            chain = self.chain
            last = chain[-1] if chain else None
            return len(chain), (last.get("hash", "") if isinstance(last, dict) else "")

    def new_block(self, encrypted_vote):
        """Build (but do not add) the next block. Call while holding self.lock."""
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        return self.make_block(len(self.chain), timestamp, encrypted_vote, self.chain[-1]["hash"])

    def add_block(self, block):
        """Validate one new block against our chain, append it and save. Returns (ok, message)."""
        with self.lock:
            if not self.valid:
                return False, "the local blockchain is invalid; repair it with /sync first"
            problem = block_problem(block)
            if problem:
                return False, f"invalid block: {problem}"
            expected = len(self.chain)
            if block["index"] < expected:
                if self.chain[block["index"]] == block:
                    return True, f"block {block['index']} already present"
                return False, f"conflicting block at index {block['index']}"
            if block["index"] > expected:
                return False, f"missing blocks: expected index {expected}, received {block['index']}"
            if block["previous_hash"] != self.chain[-1]["hash"]:
                return False, "invalid block: previous_hash does not match our last block"
            if block["hash"] != self.calculate_hash(block):
                return False, "invalid block: hash does not match its content"
            self.chain.append(block)
            self.save()
            return True, f"block {expected} added"

    def synchronize_chain(self, remote_chain, authoritative):
        """Consider replacing our chain with a peer's chain.
        authoritative=True means the peer is the leader, whose valid chain wins.
        Returns (ok, changed, message)."""
        remote_valid, why = self.validate_chain(remote_chain)
        if not remote_valid:
            return False, False, f"rejected the peer's chain because it is invalid: {why}"
        with self.lock:
            local = self.chain
            if self.valid and remote_chain == local:
                return True, False, "already synchronized"
            if not self.valid:
                reason = "the local chain was invalid"
                self.backup_corrupted_file()
            elif len(remote_chain) > len(local) and remote_chain[:len(local)] == local:
                reason = f"downloaded {len(remote_chain) - len(local)} missing block(s)"
            elif authoritative and len(remote_chain) >= len(local):
                reason = "the leader's chain is authoritative"
            else:
                # Never let a SHORTER chain erase blocks we hold (e.g. a leader
                # that lost its file). The leader recovers from us instead.
                return False, False, "kept the local chain: the peer's chain is shorter or conflicts with it"
            self.chain = remote_chain
            self.valid, self.status = self.validate_chain(self.chain)
            self.save()
            return True, True, f"chain replaced ({reason}); now {len(self.chain)} blocks"

    # ---- persistence: the JSON file on disk IS the local copy of the ledger
    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.chain, f, indent=2)   # indented so students can read/edit it
        os.replace(tmp, self.path)               # atomic: never a half-written file

    def reload_from_disk(self):
        """Re-read blockchain.json and validate it. If someone edits the file by hand,
        the next validation (every few seconds from the web page) detects it."""
        with self.lock:
            try:
                with open(self.path, encoding="utf-8") as f:
                    data = json.load(f)
            except (OSError, ValueError) as e:
                self.valid, self.status = False, f"blockchain file missing or unreadable ({e.__class__.__name__})"
                return self.valid, self.status
            self.chain = data if isinstance(data, list) else []
            self.valid, self.status = self.validate_chain(self.chain)
            return self.valid, self.status

    def backup_corrupted_file(self):
        if os.path.exists(self.path):
            backup = self.path.replace(".json", time.strftime(".corrupted-%Y%m%d-%H%M%S.json"))
            shutil.copyfile(self.path, backup)
            log(f"Saved a copy of the invalid chain as {backup}")


# =====================================================================
# 3. NODE: keys, peer networking, voting, counting
# =====================================================================
# HOW THE TWO NODES SYNCHRONIZE
#  * Leader = the node with the lowest (IP, port). Both computers compare the
#    same two values, so they always agree without any election protocol.
#  * Only the leader adds blocks. A follower forwards votes to the leader.
#  * After adding a block the leader pushes it to the follower (/receive-block).
#  * Every few seconds each node asks its peer for /health. If the chains
#    differ, the follower downloads the leader's chain (/chain), validates
#    every block and adopts it. This recovers blocks missed while offline.
#  * If the leader is offline, votes are REJECTED instead of letting the
#    follower write blocks; this avoids two conflicting chains.

class PeerUnavailable(Exception):
    pass


class VoteError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


# Ignore any system proxy: the peer is on the local network.
NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def normalize_name(text):
    """'  Ali   BEN SALAH ' -> 'ali ben salah' (also removes accents: 'é' -> 'e')."""
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c))
    return " ".join(text.casefold().split())


def parse_vote(plaintext):
    """Decrypted bytes -> clean vote dict, or raise VoteError."""
    try:
        data = json.loads(plaintext.decode("utf-8"))
    except ValueError:
        raise VoteError("the decrypted vote is not valid JSON") from None
    if not isinstance(data, dict):
        raise VoteError("the vote must be a JSON object")
    first, last, candidate = data.get("first_name"), data.get("last_name"), data.get("candidate")
    if not isinstance(first, str) or not isinstance(last, str) or not first.strip() or not last.strip():
        raise VoteError("first name and last name are required")
    if len(first) > 60 or len(last) > 60:
        raise VoteError("names are limited to 60 characters")
    if candidate not in CANDIDATES:
        raise VoteError(f"invalid candidate: {candidate!r}")
    return {"first_name": " ".join(first.split()), "last_name": " ".join(last.split()),
            "candidate": candidate}


def voter_key(vote):
    return normalize_name(vote["first_name"]) + "|" + normalize_name(vote["last_name"])


class Node:
    def __init__(self, host, port, peer, peer_port, data_dir):
        try:
            me, other = (ipaddress.ip_address(host), port), (ipaddress.ip_address(peer), peer_port)
            self.is_leader = me < other
        except (ValueError, TypeError):
            raise SystemExit("ERROR: --host and --peer must be IP addresses of the same kind, e.g. 192.168.1.10")
        if me == other:
            raise SystemExit("ERROR: this node and its peer must have a different IP (or port)")
        self.host, self.port, self.peer, self.peer_port = host, port, peer, peer_port
        self.role = "leader" if self.is_leader else "follower"
        os.makedirs(data_dir, exist_ok=True)
        self.data_dir = data_dir
        self._load_or_create_keys()
        self.blockchain = Blockchain(os.path.join(data_dir, "blockchain.json"))
        self.peer_online, self.peer_info, self.peer_last_seen = False, {}, None
        self.config_warning = None
        self._decrypted = {}   # cache: block hash -> decrypted vote (or None)

    # ---------------------------------------------------------- keys
    def _load_or_create_keys(self):
        private_path = os.path.join(self.data_dir, "private_key.pem")
        public_path = os.path.join(self.data_dir, "public_key.pem")
        self.peer_key_path = os.path.join(self.data_dir, "peer_public_key.pem")
        if not os.path.exists(private_path):
            log("First start: generating this node's RSA-2048 key pair")
            generate_rsa_keypair(private_path, public_path)
        try:
            self.private_key = load_private_key(private_path)
        except (OSError, ValueError, TypeError) as e:
            raise SystemExit(
                f"ERROR: the private key file {private_path} is corrupted ({e}).\n"
                "Restore it from a backup. If you delete it, a NEW key is generated and this\n"
                "node can no longer decrypt the votes already stored on the blockchain.")
        self.public_key = self.private_key.public_key()
        with open(public_path, "w", encoding="ascii") as f:   # always re-derived from the private key
            f.write(public_key_to_pem(self.public_key))
        self.node_id = node_id_for(self.public_key)
        self.peer_public_key, self.peer_node_id = None, None
        if os.path.exists(self.peer_key_path):
            try:
                with open(self.peer_key_path, encoding="ascii") as f:
                    self._set_peer_key(load_public_key(f.read()), save=False)
            except Exception as e:
                log(f"Ignoring the damaged {self.peer_key_path} ({e}); the key will be fetched again")

    def _set_peer_key(self, key, save=True):
        if node_id_for(key) == self.node_id:
            raise ValueError("the peer sent OUR OWN public key - check --peer")
        self.peer_public_key, self.peer_node_id = key, node_id_for(key)
        if save:
            with open(self.peer_key_path, "w", encoding="ascii") as f:
                f.write(public_key_to_pem(key))

    def fetch_peer_public_key(self):
        """Public-key exchange: ask the peer for its PUBLIC key (private keys never travel)."""
        status, body = self.peer_request("GET", "/public-key")
        try:
            if status != 200:
                raise ValueError(f"HTTP {status}")
            key = load_public_key(body.get("public_key", ""))
            new_id = node_id_for(key)
            if self.peer_node_id and new_id != self.peer_node_id:
                log(f"WARNING: the peer's public key changed ({self.peer_node_id} -> {new_id})")
            if new_id != self.peer_node_id:
                log(f"Key exchange: stored the public key of peer {new_id}")
            self._set_peer_key(key)
        except Exception as e:
            raise PeerUnavailable(f"the peer did not provide a usable public key ({e})") from None

    # ---------------------------------------------------------- peer HTTP
    def peer_request(self, method, path, payload=None, timeout=3):
        """Send a JSON request to the peer. Returns (status, dict) or raises PeerUnavailable."""
        host = f"[{self.peer}]" if ":" in self.peer else self.peer
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(f"http://{host}:{self.peer_port}{path}", data=data,
                                     method=method, headers={"Content-Type": "application/json"})
        try:
            with NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as e:     # the peer answered, with an error code
            status, raw = e.code, e.read()
        except (urllib.error.URLError, OSError) as e:
            raise PeerUnavailable(f"peer {self.peer}:{self.peer_port} is unreachable ({e})") from None
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except ValueError:
            body = {}
        return status, (body if isinstance(body, dict) else {})

    def network_tick(self):
        """Runs at start-up and then every few seconds: check the peer, exchange
        public keys, and catch up on missing blocks."""
        try:
            status, info = self.peer_request("GET", "/health", timeout=2)
            if status != 200:
                raise PeerUnavailable(f"HTTP {status}")
        except PeerUnavailable:
            if self.peer_online:
                log("Peer went OFFLINE")
            self.peer_online = False
            return
        if not self.peer_online:
            log(f"Peer {info.get('node_id')} ({info.get('role')}) is ONLINE")
        self.peer_online, self.peer_info, self.peer_last_seen = True, info, time.time()
        self.config_warning = self._check_peer_config(info)

        if info.get("node_id") != self.peer_node_id:
            try:
                self.fetch_peer_public_key()
            except PeerUnavailable as e:
                log(f"Key exchange failed: {e}")

        # Only auto-sync when OUR chain is valid. An invalid (tampered) local chain
        # stays visible on the page until someone clicks "Repair from peer".
        length, last_hash = self.blockchain.tip()
        peer_length = info.get("chain_length")
        if (self.blockchain.valid and info.get("chain_valid") and isinstance(peer_length, int)
                and (peer_length, info.get("last_hash")) != (length, last_hash)):
            if not self.is_leader or peer_length > length:
                self.sync_from_peer()

    def _check_peer_config(self, info):
        reported = (info.get("host"), info.get("port"), info.get("peer"), info.get("peer_port"))
        if reported == (self.peer, self.peer_port, self.host, self.port):
            return None
        return (f"Configuration mismatch: the peer runs with --host {reported[0]} --port {reported[1]} "
                f"--peer {reported[2]} --peer-port {reported[3]}, but it should run with --host {self.peer} "
                f"--port {self.peer_port} --peer {self.host} --peer-port {self.port}.")

    def sync_from_peer(self, verbose=False):
        """synchronize_chain() with the peer's chain. Returns (ok, message)."""
        try:
            status, body = self.peer_request("GET", "/chain", timeout=5)
        except PeerUnavailable as e:
            return False, str(e)
        if status != 200 or not isinstance(body.get("chain"), list):
            return False, "the peer did not return a blockchain"
        ok, changed, message = self.blockchain.synchronize_chain(body["chain"], authoritative=not self.is_leader)
        if changed or verbose:
            log(f"Sync with peer: {message}")
        return ok, message

    def broadcast_block(self, block):
        """Leader -> follower: push the new block. False if the follower is offline
        (it will download the block later during its periodic sync)."""
        try:
            status, body = self.peer_request("POST", "/receive-block", {"block": block}, timeout=3)
        except PeerUnavailable:
            return False
        if status != 200:
            log(f"Follower refused block {block['index']}: {body.get('error')}")
        return status == 200

    # ---------------------------------------------------------- voting
    def decrypt_vote(self, block):
        """Open one block's envelope with THIS node's private key. Cached by block
        hash: the hash covers the ciphertext, so the cache can never be stale."""
        block_hash = block.get("hash") if isinstance(block, dict) else None
        if not isinstance(block_hash, str):
            block_hash = None
        if block_hash in self._decrypted:
            return self._decrypted[block_hash]
        try:
            vote = parse_vote(open_envelope(block["encrypted_vote"], self.node_id, self.private_key))
        except (EnvelopeError, VoteError, KeyError, TypeError):
            vote = None
        if block_hash:
            self._decrypted[block_hash] = vote
        return vote

    def record_vote(self, vote):
        """LEADER ONLY: duplicate check, then encrypt for both nodes, add the block, broadcast."""
        if self.peer_public_key is None:
            raise VoteError("The follower's public key is not known yet. Start the other "
                            "computer once so the nodes can exchange public keys.", 503)
        with self.blockchain.lock:   # the same lock protects the check AND the append
            if not self.blockchain.valid:
                raise VoteError("The leader's blockchain is invalid; repair it before voting.", 409)
            key = voter_key(vote)
            for block in self.blockchain.chain[1:]:
                existing = self.decrypt_vote(block)
                if existing and voter_key(existing) == key:
                    raise VoteError(f"Duplicate vote: {vote['first_name']} {vote['last_name']} "
                                    "has already voted.", 409)
            envelope = create_envelope(json.dumps(vote), {self.node_id: self.public_key,
                                                          self.peer_node_id: self.peer_public_key})
            block = self.blockchain.new_block(envelope)
            ok, message = self.blockchain.add_block(block)
            if not ok:
                raise VoteError(f"Could not add the block: {message}", 500)
        log(f"Vote recorded in block {block['index']}")
        replicated = self.broadcast_block(block)   # outside the lock: network can be slow
        return {"ok": True, "block_index": block["index"], "block": block, "replicated": replicated,
                "message": f"Vote recorded in block #{block['index']}"
                           + ("" if replicated else " (follower offline: it will catch up later)")}

    def forward_vote_to_leader(self, vote):
        """FOLLOWER: re-encrypt the vote for the LEADER's public key and send it over Wi-Fi."""
        unavailable = VoteError("Leader unavailable: vote rejected. Only the leader may add blocks, "
                                "so the follower never creates a conflicting chain.", 503)
        try:
            if self.peer_public_key is None:
                self.fetch_peer_public_key()
            envelope = create_envelope(json.dumps(vote), {self.peer_node_id: self.peer_public_key})
            status, body = self.peer_request("POST", "/forward-vote", {"envelope": envelope}, timeout=10)
        except PeerUnavailable:
            raise unavailable from None
        if status != 200:
            raise VoteError(body.get("error", f"the leader answered HTTP {status}"), status)
        if isinstance(body.get("block"), dict):
            self.blockchain.add_block(body["block"])   # usually already received via /receive-block
        body["message"] = f"Vote forwarded to the leader and recorded in block #{body.get('block_index')}"
        return body

    def count_votes(self):
        """HOW COUNTING WORKS: no plaintext tally is stored anywhere. Every time,
        each block (except genesis) is decrypted with this node's private key and
        its candidate counted. Both nodes hold the same blocks and can both
        decrypt them, so both compute the same result. None if the chain is invalid."""
        with self.blockchain.lock:
            if not self.blockchain.valid:
                return None
            chain = list(self.blockchain.chain)
        counts = {c: 0 for c in CANDIDATES}
        undecryptable = 0
        for block in chain[1:]:
            vote = self.decrypt_vote(block)
            if vote:
                counts[vote["candidate"]] += 1
            else:
                undecryptable += 1
        return counts, undecryptable


# =====================================================================
# 4. FLASK API
# =====================================================================
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1_000_000
node = None   # created in main()


def error(status, message):
    return jsonify({"ok": False, "error": message}), status


def json_body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def same_ip(a, b):
    try:
        return ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return False


def from_this_computer():
    try:
        return ipaddress.ip_address(request.remote_addr).is_loopback
    except ValueError:
        return False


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


@app.get("/health")
def health():
    length, last_hash = node.blockchain.tip()
    peer = node.peer_info if node.peer_online else {}
    return jsonify({
        "ok": True, "node_id": node.node_id, "role": node.role,
        "host": node.host, "port": node.port, "peer": node.peer, "peer_port": node.peer_port,
        "chain_length": length, "last_hash": last_hash,
        "chain_valid": node.blockchain.valid, "chain_status": node.blockchain.status,
        "candidates": CANDIDATES,
        "peer_online": node.peer_online, "peer_node_id": node.peer_node_id,
        "peer_role": peer.get("role"), "peer_chain_length": peer.get("chain_length"),
        "peer_last_hash": peer.get("last_hash"), "peer_chain_valid": peer.get("chain_valid"),
        "peer_last_seen_seconds": (None if node.peer_last_seen is None
                                   else round(time.time() - node.peer_last_seen, 1)),
        "config_warning": node.config_warning,
    })


@app.get("/public-key")
def public_key():
    return jsonify({"node_id": node.node_id, "public_key": public_key_to_pem(node.public_key)})


@app.post("/vote")
def vote():
    """The browser sends the vote already encrypted (Web Crypto) for THIS node's public key."""
    try:
        vote = parse_vote(open_envelope(json_body().get("envelope"), node.node_id, node.private_key))
        result = node.record_vote(vote) if node.is_leader else node.forward_vote_to_leader(vote)
    except EnvelopeError as e:
        return error(400, f"Invalid encrypted envelope: {e}")
    except VoteError as e:
        return error(e.status, str(e))
    return jsonify(result)


@app.post("/forward-vote")
def forward_vote():
    """Internal: the follower forwards a vote encrypted for the leader's public key."""
    if not node.is_leader:
        return error(409, "This node is not the leader")
    if not same_ip(request.remote_addr, node.peer):
        return error(403, "Only the peer node may forward votes")
    try:
        vote = parse_vote(open_envelope(json_body().get("envelope"), node.node_id, node.private_key))
        return jsonify(node.record_vote(vote))
    except EnvelopeError as e:
        return error(400, f"Invalid encrypted envelope: {e}")
    except VoteError as e:
        return error(e.status, str(e))


@app.post("/receive-block")
def receive_block():
    """Internal: the leader pushes a new block; the follower validates it before storing."""
    if node.is_leader:
        return error(409, "The leader does not accept blocks from other nodes")
    if not same_ip(request.remote_addr, node.peer):
        return error(403, "Blocks are only accepted from the leader")
    block = json_body().get("block")
    ok, message = node.blockchain.add_block(block)
    if not ok:
        if "missing blocks" in message:   # we missed some: download the leader's chain
            threading.Thread(target=node.sync_from_peer, daemon=True).start()
        return error(400, message)
    log(f"Received from leader: {message}")
    return jsonify({"ok": True, "message": message})


@app.get("/chain")
def chain():
    blocks = node.blockchain.get_chain()
    return jsonify({"length": len(blocks), "chain": blocks})


@app.get("/validate")
def validate():
    """Re-read blockchain.json and validate it. With ?repair=1, an invalid chain is
    replaced by the peer's copy - but only after the peer's chain passes the same
    validation (synchronize_chain never accepts an invalid chain)."""
    valid, message = node.blockchain.reload_from_disk()
    result = {"valid": valid, "message": message}
    if not valid and request.args.get("repair") == "1":
        log(f"Integrity check FAILED ({message}) - repairing from the peer")
        repaired, repair_message = node.sync_from_peer(verbose=True)
        result.update(problem=message, repaired=repaired, repair_message=repair_message,
                      valid=node.blockchain.valid, message=node.blockchain.status)
    result["length"] = node.blockchain.tip()[0]
    return jsonify(result)


@app.post("/tamper")
def tamper():
    """CLASSROOM DEMO ONLY: simulate an attacker who edits this node's stored
    blockchain file. Writes the edited block straight to blockchain.json, with no
    validation, exactly like editing the file in Notepad. Only from this computer."""
    if not from_this_computer():
        return error(403, "Editing blocks only works on the node's own computer (http://127.0.0.1:PORT)")
    data = json_body()
    index, block = data.get("index"), data.get("block")
    if type(index) is not int:
        return error(400, "index must be an integer")
    with node.blockchain.lock:
        chain = node.blockchain.chain
        if not 0 <= index < len(chain):
            return error(404, f"No block #{index}")
        if data.get("recalculate_hash"):   # a "smarter" attacker also fixes the block's own hash
            try:
                block["hash"] = Blockchain.calculate_hash(block)
            except (KeyError, TypeError):
                return error(400, "cannot recalculate the hash: the block is missing fields")
        chain[index] = block
        node.blockchain.save()
        valid, message = node.blockchain.validate_chain(chain)
        node.blockchain.valid, node.blockchain.status = valid, message
    log(f"TAMPER DEMO: block {index} was edited by hand -> {message}")
    return jsonify({"ok": True, "valid": valid, "message": message})


@app.get("/results")
def results():
    counted = node.count_votes()
    if counted is None:
        return error(409, "The blockchain is invalid, so the results cannot be trusted. "
                          "Repair it from the peer first.")
    counts, undecryptable = counted
    return jsonify({"ok": True, "decrypted_by": node.node_id, "total": sum(counts.values()),
                    "undecryptable": undecryptable,
                    "results": [{"candidate": c, "votes": counts[c]} for c in CANDIDATES]})


@app.get("/sync")
def sync():
    ok, message = node.sync_from_peer(verbose=True)
    if not ok:
        return error(502, f"Synchronization failed: {message}")
    return jsonify({"ok": True, "message": message, "length": node.blockchain.tip()[0]})


@app.get("/decrypt/<int:index>")
def decrypt(index):
    """Classroom demo: open one envelope step by step with THIS node's private key.
    Only answers requests made on this computer (http://127.0.0.1 / localhost)."""
    if not from_this_computer():
        return error(403, "The decryption demo only works on the node's own computer (http://127.0.0.1:PORT)")
    blocks = node.blockchain.get_chain()
    if not 1 <= index < len(blocks) or not isinstance(blocks[index], dict):
        return error(404, f"No vote block #{index}")
    envelope = blocks[index].get("encrypted_vote")
    if not envelope_is_well_formed(envelope) or node.node_id not in envelope["cles"]:
        return error(400, f"Block #{index} has no key for {node.node_id}")
    try:
        aes_key = node.private_key.decrypt(b64d(envelope["cles"][node.node_id]), OAEP)
        plaintext = AESGCM(aes_key).decrypt(b64d(envelope["nonce"]), b64d(envelope["donnees"]), None)
        vote_json = json.loads(plaintext)
    except InvalidTag:
        return error(400, "AES-GCM authentication failed: the encrypted data was modified")
    except ValueError as e:
        return error(400, f"Decryption failed: {e}")
    return jsonify({
        "block": index,
        "decrypted_by": node.node_id,
        "recipients_in_envelope": sorted(envelope["cles"]),
        "step_1_rsa": {"encrypted_aes_key": envelope["cles"][node.node_id][:48] + "...",
                       "recovered_aes_key_hex": aes_key.hex(),
                       "explanation": "RSA-OAEP: our PRIVATE key unwraps the 256-bit AES session key"},
        "step_2_aes": {"nonce": envelope["nonce"], "ciphertext": envelope["donnees"][:48] + "...",
                       "explanation": "AES-256-GCM: the session key decrypts and authenticates the vote"},
        "plaintext_vote": vote_json,
    })


# =====================================================================
# 5. START-UP
# =====================================================================
def background_loop():
    while True:
        time.sleep(SYNC_INTERVAL_SECONDS)
        try:
            node.network_tick()
        except Exception as e:   # never let the sync thread die
            log(f"Background sync error: {e}")


def main():
    global node
    parser = argparse.ArgumentParser(description="Educational two-node blockchain voting app")
    parser.add_argument("--host", required=True, help="this computer's IPv4 address, e.g. 192.168.1.10")
    parser.add_argument("--peer", required=True, help="the other computer's IPv4 address")
    parser.add_argument("--port", type=int, default=5000, help="this node's port (default 5000)")
    parser.add_argument("--peer-port", type=int, default=5000, help="the peer's port (default 5000)")
    parser.add_argument("--data-dir", help="where keys and blockchain.json live (default: node_data_<port>)")
    args = parser.parse_args()
    data_dir = args.data_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                             f"node_data_{args.port}")

    node = Node(args.host, args.port, args.peer, args.peer_port, data_dir)
    print("=" * 66)
    print(f" Node {node.node_id}  |  role: {node.role.upper()}")
    print(f" This node : {args.host}:{args.port}      Peer: {args.peer}:{args.peer_port}")
    print(f" Data      : {data_dir}")
    print(f" Blockchain: {node.blockchain.status}")
    print(f" Vote here : http://127.0.0.1:{args.port}   (open it on THIS computer)")
    print(f" View only : http://{args.host}:{args.port}  (from any computer on the Wi-Fi)")
    print("=" * 66, flush=True)

    node.network_tick()   # first contact: exchange public keys, catch up missing blocks
    if not node.peer_online:
        log(f"Peer offline - retrying every {SYNC_INTERVAL_SECONDS} s")
    threading.Thread(target=background_loop, daemon=True).start()

    logging.getLogger("werkzeug").setLevel(logging.WARNING)   # hide one log line per request
    # Listen on all interfaces so both http://127.0.0.1 (for voting) and the
    # Wi-Fi address (for the peer node) reach this server.
    app.run(host="0.0.0.0", port=args.port, threaded=True)


if __name__ == "__main__":
    main()
