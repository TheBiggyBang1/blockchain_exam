"""Attacker script: forge grade blocks and send them to a node over the network.
Run from the project folder: python attack_forge.py ."""
import json, sys, urllib.request
from datetime import datetime
sys.path.insert(0, sys.argv[1])
import app  # reuses the project's crypto helpers; does not start a node

NODE = "http://127.0.0.1:5003"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def get(path):
    return json.loads(opener.open(NODE + path, timeout=5).read())


def post(block):
    req = urllib.request.Request(NODE + "/receive-block", data=json.dumps({"block": block}).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        return opener.open(req, timeout=10).read().decode()
    except urllib.error.HTTPError as e:
        return f"HTTP {e.code} {e.read().decode()}"


directory = {a["node_id"]: a for a in get("/directory")["actors"]}
chain = get("/chain")["chain"]
last = chain[-1]
teacher_id = next(k for k, v in directory.items() if v["role"] == "teacher")
student_id = next(k for k, v in directory.items() if v["name"] == "Mehdi Handous")
readers = {k: app.load_public_key(v["public_key"]) for k, v in directory.items()
           if v["role"] in ("teacher", "student", "registrar") and (v["role"] != "student" or k == student_id)}

attacker = app.rsa.generate_private_key(public_exponent=65537, key_size=2048)
attacker_pem = attacker.public_key().public_bytes(app.serialization.Encoding.PEM,
                                                  app.serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def forged_block(author_id, author_name):
    msg = json.dumps({"student": "Mehdi Handous", "course": "Cryptography", "grade": "20/20"}).encode()
    tx = {"type": "GRADE", "record_id": app.record_id_for("Mehdi Handous", "Cryptography"),
          "info": app.create_envelope(msg, readers), "grade": app.create_envelope(msg, readers),
          "author_id": author_id, "author_name": author_name, "author_public_key": attacker_pem,
          "published_at": datetime.now().astimezone().isoformat(timespec="seconds")}
    tx["signature"] = app.sign(attacker, app.canonical(tx))
    return app.mine_block(last["index"] + 1, tx["published_at"], [tx], last["hash"])


print("Attack 1 - attacker claims to be the teacher (copies the teacher's id and name):")
print("  ->", post(forged_block(teacher_id, "Eng. BAHRI Ala Eddine")))
print("Attack 2 - attacker signs with its own key and its own (honest) id:")
print("  ->", post(forged_block(app.node_id_for(attacker.public_key()), "Attacker")))
