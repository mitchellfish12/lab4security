import json
import socket
import time
import base64
from rsa import RSA
from key import Key
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa as Ras
from Crypto.Cipher import DES
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA as CryptoRSA
from Crypto.Signature import PKCS1_v1_5

#Hardcore values
IDca = "ID-CA"
IDs = "ID-Server"

rsa_obj = RSA() #Generate public and private keys for CA
rsa_obj.generate_keys()
PKca = rsa_obj.public_key
SKca = rsa_obj.private_key
n, e = PKca
n, d = SKca
priv = CryptoRSA.construct((n, e, d))

pubp = Ras.RSAPublicNumbers(e, n).public_key() #Writes public key to pem file
with open("PKca.pem", "wb") as p:
    p.write(pubp.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
)

class CA:
    def __init__(self, addr, port=14167, buffer_size=4096):
        self.addr = addr
        self.port = port
        self.buffer_size = buffer_size

        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s.bind((self.addr, self.port))
        self.s.listen(1)
        self.conn, self.addr = self.s.accept()

    def send(self, msg_bytes: bytes):
        self.conn.send(msg_bytes)

    def recv(self, buffer_size=None) -> bytes:
        if buffer_size is None:
            buffer_size = self.buffer_size
        msg_bytes = self.conn.recv(buffer_size)
        return msg_bytes

if __name__ == '__main__':
    ca = CA('localhost', 14167)
    ac_request = json.loads(ca.recv(4096).decode())
    print("\n[CA] Received request from Server:\n", ac_request)
    De_rq = rsa_obj.decryptDict(ac_request)
    print("\n[CA] Decrypted request from Server:", De_rq)

    Ktmp1 = base64.b64decode(De_rq["Ktmp1"])
    cipher = DES.new(Ktmp1, DES.MODE_ECB)

    #Generates key pairs for S:
    rsa_s = RSA()
    rsa_s.generate_keys()
    PKs = rsa_s.public_key
    SKs = rsa_s.private_key
    n_s, e_s = PKs
    pubs = Ras.RSAPublicNumbers(e, n).public_key() #Writes public key to pem file
    with open("PKs.pem", "wb") as s:
        s.write(pubs.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    cert = {
        "IDs": IDs,
        "IDca": IDca,
        "SKs": {
            "n": SKs[0],
            "d": SKs[1]
        },
        "TS2": str(time.time())
    }
    print(cert)
    cert_json = json.dumps(cert, separators=(',', ':'), sort_keys=True).encode()
    hash_cert = SHA256.new(cert_json)
    signer = PKCS1_v1_5.new(priv)
    sig = signer.sign(hash_cert)
    cert["Signature"] = sig.hex()

    response = json.dumps(cert)
    print("Signed Certificate: ", response)
    response_bytes = response.encode()
    pad_len = 8-(len(response_bytes) % 8)
    if pad_len == 0:
        pad_len = 8
    response_bytes += bytes([pad_len]) * pad_len
    encrypted_response = cipher.encrypt(response_bytes)
    ca.send(encrypted_response)
    print("\n[CA] Sent signed certificate to Server")
    ca.conn.close()







    