import base64
import json
import socket
import time
from key import Key
from rsa import RSA
from Crypto.Cipher import DES
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA as CryptoRSA
from Crypto.Signature import PKCS1_v1_5
from Crypto.Util.Padding import unpad
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

#Hardcode values
IDc = "ID-Client"
IDs = "ID-Server"
IDca = "ID-CA"
req = "memo"

path = "PKca.pem"
with open(path, "rb") as f:
    pkca = serialization.load_pem_public_key(
        f.read(),
        backend=default_backend()
    )
values = pkca.public_numbers()
n = values.n
e = values.e

class Client:
    def __init__(self, addr, port=14168, buffer_size=4096):
        self.addr = addr
        self.port = port
        self.buffer_size = buffer_size

        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s.connect((self.addr, self.port))

    def send(self, msg_bytes: bytes):
        self.s.send(msg_bytes)

    def recv(self, buffer_size=None) -> bytes:
        if buffer_size is None:
            buffer_size = self.buffer_size
        return self.s.recv(buffer_size)
    
if __name__ == '__main__':
    client = Client('localhost', 14168)
    rsa_c = RSA()

    data = {
        "IDs": IDs,
        "TS3": time.time()
    }
    client.send(json.dumps(data).encode())
    print("\n[Client] Initializing Client Registration with Server...")
    print("[Client] Sending data to Server: ", data)
    response = json.loads(client.recv(4096).decode())
    print ("\n[Client] Response from Server: ", response)
    
    cert_str = response["Certlocked"]
    cert = json.loads(cert_str)

    sig_hex = cert.pop("Signature")
    sig_byt = bytes.fromhex(sig_hex)
    cert_json = json.dumps(response, separators=(',', ':'), sort_keys=True).encode()
    cert_verify = SHA256.new(cert_json)
    publ = CryptoRSA.construct((n, e))

    try:
        PKCS1_v1_5.new(publ).verify(cert_verify, sig_byt)
        print("\n[Client] Signature verified")
    except (ValueError, TypeError):
        print("\n Signature invalid")
        client.s.close()
        

    n_s = int(response["PKs"]["n"])
    e_s = int(response["PKs"]["e"])
    rsa_c.public_key = (n_s, e_s)

    Keytemp2 = Key().gen(8)
    Keytem2 = base64.b64encode(Keytemp2)
    print("\nKtmp2: ", Keytem2)

    pers_data = {
        "Ktmp2": Keytem2.decode(),
        "IDc": IDc,
        "IPc": "192.168.1.205",
        "Port": str(14168),
        "TS5": str(time.time())
    }
    print("\n[Client] Sending registration to Server: ", pers_data)
    encrypted_pers = rsa_c.encryptDict(pers_data)
    print("\nEncrypted data: ", encrypted_pers)
    encryp_bytes = json.dumps(encrypted_pers).encode()
    client.send(encryp_bytes)

    des_c = DES.new(Keytemp2, DES.MODE_ECB)
    fin_byt = client.recv(4096)
    decrypted_byt = des_c.decrypt(fin_byt)
    decrypted_byt = unpad(decrypted_byt, DES.block_size)
    decrypted_fin = json.loads(decrypted_byt.decode())
    print("\n[Client] Decrypted message from Server: ", decrypted_fin)

    Ksess = base64.b64decode(decrypted_fin["Ksess"])
    Lsess = decrypted_fin["Lsess"]
    TS6 = float(decrypted_fin["TS6"])
    des_req = DES.new(Ksess, DES.MODE_ECB)

    current_time = time.time()
    if current_time - TS6 < Lsess:
        print("\n[Client] Session valid")
    else:
        print("\n[Client] Session expired. Terminating conversation...")
        client.s.close()

    sr = {
        "req": req,
        "TS7": str(time.time())
    }

    sr_byt = json.dumps(sr).encode()
    pad_len = 8-(len(sr_byt) %8)
    sr_byt += bytes([pad_len]) * pad_len
    encryp_sr = des_req.encrypt(sr_byt)
    client.send(encryp_sr)

    resp_byt = client.recv(4096)
    decryp_sr = unpad(des_req.decrypt(resp_byt), DES.block_size)
    sr_resp = json.loads(decryp_sr.decode())
    print("\n[Client] Service request response from Server: ", sr_resp)
