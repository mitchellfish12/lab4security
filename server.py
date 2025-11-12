import json
import socket
import time 
import base64
from Crypto.Cipher import DES
from Crypto.Util.Padding import unpad
from rsa import RSA
from key import Key
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

#Hardcode values:
IDs = "ID-Server"                  
IDca = "ID-CA"
data = "take cis3319 class this morning"
Lsess = 60

#Obtains CA public key from PEM file:
path = "PKca.pem"
with open(path, "rb") as f:
    pkca = serialization.load_pem_public_key(
        f.read(),
        backend=default_backend()
    )
values = pkca.public_numbers()
n = values.n
e = values.e
print(f"PKca: n={n}, e={e}")

def start_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

class Server:
    def __init__(self, addr, port=14167, buffer_size = 4096):
        self.addr = addr
        self.port = port
        self.buffer_size = buffer_size

    def app_reg(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s.connect((self.addr, self.port))
        global Keytemp
        Keytemp = Key().gen(8)
        Keytem = base64.b64encode(Keytemp)
        print("Ktmp1: ", Keytem)
        req = {
            "Ktmp1": Keytem.decode(),
            "ID": IDs,
            "TS1": str(time.time())
        }
        encrypted_req = rsa_s.encryptDict(req)
        req_bytes = json.dumps(encrypted_req).encode()
        self.s.send(req_bytes)

    def client_conn(self):
        self.sc = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sc.bind((self.addr, 14168))
        self.sc.listen(1)
        self.conn, self.addr = self.sc.accept()
        data = json.loads(self.conn.recv(self.buffer_size).decode())
        print("\n[Server] Received data from Client: ")
        print(data)
        server.client_reg()

    def client_reg(self):
        resp_data = {
            "PKs": {
                "n": n_s,
                "e": e,
            },
            "Certlocked": cert,
            "TS4": str(time.time())
        }
        self.conn.send(json.dumps(resp_data).encode())
        print("\n[Server] Sending response data to Client: ", resp_data)

        c_reg = json.loads(self.conn.recv(self.buffer_size).decode())
        print("\n[Server] Reeceived registration from Client: ", c_reg)
        De_rg = rsa_s.decryptDict(c_reg)
        print("\n[Server] Decrypted registration from Client:", De_rg)

        IDc = De_rg["IDc"]
        Ktmp2 = base64.b64decode(De_rg["Ktmp2"])
        cipher = DES.new(Ktmp2, DES.MODE_ECB)
        global Keysess
        Keysess = Key().gen(8)
        Ksess = base64.b64encode(Keysess)
        print("\nKeysession: ", Ksess)

        Regfin = {
            "Ksess": Ksess.decode(),
            "Lsess": Lsess,
            "IDc": IDc,
            "TS6": str(time.time())
        }

        reg_byt = json.dumps(Regfin).encode()
        pad_len = 8-(len(reg_byt) %8)
        reg_byt += bytes([pad_len]) * pad_len
        encryp = cipher.encrypt(reg_byt)
        self.conn.send(encryp)
        self.service_requeset()

    def service_requeset(self):
        des_sr = DES.new(Keysess, DES.MODE_ECB)
        sr_byt = self.conn.recv(4096)
        decrypted_sr = des_sr.decrypt(sr_byt)
        decrypted_sr = unpad(decrypted_sr, DES.block_size)
        sr_fin = json.loads(decrypted_sr.decode())
        print("\n[Server] Decrypted service request from Client: ", sr_fin)

        TS7 = float(sr_fin["TS7"])
        current_time = time.time()
        if current_time - TS7 < Lsess:
            print("\n[Server] Session valid")
        else:
            print("\n[Server] Session expired. Terminating conversation...")
            self.conn.close()
        
        final = {
            "data": data,
            "TS8": str(time.time())
        }
        fin_byt = json.dumps(final).encode()
        pad_len = 8-(len(fin_byt) %8)
        fin_byt += bytes([pad_len]) * pad_len
        encryp = des_sr.encrypt(fin_byt)
        self.conn.send(encryp)


    def send(self, msg_bytes: bytes):
        self.s.send(msg_bytes)

    def recv(self, buffer_size=None) -> bytes:
        if buffer_size is None:
            buffer_size = self.buffer_size
        return self.s.recv(buffer_size)

if __name__ == '__main__':
    start_server()
    server = Server('localhost', 14167)
    rsa_s = RSA()
    rsa_s.public_key = (n, e)
    server.app_reg()
    print("\nRegistration request sent to CA server")
    en_response = server.recv(4096)

    #Obtains public key from PEM file:
    path = "PKs.pem"
    with open(path, "rb") as s:
        pks = serialization.load_pem_public_key(
            s.read(),
            backend=default_backend()
        )
    PKs = pks.public_numbers()
    n = PKs.n
    e = PKs.e
    
    des = DES.new(Keytemp, DES.MODE_ECB)
    decrypted_byt = des.decrypt(en_response)
    pad_len = decrypted_byt[-1]
    decrypted_byt = decrypted_byt[:-pad_len]
    cert = decrypted_byt.decode()
    cert_dict = json.loads(decrypted_byt.decode())

    n_s = int(cert_dict["SKs"]["n"])
    d = int(cert_dict["SKs"]["d"])
    rsa_s.private_key = (n_s, d)

    print("\n[Server] Received certificate from CA: ", cert)
    server.s.close()
    server.client_conn()






       