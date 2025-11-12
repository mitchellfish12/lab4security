import sympy
import base64

class RSA:
    def __init__(self):
        self.public_key = None
        self.private_key = None

    def generate_keys(self):
        #Calculate RSA algorithm variables
        p = sympy.randprime(2**255, 2**256) #Generated p & q values both atleast 128 bits
        q = sympy.randprime(2**255, 2**256) #to ensure AES key's integer value is smaller than n
        n = p * q
        e = 65537
        ET = (p-1) * (q-1)
        d = pow(e, -1, ET)

        print("\n\n==============================")
        print("\np: ", + p)
        print("q: ", + q)
        print("n: ", + n)
        print("ET: ", + ET)
        print("d: ", + d)

        #Defined public & private keys
        self.public_key = (n, e)
        self.private_key = (n, d)
        print("\nGenerated public key: ", self.public_key)
        print("Generated private key: ", self.private_key)
        print("\n==============================")

    def encrypt(self, plaintext) -> int: #RSA encryption method
        n, e = self.public_key
        return pow(plaintext, e, n)
    
    def decrypt(self, ciphertext) -> int: #RSA decryption method
        n, d = self.private_key
        return pow(ciphertext, d, n)
    
    def encryptDict(self, data: dict) -> dict:
        n, e = self.public_key
        encrypted = {}
        for k, v in data.items():
            if type(v) == str:
                v = v.encode()
            elif type(v) == bytes:
                v = v
            else:
                v = v.to_bytes((v.bit_length() +7) // 8, 'big')
            v_int = int.from_bytes(v, 'big')
            encrypted[k] = pow(v_int, e, n)
        return encrypted
        
    def decryptDict(self, data: dict) -> dict:
        n, d = self.private_key
        decrypted = {}
        for k, v in data.items():
            pl_int = pow(v, d, n)
            pl_byt = pl_int.to_bytes((pl_int.bit_length() + 7) //8, 'big')
            try:
                decrypted[k] = pl_byt.decode()
            except UnicodeDecodeError:
                decrypted[k] = base64.b64encode(pl_byt).decode()
        return decrypted

if __name__ == "__main__":
    rsa = RSA()
    rsa.generate_keys()