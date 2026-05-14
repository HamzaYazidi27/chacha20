from chacha20 import chacha20_encrypt

# Clé et nonce fixes (dans un vrai projet, ils seraient aléatoires)
KEY   = bytes(range(32))       # 32 bytes : 0,1,2,...,31
NONCE = bytes(range(12))       # 12 bytes : 0,1,2,...,11

# Lire le fichier original
with open("message.txt", "rb") as f:
    data = f.read()

print(f"Message original : {data}")

# Chiffrer
chiffre = chacha20_encrypt(KEY, NONCE, data)

# Sauvegarder
with open("message.enc", "wb") as f:
    f.write(chiffre)

print(f"Message chiffre  : {chiffre.hex()}")
print("Fichier chiffre sauvegarde dans message.enc")