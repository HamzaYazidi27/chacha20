from chacha20 import chacha20_encrypt

# Même clé et même nonce qu'au chiffrement !
KEY   = bytes(range(32))
NONCE = bytes(range(12))

# Lire le fichier chiffré
with open("message.enc", "rb") as f:
    data = f.read()

print(f"Message chiffre  : {data.hex()}")

# Déchiffrer (même fonction que chiffrer !)
dechiffre = chacha20_encrypt(KEY, NONCE, data)

# Sauvegarder
with open("message_dec.txt", "wb") as f:
    f.write(dechiffre)

print(f"Message dechiffre: {dechiffre}")
print("Fichier dechiffre sauvegarde dans message_dec.txt")