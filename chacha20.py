# ============================================
# ChaCha20 - L'algorithme principal
# ============================================
#
# Idée simple :
#   1. On a une clé secrète et un nonce
#   2. On mélange tout dans une matrice 4x4
#   3. On applique des opérations (20 rounds)
#   4. On obtient un keystream (suite de bytes)
#   5. On fait XOR avec le message
#
# Matrice 4x4 (16 cases de 32 bits) :
#
#  [ constante | constante | constante | constante ]
#  [   clé     |   clé     |   clé     |   clé     ]
#  [   clé     |   clé     |   clé     |   clé     ]
#  [ compteur  |  nonce    |  nonce    |  nonce    ]
#
# ============================================


def rotl(x, n):
    """Rotation gauche sur 32 bits"""
    # Exemple : rotl(1, 1) = 2
    #           rotl(0b0001, 1) = 0b0010
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def quarter_round(a, b, c, d):
    """
    Operation de base de ChaCha20.
    Mélange 4 nombres ensemble.
    Utilise : addition, XOR, rotation
    """
    a = (a + b) & 0xFFFFFFFF; d ^= a; d = rotl(d, 16)
    c = (c + d) & 0xFFFFFFFF; b ^= c; b = rotl(b, 12)
    a = (a + b) & 0xFFFFFFFF; d ^= a; d = rotl(d, 8)
    c = (c + d) & 0xFFFFFFFF; b ^= c; b = rotl(b, 7)
    return a, b, c, d


def chacha20_block(key, nonce, counter):
    """
    Génère 64 bytes de keystream.

    Paramètres :
        key     = 32 bytes (clé secrète)
        nonce   = 12 bytes (nombre unique)
        counter = numéro du bloc (commence à 0)

    Retourne :
        64 bytes de keystream
    """

    # ---- Initialisation de la matrice ----
    # On lit la clé et le nonce par morceaux de 4 bytes

    def to_int(data, i):
        """Lit 4 bytes et les convertit en entier"""
        return int.from_bytes(data[i*4 : i*4+4], "little")

    # Les 4 constantes magiques de ChaCha20
    # "expand 32-byte k" en ASCII
    state = [
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,  # constantes
        to_int(key, 0), to_int(key, 1), to_int(key, 2), to_int(key, 3),  # clé
        to_int(key, 4), to_int(key, 5), to_int(key, 6), to_int(key, 7),  # clé
        counter,                                                            # compteur
        to_int(nonce, 0), to_int(nonce, 1), to_int(nonce, 2),             # nonce
    ]

    # ---- Copie de l'état ----
    working = state[:]

    # ---- 20 rounds (10 x double round) ----
    for _ in range(10):

        # Colonnes
        working[0], working[4], working[8],  working[12] = quarter_round(working[0], working[4], working[8],  working[12])
        working[1], working[5], working[9],  working[13] = quarter_round(working[1], working[5], working[9],  working[13])
        working[2], working[6], working[10], working[14] = quarter_round(working[2], working[6], working[10], working[14])
        working[3], working[7], working[11], working[15] = quarter_round(working[3], working[7], working[11], working[15])

        # Diagonales
        working[0], working[5], working[10], working[15] = quarter_round(working[0], working[5], working[10], working[15])
        working[1], working[6], working[11], working[12] = quarter_round(working[1], working[6], working[11], working[12])
        working[2], working[7], working[8],  working[13] = quarter_round(working[2], working[7], working[8],  working[13])
        working[3], working[4], working[9],  working[14] = quarter_round(working[3], working[4], working[9],  working[14])

    # ---- Addition avec l'état initial ----
    working = [(working[i] + state[i]) & 0xFFFFFFFF for i in range(16)]

    # ---- Convertir en bytes ----
    keystream = b""
    for word in working:
        keystream += word.to_bytes(4, "little")

    return keystream  # 64 bytes


def chacha20_encrypt(key, nonce, data):
    """
    Chiffre ou déchiffre des données.
    (c'est la même opération avec XOR !)

    Paramètres :
        key   = 32 bytes
        nonce = 12 bytes
        data  = bytes à chiffrer ou déchiffrer

    Retourne :
        bytes chiffrés ou déchiffrés
    """
    result = bytearray()
    counter = 0

    # On traite les données par blocs de 64 bytes
    for i in range(0, len(data), 64):
        bloc = data[i : i + 64]              # bloc de 64 bytes max
        keystream = chacha20_block(key, nonce, counter)

        # XOR byte par byte
        for j in range(len(bloc)):
            result.append(bloc[j] ^ keystream[j])

        counter += 1  # prochain bloc

    return bytes(result)