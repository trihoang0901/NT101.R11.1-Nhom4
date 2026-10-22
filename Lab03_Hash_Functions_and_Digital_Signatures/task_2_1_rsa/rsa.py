import base64
import math
import secrets


def is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % small == 0:
            return n == small
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits):
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def make_keypair(p=None, q=None, e=None, bits=2048):
    # Thiếu p, q thì sinh ngẫu nhiên hai số nguyên tố bits/2 bit; thiếu e thì dùng 65537
    if p is None or q is None:
        p, q = random_prime(bits // 2), random_prime(bits // 2)
        while p == q:
            q = random_prime(bits // 2)
    if e is None:
        e = 65537
    if not (is_probable_prime(p) and is_probable_prime(q)):
        raise ValueError("p và q phải là số nguyên tố")
    n, phi = p * q, (p - 1) * (q - 1)
    if math.gcd(e, phi) != 1:
        raise ValueError("e phải nguyên tố cùng nhau với phi(n)")
    d = pow(e, -1, phi)  # nghịch đảo modulo bằng thuật toán Euclid mở rộng
    return (e, n), (d, n)


def apply_key(m, key):
    exponent, n = key
    return pow(m, exponent, n)


def block_sizes(n):
    # Mỗi khối bản rõ phải nhỏ hơn n nên dài hơn n ít nhất 1 byte; n nhỏ hơn 1 byte (khóa 1) thì mã từng ký tự
    cipher_size = (n.bit_length() + 7) // 8
    return max(1, cipher_size - 1), cipher_size


def encrypt_bytes(data, key):
    plain_size, cipher_size = block_sizes(key[1])
    out = b""
    for i in range(0, len(data), plain_size):
        m = int.from_bytes(data[i:i + plain_size], "little")
        out += apply_key(m, key).to_bytes(cipher_size, "little")
    return out


def decrypt_bytes(data, key):
    plain_size, cipher_size = block_sizes(key[1])
    out = b""
    for i in range(0, len(data), cipher_size):
        m = apply_key(int.from_bytes(data[i:i + cipher_size], "little"), key)
        out += m.to_bytes(plain_size, "little")  # OverflowError nếu khối giải mã không vừa: sai khóa
    return out.rstrip(b"\x00")


def parse_ciphertext(text):
    if set(text) <= {"0", "1"}:
        bits = len(text)
        return int(text, 2).to_bytes((bits + 7) // 8, "big")
    if all(c in "0123456789abcdefABCDEF" for c in text) and len(text) % 2 == 0:
        return bytes.fromhex(text)
    return base64.b64decode(text)


GIVEN_KEYS = {
    "Khóa 1": (11, 17, 7),
    "Khóa 2": (20079993872842322116151219, 676717145751736242170789, 17),
    "Khóa 3": (
        0xF7E75FDC469067FFDC4E847C51F452DF,
        0xE85CED54AF57E53E092113E62F436F4F,
        0x0D88C3,
    ),
}

CIPHERTEXTS = [
    "raUcesUlOkx/8ZhgodMoo0Uu18sC20yXlQFevSu7W/FDxIy0YRHMyXcHdD9PBvIT2aUft5fCQEGomiVVPv4I",
    "C87F570FC4F699CEC24020C6F54221ABAB2CE0C3",
    "Z2BUSkJcg0w4XEpgm0JcMExEQmBlVH6dYEpNTHpMHptMQ7NgTHlgQrNMQ2BKTQ==",
    "001010000001010011111111101101110010111011001010111011000110011"
    "110111111001111110110100011001111001100001001010001010100111101"
    "010100110011101110111011110101101100000100",
]

MESSAGE = "The University of Information Technology"


def looks_like_text(data):
    return len(data) > 0 and all(32 <= c < 127 for c in data)


print("=== Câu 1: Khóa công khai PU và khóa riêng PR ===")
keypairs = {}
for name, (p, q, e) in GIVEN_KEYS.items():
    pu, pr = make_keypair(p, q, e)
    keypairs[name] = (pu, pr)
    print(f"{name}: n có {pu[1].bit_length()} bit")
    print(f"  PU = (e={pu[0]}, n={pu[1]})")
    print(f"  PR = (d={pr[0]}, n={pr[1]})")

print("\n=== Câu 2: M = 5 với khóa 1 ===")
pu1, pr1 = keypairs["Khóa 1"]
c = apply_key(5, pu1)
print(f"Bảo mật:  C = 5^{pu1[0]} mod {pu1[1]} = {c}, giải mã C^{pr1[0]} mod {pr1[1]} = {apply_key(c, pr1)}")
c = apply_key(5, pr1)
print(f"Xác thực: C = 5^{pr1[0]} mod {pr1[1]} = {c}, giải mã C^{pu1[0]} mod {pu1[1]} = {apply_key(c, pu1)}")

print(f"\n=== Câu 3: Mã hóa \"{MESSAGE}\" bằng khóa công khai ===")
for name, (pu, pr) in keypairs.items():
    cipher = encrypt_bytes(MESSAGE.encode(), pu)
    assert decrypt_bytes(cipher, pr).decode() == MESSAGE
    print(f"{name}: {base64.b64encode(cipher).decode()}")

print("\n=== Câu 4: Giải mã các bản mã cho trước ===")
for i, text in enumerate(CIPHERTEXTS, 1):
    cipher = parse_ciphertext(text)
    for name, (pu, pr) in keypairs.items():
        try:
            plain = decrypt_bytes(cipher, pr)
        except OverflowError:
            continue
        if looks_like_text(plain):
            # Mã hóa lại bản rõ tìm được để chắc chắn khớp với bản mã ban đầu
            again = encrypt_bytes(plain, pu)
            matched = again.rstrip(b"\x00") == cipher.rstrip(b"\x00")
            print(f"Bản mã {i}: {name} -> \"{plain.decode()}\" (mã hóa lại khớp: {matched})")

print("\n=== Khóa ngẫu nhiên 2048 bit (không cung cấp p, q, e) ===")
pu, pr = make_keypair()
print(f"n có {pu[1].bit_length()} bit, e = {pu[0]}")
cipher = encrypt_bytes(MESSAGE.encode(), pu)
print(f"Bản mã (Base64): {base64.b64encode(cipher).decode()}")
print(f"Giải mã: {decrypt_bytes(cipher, pr).decode()}")
number = 123456789
print(f"Số {number}: giải mã lại được {apply_key(apply_key(number, pu), pr)}")
