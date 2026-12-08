

import re
import sys

n_hex = "9C3A24085A1892F29ED560CDE2E6FB8047DB44AE2BDD6D107021154529AAD2C7DCE6C442B1A08D52E04F5C395506364D17C1586634E285529FE2A4FEC6DEC2C23B86BFCAAD872906EB1D491D5F81DBB7A4AC561AD61287FD5F4049E2A00C6A84C64E6FDF24B89A95745A597FADE93C13157840CCECDAEF88364A90DEEA630794C3836A1AAE98E6F164805A296704E856F421A6C5468DC8DD02ABBC06F06C477823BB38B0BBFB4D71B0DF22C37F1A7EF99DAA412AD1DE68DD9574253866C91611C5593D2AB168B9933B66E83CE1FCA7FF2C6B50E0C0B9C8717393B177BFEDAA4D0E0A55DB139C72E069AD814CDA23F906CB3FED428A868C0DD20C1525D08668EB7856AA2E5C08B34D33804EEE353C2FC37A7DC16672606890F4EBF608EC13D789925F5C52F4879578B136E1B342536E3A373707C873751EBB5D6E67C99A7CCB4AF3C6CDF04EF586FB143519463D97867264DD4336EFD4578200220CA33AEDB3657065F982A5BAB8D2EAC0688A3537A040F5FE028966A830F89447625747B27B9B8CC795BCEB9AF6C68C4489DB16E61EFDE789FC81353530EA2F7D896452B3461934E33B574F0A182031EFC5FDB9B127F6975935FB0AC244D6D0B2ED554D1D57487512D7F29860169EC4069CD4AE7E2E65C753E422251830636A9057C594B4F7E54D4C0D54C71FA93D4D0A460962D0232251E38E374CC5F40140990582D3A2B053"
e_hex = "10001"
S_hex = "4d2e64bb7e6b4eef4a619c609e4d47c4e2506881a53257623e1370e23643ac56e6552b84d38ff27cd78c57cd7d92f103c7ca1b8c4ac8d9da0893825fbfb8f6f20881241547a2326dcbe19300a3cf840fa7fbc74ad4920d1cf53addde9f79e48046a4dbf536470ce338a19eb4b0b0d967e0a0337776013e17bd910622b3fcfddaa462e5a39ab5433cff36826c7dfe9c51fffbc256b4e5547c93409a636c541418fa5553c21aa08f0f0d61f8a7b4572bcd97e0dcc41731be2b7ccd6d9371175a9c7d81a93158fc49ccd6f30a1aaa56522ec980715bafd6178aa4d90114a466305bb72ad0628069447031e74df3e154d627bef605fef0b3f4712406f2cb04d44186ef72bd39f799dc4f67e8638b69a1d74f6be246d5ccdac4020609a01fe0e37e13629939aa79ee88b6d3ee827a0a2071592906a11e6e89213f430513048f167e8fcb11c6d44b3b497aaaaac6dbc6e0335e32a82e558f73fb4be1e3070a5f354fe759cf23400a78bc5fa527065fe1760aef6a017d7de3a3020c7681f5f622b99f25f4a9240ef0df5c2a177b6e9917daec5614c497a6823e0b7f97527fdb8636b345882313a8bb7f232e4068d248e07acc46a9d7307763303e2809f9c2e73bd7a386afe9de490b2b627b42c0afab5c3b26191eb5030dad5a950b2f4f90b2465fc11dace5b4b6ce7ad0126ccb1bd52656a0ea67e6b060c5d2a9227d441b78a17880c2"
h_hex = "7020349e2ec72cff5791225ea1317fa24e622f37e8107c815253a7b449bc6b1e4347a6ff58a3eff8d77ed1b929c5484f"


DIGESTINFO_PREFIX = {
    "SHA-256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "SHA-384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "SHA-512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


def clean_hex(value: str, name: str, first_token: bool = False) -> str:
    if not value or not value.strip():
        sys.exit(f"[LOI] Bien '{name}' dang trong. Hay dien du lieu that vao dau file.")
    s = value.strip()
    if "=" in s:
        s = s.split("=", 1)[1].strip()
    if first_token:                    
        s = s.split()[0]
    s = re.sub(r"0x", "", s, flags=re.IGNORECASE)
    s = re.sub(r"[\s:]", "", s)
    if not s or not re.fullmatch(r"[0-9a-fA-F]+", s):
        sys.exit(f"[LOI] Bien '{name}' chua ky tu khong phai hex.")
    return s.lower()


def parse_exponent(value: str) -> int:
    m = re.search(r"0x([0-9a-fA-F]+)", value)
    if m:
        return int(m.group(1), 16)
    return int(clean_hex(value, "e"), 16)


def rsa_verify_raw(S: int, e: int, n: int) -> bytes:
    if not (0 < S < n):
        raise ValueError("Chu ky khong hop le: can 0 < S < n.")
    k = (n.bit_length() + 7) // 8
    em_int = pow(S, e, n)             
    return em_int.to_bytes(k, "big")  


def strip_pkcs1_v15(em: bytes):
    if em[0] != 0x00 or em[1] != 0x01:
        raise ValueError("Header sai: hai byte dau phai la 00 01 (block type 1).")

    i = 2
    while i < len(em) and em[i] == 0xFF:     
        i += 1
    ps_len = i - 2
    if ps_len < 8:
        raise ValueError(f"PS qua ngan ({ps_len} byte, toi thieu 8 byte).")
    if i >= len(em) or em[i] != 0x00:
        raise ValueError("Khong tim thay byte phan cach 00 sau chuoi FF.")

    digest_info = em[i + 1:]                
    for algo, prefix in DIGESTINFO_PREFIX.items():
        if digest_info.startswith(prefix):
            h = digest_info[len(prefix):]
            if len(h) != prefix[-1]:           
                raise ValueError("Do dai hash sau DigestInfo khong khop.")
            return algo, h, ps_len
    raise ValueError("Khong nhan dien duoc ASN.1 DigestInfo (thuat toan bam la).")


def main() -> None:
    n = int(clean_hex(n_hex, "n"), 16)
    e = parse_exponent(e_hex)
    S = int(clean_hex(S_hex, "S"), 16)
    h_expected = bytes.fromhex(clean_hex(h_hex, "h", first_token=True))

    print(f"[*] Do dai modulus n : {n.bit_length()} bit")
    print(f"[*] Public exponent e: {e}")

    try:
        em = rsa_verify_raw(S, e, n)
        print(f"[*] EM' = S^e mod n  : {em.hex()}")

        algo, h_extracted, ps_len = strip_pkcs1_v15(em)
        print(f"[*] Padding PKCS#1 v1.5 hop le: 00 01 | {ps_len} byte FF | 00")
        print(f"[*] Thuat toan bam trong DigestInfo: {algo}")
        print(f"[*] Hash trich xuat tu chu ky : {h_extracted.hex()}")
        print(f"[*] Hash tinh tu TBS (h)      : {h_expected.hex()}")

        valid = h_extracted == h_expected      
    except ValueError as err:
        print(f"[!] Loi cau truc chu ky: {err}")
        valid = False

    print()
    print("KET QUA: Valid   (chu ky hop le, chung chi toan ven va do CA ky)" if valid
          else "KET QUA: Invalid (chu ky KHONG hop le)")
    sys.exit(0 if valid else 1)


if __name__ == "__main__":
    main()
