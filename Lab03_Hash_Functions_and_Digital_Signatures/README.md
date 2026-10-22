# Lab 03: Hàm băm và Chữ ký số

Thư mục này chứa các phần 2.1, 2.2, 2.3A, 2.3B và 2.4 của Lab 03. Phần 2.3B là bài bổ sung xác minh RSA/SHA-256 trên X.509 để minh họa cho 2.4; nó không thay thế bài 2.4 của thành viên, vốn dùng chứng chỉ Microsoft và SHA-384.

## Cấu trúc

| Thư mục | Nội dung |
|---|---|
| `task_2_1_rsa/rsa.py` | Cài đặt RSA (sinh khóa, mã hóa/giải mã số và chuỗi nhiều khối) và giải các câu 1 đến 4 |
| `task2_2/` | So sánh các cặp đầu vào có va chạm MD5/SHA-1 và quan sát hash |
| `task2_3a/` | Kiểm tra prefix và hai output collision MD5 được tạo bằng `md5collgen` |
| `task2_3b/` | Đọc chứng chỉ X.509 và kiểm tra thủ công RSA/SHA-256 bằng `pow` và EMSA-PKCS1-v1_5 |
| `task2_4/` | Xác minh thủ công chữ ký RSA trên chứng chỉ X.509 của www.microsoft.com: chứng chỉ máy chủ `c0-Microsoft.pem`, chứng chỉ CA trung gian `c1-Microsoft.pem`, phần thân TBS `c0_body.bin`, các giá trị n, e, S, h trong `values.txt` và chương trình `Lab3-Task2.4-verify_x509_rsa.py` |

## Chuẩn bị và kiểm tra

`task_2_1_rsa/` và `task2_4/` chỉ dùng thư viện chuẩn của Python 3.8 trở lên. `task2_3b/` cần dependency được ghim trong `requirements.txt` (`cryptography==50.0.2`).

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -X utf8 -m unittest discover -s tests -v
```

`fixtures/hash-samples/` là thư mục bị bỏ qua của Git, chỉ dùng cho kiểm thử cục bộ. Khi tạo bản sao mới, tải các mẫu public và ghi provenance một lần bằng:

```powershell
.\.venv\Scripts\python.exe -X utf8 scripts\collect-source-inputs.py
```

Một số lệnh chạy lại:

```powershell
.\.venv\Scripts\python.exe -X utf8 task_2_1_rsa\rsa.py
.\.venv\Scripts\python.exe -X utf8 task2_2\hash-observations.py messages
.\.venv\Scripts\python.exe -X utf8 task2_3a\md5-prefix-collision.py verify --prefix fixtures\md5\prefix-63.bin --left fixtures\md5\63\out1.bin --right fixtures\md5\63\out2.bin
.\.venv\Scripts\python.exe -X utf8 task2_3b\x509-manual-verify.py verify --leaf fixtures\x509\leaf.pem --issuer fixtures\x509\issuer.pem
```

## Nhiệm vụ 2.1: Mã hóa khóa công khai RSA

Chương trình tính `n = p*q`, `phi(n) = (p-1)(q-1)`, kiểm tra `p`, `q` nguyên tố (Miller-Rabin) và `gcd(e, phi(n)) = 1`, rồi tìm `d = e^-1 mod phi(n)` bằng `pow(e, -1, phi)` (Euclid mở rộng). Nếu không cung cấp `p`, `q`, `e`, chương trình sinh ngẫu nhiên hai số nguyên tố 1024 bit (n có 2048 bit) và dùng `e = 65537`.

### Câu 1: Khóa công khai và khóa riêng

| Khóa | Độ dài n | e | d |
|---|---|---|---|
| 1 | 8 bit, `n = 187` | `7` | `23` |
| 2 | 164 bit | `17` | `7993221259024828467291262184080358019185876599873` |
| 3 | 256 bit | `886979` (`0x0D88C3`) | `24212225287904763939160097464943268930139828978795606022583874367720623008491` |

- `n2 = 13588476140342208394395166469647627226674348541791`
- `n3 = 101776877529005912638346811918779931246783058062684819617574643018368103302097`

`PU = (e, n)`, `PR = (d, n)`. Cả sáu số `p`, `q` đều nguyên tố và các `e` đều nguyên tố cùng nhau với `phi(n)`.

### Câu 2: M = 5 với khóa 1

| Trường hợp | Mã hóa | Giải mã |
|---|---|---|
| Bảo mật (dùng PU, giải bằng PR) | `5^7 mod 187 = 146` | `146^23 mod 187 = 5` |
| Xác thực (dùng PR, giải bằng PU) | `5^23 mod 187 = 180` | `180^7 mod 187 = 5` |

### Câu 3: Mã hóa "The University of Information Technology"

Mã hóa bằng khóa công khai của từng khóa, bản mã ở dạng Base64:

| Khóa | Bản mã |
|---|---|
| 1 | `MrNUTERCYGVUfp1gSk1Mm3dMPUJ3m36DXEpgm0JMMlSws0KbMJuJTQ==` |
| 2 | `AWcKXgyeSmY1g3ZElW7IsbcQSYADnjA2y6yY8Hu9900ymPVaONVGLa4A` |
| 3 | `WaG19PwIkNUlVfdbuta2gEk0MtlxY+ZAhRmTc3sogdGEwROPCkKp9/Sb0MjUUGwmB4F4s+zOU9zhzEy3+mMNXA==` |

Cách chia khối (xem `block_sizes`): gọi `k` là số byte của `n`. Bản rõ được chia thành khối `k-1` byte để mỗi khối chắc chắn nhỏ hơn `n`, mỗi khối mã thành `k` byte. Khóa 1 có `n = 187` chỉ vừa 1 byte nên mã từng ký tự (mã ASCII của chữ cái luôn nhỏ hơn 187). Byte được đổi sang số theo thứ tự little-endian, đây là quy ước khớp với các bản mã đề cho ở câu 4.

### Câu 4: Giải mã các bản mã cho trước

| Bản mã | Định dạng | Khóa | Bản rõ |
|---|---|---|---|
| `raUcesUl...VVPv4I` | Base64, 63 byte = 3 khối 21 byte | 2 | `Ron Rivest, Adi Shamir and Leonard Adleman` |
| `C87F570F...2CE0C3` | Hex, 20 byte (1 khối, byte cao nhất bằng 0 bị lược) | 2 | `Meet-in-the-middle` |
| `Z2BUSkJc...Q2BKTQ==` | Base64, 46 byte = 46 ký tự | 1 | `Vietnam National University - Ho Chi Minh City` |
| `00101000...00000100` | Nhị phân, 168 bit = 21 byte | 2 | `Man-in-the-middle` |

Cả bốn bản mã đều giải bằng khóa riêng PR, nghĩa là chúng được mã hóa cho tính bảo mật bằng PU. Chương trình thử lần lượt ba khóa, giữ kết quả là văn bản đọc được, rồi mã hóa lại bản rõ và so khớp với bản mã ban đầu để xác nhận.

Nhận xét:

- Độ dài bản mã cho biết khóa: bội số của 21 byte ứng với khóa 2 (n 164 bit), mỗi byte một ký tự và mọi byte nhỏ hơn 187 ứng với khóa 1. Không bản mã nào dài bội số của 32 byte nên khóa 3 không được dùng.
- Khóa 1 mã từng ký tự nên thực chất là mã thay thế đơn bảng: cùng một chữ cái luôn cho cùng một byte mã (bản mã 3 có nhiều byte lặp như `0x4C`, `0x60`), dễ bị phá bằng phân tích tần suất. Khóa 2 và 3 cũng chỉ là "textbook RSA" không có độn ngẫu nhiên, nên cùng một khối rõ luôn cho cùng một khối mã. Thực tế cần dùng OAEP và khóa từ 2048 bit.
- Khóa 1 (8 bit), khóa 2 (164 bit) và khóa 3 (256 bit) đều phân tích thừa số được rất nhanh, chỉ dùng để minh họa.
