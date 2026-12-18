# Ascon-AEAD128 — Proses State Dekripsi dari Inisialisasi hingga Finalisasi

Dokumen ini menjabarkan proses dekripsi Ascon-AEAD128 menggunakan parameter, ciphertext, authentication tag, dan contoh state yang sama dengan dokumen proses enkripsi.

> **Catatan validasi:** Nilai input, state antara, dan hasil numerik mengikuti contoh pada catatan enkripsi. Dokumen sumber menyatakan bahwa angka-angka tersebut belum divalidasi ulang terhadap test vector resmi. Karena itu, contoh ini digunakan untuk menjelaskan alur dan perubahan state, bukan sebagai test vector resmi.

## Daftar Isi

- [1. Parameter dan Input Dekripsi](#1-parameter-dan-input-dekripsi)
- [2. Fase 1 — Inisialisasi](#2-fase-1--inisialisasi)
- [3. Fase 2 — Pemrosesan Associated Data](#3-fase-2--pemrosesan-associated-data)
- [4. Fase 3 — Pemrosesan Ciphertext dan Pembentukan Plaintext](#4-fase-3--pemrosesan-ciphertext-dan-pembentukan-plaintext)
- [5. Fase 4 — Finalisasi dan Verifikasi Authentication Tag](#5-fase-4--finalisasi-dan-verifikasi-authentication-tag)
- [6. Rekapitulasi Perubahan State](#6-rekapitulasi-perubahan-state)
- [7. Perbandingan Alur Enkripsi dan Dekripsi](#7-perbandingan-alur-enkripsi-dan-dekripsi)
- [8. Hasil Dekripsi](#8-hasil-dekripsi)
- [9. Catatan Penting](#9-catatan-penting)

---

## 1. Parameter dan Input Dekripsi

Penerima memperoleh ciphertext, nonce, associated data, dan authentication tag. Key harus sudah tersedia pada penerima dan sama dengan key yang digunakan pengirim.

| Parameter | Nilai |
|---|---|
| IV | `00001000808C0001` |
| Key (K) | `000102030405060708090A0B0C0D0E0F` |
| Nonce (N) | `101112131415161718191A1B1C1D1E1F` |
| Associated Data (AD) | `NODE01\|V1\|TEMP01` |
| Ciphertext (C) | `E81AAF51B600` |
| Authentication Tag (T) | `276EDF690957AD7F6B28DD430829D2E1` |

Target dekripsi adalah memperoleh kembali plaintext:

```text
27.5 C
```

Key dan nonce masing-masing berukuran 128-bit. State Ascon berukuran 320-bit dan dibagi menjadi lima word 64-bit:

- Rate: `S0 || S1` (128-bit).
- Capacity: `S2 || S3 || S4` (192-bit).

---

## 2. Fase 1 — Inisialisasi

Tahapan inisialisasi pada dekripsi sama dengan enkripsi. Penerima membentuk state dari IV, key, dan nonce.

### 2.1 Membentuk state awal

\[
S \leftarrow IV \parallel K \parallel N
\]

```text
S0 = 00001000808C0001
S1 = 0001020304050607
S2 = 08090A0B0C0D0E0F
S3 = 1011121314151617
S4 = 18191A1B1C1D1E1F
```

### 2.2 Menjalankan Ascon-p[12]

Seluruh state diproses menggunakan permutasi 12 ronde.

```text
S0 = 43DBBE84DEA402DE
S1 = 72DC02F749796622
S2 = B8751469B2DB329B
S3 = 81F56D5D9F22F0FF
S4 = C30FD024D9CB2459
```

### 2.3 Key injection

Key di-XOR ke 128-bit terakhir state:

\[
S \leftarrow S \oplus (0^{192} \parallel K)
\]

Artinya, `S3` di-XOR dengan 64-bit pertama key (`K1`), sedangkan `S4` di-XOR dengan 64-bit kedua key (`K2`).

**Untuk S3:**

```text
S3 sebelum = 81F56D5D9F22F0FF
K1         = 0001020304050607
             ----------------
XOR        = 81F46F5E9B27F6F8
```

**Untuk S4:**

```text
S4 sebelum = C30FD024D9CB2459
K2         = 08090A0B0C0D0E0F
             ----------------
XOR        = CB06DA2FD5C62A56
```

**State akhir inisialisasi:**

```text
S0 = 43DBBE84DEA402DE
S1 = 72DC02F749796622
S2 = B8751469B2DB329B
S3 = 81F46F5E9B27F6F8
S4 = CB06DA2FD5C62A56
```

---

## 3. Fase 2 — Pemrosesan Associated Data

Associated Data digunakan untuk autentikasi dan tidak didekripsi. Penerima harus menggunakan AD yang sama dengan yang digunakan saat enkripsi.

```text
NODE01|V1|TEMP01
```

Representasi hexadecimal:

```text
4E 4F 44 45 30 31 7C 56 31 7C 54 45 4D 50 30 31
```

Panjang AD adalah 16 byte atau 128-bit.

### 3.1 Absorbing blok AD pertama

AD dibagi menjadi dua bagian 64-bit untuk di-XOR dengan `S0` dan `S1`.

```text
A0 = 4E4F444530317C56 | 317C54454D503031
       bagian 64-bit 1    bagian 64-bit 2
```

XOR bagian pertama dengan `S0`:

```text
S0 = 43DBBE84DEA402DE
     XOR 4E4F444530317C56
     -------------------
     0D94FAC1EE957E88
```

XOR bagian kedua dengan `S1`:

```text
S1 = 72DC02F749796622
     XOR 317C54454D503031
     -------------------
     43A056B204295613
```

**State setelah absorbing A0:**

```text
S0 = 0D94FAC1EE957E88
S1 = 43A056B204295613
S2 = B8751469B2DB329B
S3 = 81F46F5E9B27F6F8
S4 = CB06DA2FD5C62A56
```

Selanjutnya jalankan Ascon-p[8].

**State setelah Ascon-p[8] pertama:**

```text
S0 = 097FCB51A742FEA7
S1 = BE69FA28352A61EF
S2 = 8AC9BD2BEC7145DD
S3 = C9E986A20B62B6E2
S4 = 00E7FDD4B68BF4AE
```

### 3.2 Absorbing padding AD

Karena panjang AD tepat 128-bit, terdapat blok padding tambahan:

\[
A_1 = 1 \parallel 0^{127}
\]

```text
A1 = 8000000000000000 | 0000000000000000
```

XOR dengan rate (`S0` dan `S1`):

```text
S0 = 097FCB51A742FEA7
     XOR 8000000000000000
     -------------------
     897FCB51A742FEA7

S1 = BE69FA28352A61EF
     XOR 0000000000000000
     -------------------
     BE69FA28352A61EF
```

**State setelah absorbing blok padding:**

```text
S0 = 897FCB51A742FEA7
S1 = BE69FA28352A61EF
S2 = 8AC9BD2BEC7145DD
S3 = C9E986A20B62B6E2
S4 = 00E7FDD4B68BF4AE
```

Jalankan Ascon-p[8] kembali.

**State setelah Ascon-p[8] kedua:**

```text
S0 = DA2D81649643DE55
S1 = E7472818AA47334E
S2 = BD31FA9C2B78385E
S3 = D74566E9D1BB705B
S4 = 10D5C4E8F1B65EAE
```

### 3.3 Domain separation

Setelah seluruh blok AD diproses, lakukan domain separation:

\[
S \leftarrow S \oplus (0^{319} \parallel 1)
\]

Operasi ini mengubah bit paling akhir state, yaitu LSB pada `S4`:

```text
S4 = 10D5C4E8F1B65EAE
     XOR 0000000000000001
     -------------------
     10D5C4E8F1B65EAF
```

**State akhir pemrosesan AD:**

```text
S0 = DA2D81649643DE55
S1 = E7472818AA47334E
S2 = BD31FA9C2B78385E
S3 = D74566E9D1BB705B
S4 = 10D5C4E8F1B65EAF
```

Sampai tahap ini, state dekripsi identik dengan state enkripsi karena key, nonce, dan AD yang digunakan sama.

---

## 4. Fase 3 — Pemrosesan Ciphertext dan Pembentukan Plaintext

Fase ini membedakan proses dekripsi dari enkripsi.

Penerima memiliki ciphertext:

```text
C = E81AAF51B600
```

Panjang ciphertext adalah 6 byte atau 48-bit. Karena rate Ascon berukuran 128-bit, ciphertext ini merupakan blok terakhir yang tidak penuh (*partial block*).

### 4.1 Mengambil state sebelum dekripsi

State yang diperoleh dari fase Associated Data:

```text
S0 = DA2D81649643DE55
S1 = E7472818AA47334E
S2 = BD31FA9C2B78385E
S3 = D74566E9D1BB705B
S4 = 10D5C4E8F1B65EAF
```

Rate terdiri dari `S0 || S1`, yaitu 128-bit pertama dari state. Karena ciphertext hanya 6 byte, digunakan 6 byte pertama dari rate untuk memperoleh plaintext.

### 4.2 XOR ciphertext dengan rate

Rumus dekripsi untuk bagian ciphertext yang tersedia:

\[
P_i = S[0:127] \oplus C_i
\]

Perhitungan pada 6 byte pertama:

```text
State rate (6 byte pertama):
DA 2D 81 64 96 43

Ciphertext:
E8 1A AF 51 B6 00

XOR:
-----------------
32 37 2E 35 20 43
```

Hasil XOR dalam hexadecimal:

```text
32372E352043
```

Konversi hexadecimal ke ASCII:

| Hex | Karakter |
|---|---|
| `32` | `2` |
| `37` | `7` |
| `2E` | `.` |
| `35` | `5` |
| `20` | Spasi |
| `43` | `C` |

**Plaintext yang diperoleh:**

```text
27.5 C
```

### 4.3 Memperbarui state menggunakan ciphertext

Setelah memperoleh plaintext, state harus diperbarui menggunakan ciphertext, bukan plaintext.

Karena blok terakhir hanya memiliki 6 byte, pembaruan state mengikuti panjang ciphertext dan aturan padding. Untuk contoh ini, enam byte pertama `S0` diganti dengan ciphertext, kemudian padding `80` di-XOR pada byte berikutnya.

```text
S0 sebelum:
DA 2D 81 64 96 43 DE 55

Ciphertext:
E8 1A AF 51 B6 00

Padding:
                  80
```

Perubahan byte ketujuh `S0`:

```text
DE XOR 80 = 5E
```

**State setelah pemrosesan ciphertext:**

```text
S0 = E81AAF51B6005E55
S1 = E7472818AA47334E
S2 = BD31FA9C2B78385E
S3 = D74566E9D1BB705B
S4 = 10D5C4E8F1B65EAF
```

Tidak ada Ascon-p[8] tambahan setelah blok terakhir yang tidak penuh ini. Setelah pembaruan partial block, proses langsung dilanjutkan ke finalisasi.

---

## 5. Fase 4 — Finalisasi dan Verifikasi Authentication Tag

Setelah plaintext diperoleh, penerima harus menghitung ulang authentication tag dan membandingkannya dengan tag yang diterima. Plaintext belum boleh dianggap valid sebelum verifikasi tag berhasil.

### 5.1 Key injection

Key yang digunakan kembali:

```text
K = 0001020304050607 | 08090A0B0C0D0E0F
       K1 (64-bit)          K2 (64-bit)
```

Key di-XOR ke bagian state sesuai operasi:

\[
S \leftarrow S \oplus (0^{128} \parallel K \parallel 0^{64})
\]

Dengan demikian, `S2` di-XOR dengan `K1`, sedangkan `S3` di-XOR dengan `K2`.

**XOR pada S2:**

```text
S2 = BD31FA9C2B78385E
     XOR 0001020304050607
     -------------------
     BD30F89F2F7D3E59
```

**XOR pada S3:**

```text
S3 = D74566E9D1BB705B
     XOR 08090A0B0C0D0E0F
     -------------------
     DF4C6CE2DDB67E54
```

**State setelah key injection:**

```text
S0 = E81AAF51B6005E55
S1 = E7472818AA47334E
S2 = BD30F89F2F7D3E59
S3 = DF4C6CE2DDB67E54
S4 = 10D5C4E8F1B65EAF
```

### 5.2 Menjalankan Ascon-p[12]

Seluruh state diproses menggunakan permutasi 12 ronde:

\[
S \leftarrow Ascon\text{-}p[12](S)
\]

**State setelah Ascon-p[12]:**

```text
S0 = 313DFB5B2E5BD730
S1 = 7E2FE65F80777D58
S2 = B85D289C8447131D
S3 = 276FDD6A0D52AB78
S4 = 6321D7480424DCEE
```

### 5.3 Menghitung ulang authentication tag

Tag dihitung dari gabungan `S3 || S4`, kemudian di-XOR dengan key:

\[
T' \leftarrow (S_3 \parallel S_4) \oplus K
\]

Gabungkan `S3` dan `S4`:

```text
S3 || S4
= 276FDD6A0D52AB78 || 6321D7480424DCEE

= 276FDD6A0D52AB786321D7480424DCEE
```

XOR dengan key:

```text
  276FDD6A0D52AB786321D7480424DCEE
XOR
  000102030405060708090A0B0C0D0E0F
  --------------------------------
  276EDF690957AD7F6B28DD430829D2E1
```

Tag hasil perhitungan ulang:

```text
T' = 276EDF690957AD7F6B28DD430829D2E1
```

### 5.4 Membandingkan authentication tag

Penerima membandingkan tag hasil perhitungan ulang (`T'`) dengan tag yang diterima (`T`).

| Komponen | Nilai |
|---|---|
| Tag diterima (T) | `276EDF690957AD7F6B28DD430829D2E1` |
| Tag hasil perhitungan (T') | `276EDF690957AD7F6B28DD430829D2E1` |
| Hasil perbandingan | Sama |

Karena kedua tag sama, data lolos verifikasi autentikasi dan integritas.

Jika kedua tag berbeda, proses dekripsi harus menghasilkan `FAIL` dan plaintext tidak boleh digunakan.

---

## 6. Rekapitulasi Perubahan State

Tabel berikut merangkum state pada titik-titik penting proses dekripsi.

| Tahapan | S0 | S1 | S2 | S3 | S4 |
|---|---|---|---|---|---|
| State awal | `00001000808C0001` | `0001020304050607` | `08090A0B0C0D0E0F` | `1011121314151617` | `18191A1B1C1D1E1F` |
| Setelah p[12] inisialisasi | `43DBBE84DEA402DE` | `72DC02F749796622` | `B8751469B2DB329B` | `81F56D5D9F22F0FF` | `C30FD024D9CB2459` |
| Setelah key injection inisialisasi | `43DBBE84DEA402DE` | `72DC02F749796622` | `B8751469B2DB329B` | `81F46F5E9B27F6F8` | `CB06DA2FD5C62A56` |
| Setelah absorbing AD A0 | `0D94FAC1EE957E88` | `43A056B204295613` | `B8751469B2DB329B` | `81F46F5E9B27F6F8` | `CB06DA2FD5C62A56` |
| Setelah p[8] pertama | `097FCB51A742FEA7` | `BE69FA28352A61EF` | `8AC9BD2BEC7145DD` | `C9E986A20B62B6E2` | `00E7FDD4B68BF4AE` |
| Setelah absorbing padding AD | `897FCB51A742FEA7` | `BE69FA28352A61EF` | `8AC9BD2BEC7145DD` | `C9E986A20B62B6E2` | `00E7FDD4B68BF4AE` |
| Setelah p[8] kedua | `DA2D81649643DE55` | `E7472818AA47334E` | `BD31FA9C2B78385E` | `D74566E9D1BB705B` | `10D5C4E8F1B65EAE` |
| Setelah domain separation | `DA2D81649643DE55` | `E7472818AA47334E` | `BD31FA9C2B78385E` | `D74566E9D1BB705B` | `10D5C4E8F1B65EAF` |
| Setelah pemrosesan ciphertext | `E81AAF51B6005E55` | `E7472818AA47334E` | `BD31FA9C2B78385E` | `D74566E9D1BB705B` | `10D5C4E8F1B65EAF` |
| Setelah key injection finalisasi | `E81AAF51B6005E55` | `E7472818AA47334E` | `BD30F89F2F7D3E59` | `DF4C6CE2DDB67E54` | `10D5C4E8F1B65EAF` |
| Setelah p[12] finalisasi | `313DFB5B2E5BD730` | `7E2FE65F80777D58` | `B85D289C8447131D` | `276FDD6A0D52AB78` | `6321D7480424DCEE` |

---

## 7. Perbandingan Alur Enkripsi dan Dekripsi

| Tahapan | Enkripsi | Dekripsi |
|---|---|---|
| Inisialisasi | Membentuk state dan menjalankan p[12] | Sama |
| Associated Data | Absorbing AD dan p[8] | Sama |
| Pemrosesan data | Plaintext → Ciphertext | Ciphertext → Plaintext |
| Pembaruan state | Menggunakan ciphertext | Menggunakan ciphertext |
| Finalisasi | Menghasilkan authentication tag | Menghitung ulang dan memverifikasi tag |

Perbedaan utama terletak pada pemrosesan data:

**Enkripsi:**

\[
C_i = S[0:127] \oplus P_i
\]

**Dekripsi:**

\[
P_i = S[0:127] \oplus C_i
\]

Keduanya memperbarui state menggunakan ciphertext. Pada finalisasi, enkripsi menghasilkan tag, sedangkan dekripsi menghitung ulang tag untuk dibandingkan dengan tag yang diterima.

---

## 8. Hasil Dekripsi

| Output | Nilai |
|---|---|
| Ciphertext input | `E81AAF51B600` |
| Authentication Tag input | `276EDF690957AD7F6B28DD430829D2E1` |
| Plaintext hasil XOR | `32372E352043` |
| Plaintext ASCII | `27.5 C` |
| Authentication Tag hasil perhitungan | `276EDF690957AD7F6B28DD430829D2E1` |
| Status verifikasi | Cocok |

Bentuk ringkas proses:

```text
Ciphertext + Tag + Key + Nonce + AD
                  |
                  v
             Inisialisasi
                  |
                  v
              Ascon-p[12]
                  |
                  v
              Key Injection
                  |
                  v
        Pemrosesan Associated Data
                  |
                  v
               Ascon-p[8]
                  |
                  v
           Domain Separation
                  |
                  v
        Pemrosesan Ciphertext
                  |
                  v
             Plaintext
                  |
                  v
              Finalisasi
                  |
                  v
              Ascon-p[12]
                  |
                  v
       Hitung Ulang Authentication Tag
                  |
                  v
          Bandingkan Tag (T' == T)
                  |
             +----+----+
             |         |
            Sama     Berbeda
             |         |
             v         v
       Terima Data    FAIL
```

---

## 9. Catatan Penting

1. Key tidak dikirim bersama paket komunikasi. Pengirim dan penerima harus memiliki key yang sama melalui mekanisme distribusi atau provisioning key yang aman.
2. Nonce boleh diketahui pihak lain, tetapi tidak boleh digunakan berulang dengan key yang sama.
3. Associated Data tidak dienkripsi, tetapi ikut dilindungi oleh autentikasi. Penerima harus memasukkan AD yang sama saat dekripsi.
4. State Ascon berukuran 320-bit dan terdiri dari lima word 64-bit (`S0` sampai `S4`).
5. `p[8]` dan `p[12]` menunjukkan jumlah ronde permutasi yang digunakan.
6. Plaintext hasil dekripsi tidak boleh digunakan sebelum authentication tag berhasil diverifikasi.
7. Perhitungan numerik pada dokumen ini mengikuti contoh enkripsi yang diberikan dan belum divalidasi ulang terhadap test vector resmi.

