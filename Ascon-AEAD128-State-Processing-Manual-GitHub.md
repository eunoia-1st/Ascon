# Ascon-AEAD128 — Proses State dari Inisialisasi hingga Finalisasi

Dokumen ini berfokus pada **perubahan internal state 320-bit** selama proses enkripsi Ascon-AEAD128. Pembahasan disusun sebagai urutan perhitungan: state awal, hasil permutasi, XOR, perubahan state, ciphertext, hingga authentication tag.

> **Catatan:** Nilai input, state antara, dan hasil numerik di bawah mengikuti contoh pada catatan sumber. Dokumen ini merapikan alur penyajian dan memusatkan pembahasan pada perubahan state; angka-angka tersebut belum divalidasi ulang terhadap test vector resmi.

## Daftar Isi

- [1. Parameter dan Input Contoh](#1-parameter-dan-input-contoh)
- [2. Fase 1 — Inisialisasi](#2-fase-1--inisialisasi)
  - [2.1 Membentuk state awal](#21-membentuk-state-awal)
  - [2.2 Menjalankan Ascon-p[12]](#22-menjalankan-ascon-p12)
  - [2.3 Key injection](#23-key-injection)
- [3. Fase 2 — Pemrosesan Associated Data](#3-fase-2--pemrosesan-associated-data)
- [4. Fase 3 — Pemrosesan Plaintext dan Pembentukan Ciphertext](#4-fase-3--pemrosesan-plaintext-dan-pembentukan-ciphertext)
- [5. Fase 4 — Finalisasi dan Pembentukan Authentication Tag](#5-fase-4--finalisasi-dan-pembentukan-authentication-tag)
- [6. Rekapitulasi Perubahan State](#6-rekapitulasi-perubahan-state)
- [7. Hasil Enkripsi](#7-hasil-enkripsi)
- [8. Data yang Dikirim antar End-Device](#8-data-yang-dikirim-antar-end-device)
- [Catatan](#catatan)

---

---

## 1. Parameter dan Input Contoh

| Parameter | Nilai |
|---|---|
| IV | `00001000808C0001` |
| Key (K) | `000102030405060708090A0B0C0D0E0F` |
| Nonce (N) | `101112131415161718191A1B1C1D1E1F` |
| Associated Data (AD) | `NODE01\|V1\|TEMP01` |
| Plaintext (P) | `27.5 C` |

Key dan nonce masing-masing 128-bit. State Ascon berukuran 320-bit dan dibagi menjadi lima word 64-bit:

| Word | Isi awal | Nilai |
|---|---|---|
| `S0` | IV | `00001000808C0001` |
| `S1` | 64-bit pertama K | `0001020304050607` |
| `S2` | 64-bit kedua K | `08090A0B0C0D0E0F` |
| `S3` | 64-bit pertama N | `1011121314151617` |
| `S4` | 64-bit kedua N | `18191A1B1C1D1E1F` |

Pembagian state:
- **Rate:** `S0 || S1` (128-bit).
- **Capacity:** `S2 || S3 || S4` (192-bit).

---

## 2. Fase 1 — Inisialisasi

### 2.1 Membentuk state awal

State dibentuk dengan menggabungkan IV, key, dan nonce:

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

Seluruh state diproses menggunakan permutasi 12 ronde. Setiap ronde menjalankan tiga lapisan secara berurutan:

```text
State masuk
   |
   v
Constant Addition (pC)
   |
   v
Substitution (pS)
   |
   v
Linear Diffusion (pL)
   |
   v
State hasil ronde
```

Contoh lapisan pertama pada ronde pertama, **Constant Addition**:

\[
S_2 \leftarrow S_2 \oplus c_i
\]

```text
S2        = 08090A0B0C0D0E0F
Konstanta = 00000000000000F0
            ----------------
XOR       = 08090A0B0C0D0EFF
```

Setelah `pC`, state diteruskan ke `pS`, lalu `pL`. Urutan tersebut dilakukan sampai 12 ronde selesai.

**State setelah Ascon-p[12]** (sesuai contoh sumber):

```text
S0 = 43DBBE84DEA402DE
S1 = 72DC02F749796622
S2 = B8751469B2DB329B
S3 = 81F56D5D9F22F0FF
S4 = C30FD024D9CB2459
```

### 2.3 Key injection

Key kemudian di-XOR ke 128-bit terakhir state:

\[
S \leftarrow S \oplus (0^{192} \parallel K)
\]

Artinya hanya `S3` dan `S4` yang berubah.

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

Associated Data contoh:

```text
NODE01|V1|TEMP01
```

Representasi hexadecimal:

```text
4E 4F 44 45 30 31 7C 56 31 7C 54 45 4D 50 30 31
```

Panjang data tepat 16 byte atau 128-bit. Data dibagi menjadi dua bagian 64-bit untuk di-XOR dengan `S0` dan `S1`.

### 3.1 Blok AD pertama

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

### 3.2 Blok padding AD

Karena panjang AD tepat 128-bit, masih ada blok terakhir kosong. Blok kosong tersebut diberi padding:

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

Setelah seluruh blok AD diproses, lakukan:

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

---

## 4. Fase 3 — Pemrosesan Plaintext dan Pembentukan Ciphertext

Plaintext contoh:

```text
27.5 C
```

Konversi ASCII ke hexadecimal:

| Karakter | Hex |
|---|---|
| `2` | `32` |
| `7` | `37` |
| `.` | `2E` |
| `5` | `35` |
| spasi | `20` |
| `C` | `43` |

Sehingga:

\[
P = \texttt{32372E352043}
\]

Panjang plaintext adalah 6 byte atau 48-bit.

### 4.1 Padding plaintext

Plaintext dilengkapi dengan satu bit `1`, kemudian bit `0` hingga mencapai 128-bit:

\[
pad(P,128) = P \parallel 1 \parallel 0^{79}
\]

Hasil padding:

```text
32372E35204380000000000000000000
```

Dibagi menjadi dua word 64-bit:

```text
32372E3520438000 | 0000000000000000
       bagian 1          bagian 2
```

### 4.2 XOR plaintext dengan rate

State masuk dari fase AD:

```text
S0 = DA2D81649643DE55
S1 = E7472818AA47334E
S2 = BD31FA9C2B78385E
S3 = D74566E9D1BB705B
S4 = 10D5C4E8F1B65EAF
```

XOR bagian pertama plaintext yang sudah di-padding dengan `S0`:

```text
S0 = DA2D81649643DE55
     XOR 32372E3520438000
     -------------------
     E81AAF51B6005E55
```

XOR bagian kedua dengan `S1`:

```text
S1 = E7472818AA47334E
     XOR 0000000000000000
     -------------------
     E7472818AA47334E
```

**State setelah XOR plaintext:**

```text
S0 = E81AAF51B6005E55
S1 = E7472818AA47334E
S2 = BD31FA9C2B78385E
S3 = D74566E9D1BB705B
S4 = 10D5C4E8F1B65EAF
```

### 4.3 Mengambil ciphertext

Panjang plaintext hanya 48-bit, sehingga ciphertext yang diambil juga 48-bit dari bagian rate setelah XOR:

```text
S0 = E81AAF51B6005E55
S1 = E7472818AA47334E

48-bit pertama:
E8 1A AF 51 B6 00
```

**Ciphertext:**

```text
E81AAF51B600
```

Panjang ciphertext tetap sama dengan plaintext, yaitu 6 byte.

**State akhir pemrosesan plaintext:**

```text
S0 = E81AAF51B6005E55
S1 = E7472818AA47334E
S2 = BD31FA9C2B78385E
S3 = D74566E9D1BB705B
S4 = 10D5C4E8F1B65EAF
```

---

## 5. Fase 4 — Finalisasi dan Pembentukan Authentication Tag

State masuk finalisasi adalah state akhir pemrosesan plaintext:

```text
S0 = E81AAF51B6005E55
S1 = E7472818AA47334E
S2 = BD31FA9C2B78385E
S3 = D74566E9D1BB705B
S4 = 10D5C4E8F1B65EAF
```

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

### 5.3 Membentuk authentication tag

Tag diambil dari gabungan `S3 || S4`, kemudian di-XOR dengan key 128-bit:

\[
T \leftarrow (S_3 \parallel S_4) \oplus K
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
⊕ 000102030405060708090A0B0C0D0E0F
  --------------------------------
  276EDF690957AD7F6B28DD430829D2E1
```

**Authentication Tag:**

```text
276EDF690957AD7F6B28DD430829D2E1
```

---

## 6. Rekapitulasi Perubahan State

Tabel berikut merangkum state pada titik-titik penting proses enkripsi.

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
| Setelah XOR plaintext | `E81AAF51B6005E55` | `E7472818AA47334E` | `BD31FA9C2B78385E` | `D74566E9D1BB705B` | `10D5C4E8F1B65EAF` |
| Setelah key injection finalisasi | `E81AAF51B6005E55` | `E7472818AA47334E` | `BD30F89F2F7D3E59` | `DF4C6CE2DDB67E54` | `10D5C4E8F1B65EAF` |
| Setelah p[12] finalisasi | `313DFB5B2E5BD730` | `7E2FE65F80777D58` | `B85D289C8447131D` | `276FDD6A0D52AB78` | `6321D7480424DCEE` |

---

## 7. Hasil Enkripsi

| Output | Nilai |
|---|---|
| Ciphertext | `E81AAF51B600` |
| Authentication Tag | `276EDF690957AD7F6B28DD430829D2E1` |

Bentuk ringkas proses:

```text
IV || Key || Nonce
        |
        v
   Initial State
        |
        v
     Ascon-p[12]
        |
        v
   Key Injection
        |
        v
   Associated Data
        |
        v
     Ascon-p[8]
        |
        v
 Domain Separation
        |
        v
     Plaintext
        |
        v
  Ciphertext Output
        |
        v
   Key Injection
        |
        v
     Ascon-p[12]
        |
        v
 Authentication Tag
```

## 8. Data yang Dikirim antar End-Device

Key tidak dikirim melalui paket komunikasi. Pengirim dan penerima harus sudah memiliki key yang sama melalui mekanisme distribusi atau provisioning key yang aman.

| Komponen | Dikirim? | Keterangan |
|---|---|---|
| Key (K) | Tidak | Harus tersedia pada pengirim dan penerima |
| Nonce (N) | Ya | Nilai unik untuk setiap enkripsi dengan key yang sama |
| Associated Data (A) | Ya | Data autentikasi yang tidak dienkripsi |
| Plaintext (P) | Tidak secara langsung | Diubah menjadi ciphertext |
| Ciphertext (C) | Ya | Hasil enkripsi plaintext |
| Authentication Tag (T) | Ya | Digunakan untuk verifikasi autentikasi dan integritas |

\[
(K,N,A,P) \xrightarrow{Encryption} (C,T)
\]

Pada sisi penerima:

\[
(K,N,A,C,T) \xrightarrow{Decryption} P
\]

---

## Catatan

1. Nonce bukan password dan bukan pengganti key. Nonce boleh diketahui pihak lain, tetapi tidak boleh digunakan berulang dengan key yang sama.
2. `S0` sampai `S4` masing-masing merepresentasikan word 64-bit; seluruh state berukuran 320-bit.
3. Notasi `p[8]` dan `p[12]` menunjukkan jumlah ronde permutasi yang digunakan pada titik proses terkait.
