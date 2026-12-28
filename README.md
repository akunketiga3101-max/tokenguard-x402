# TokenGuard x402 (v2 Deploy-Ready)

Versi ini sudah dilengkapi:
1. **Halaman web scanner** langsung di `/` (bukan cuma teks JSON mentah).
2. **Verifikasi & Settlement `x402` penuh** (`/verify` + `/settle`) dengan default `MOCK_PAYMENT=false`.
3. File deploy otomatis untuk **Render** (`render.yaml`) dan **Vercel** (`vercel.json`).

## Cara Meng-online-kan (Gratis via GitHub + Render)
1. Buat repository baru di **GitHub**, lalu upload seluruh isi folder ini (jangan upload file `.env`).
2. Buka **render.com** (login dengan GitHub) → klik **New** → **Blueprint** → pilih repository tadi.
3. Masukkan **`PAY_TO_ADDRESS`** dengan alamat dompet penerima USDC Anda (`0x...`).
4. Klik **Apply** → tunggu 2–3 menit sampai URL publik aktif (contoh: `https://tokenguard-x402.onrender.com`).

## Uang asli (Base Mainnet): BELUM didukung
`https://x402.org/facilitator` hanya untuk testnet. Mainnet butuh facilitator produksi (mis. Coinbase CDP, dengan API key)
dan tambahan kode autentikasi. Mengubah environment variable saja tidak cukup.

## Catatan
Halaman `/` hanya menampilkan tagihan HTTP 402; belum bisa membayar dari browser. Pembayaran dilakukan oleh klien x402.
