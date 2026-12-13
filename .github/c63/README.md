# RMX2030EX_11_C.63 • C7.2 sampai C8.2

Khusus Realme 5i project 19743, Android 10, eMMC, kernel 4.14.117-perf+.
Build diagnostik ini memakai perilaku futex lama. Jangan flash, jangan gunakan harian.
Audit C7.4 tetap wajib sebelum penggunaan jangka panjang.

## C7.2 — Buat kit uji

Pilih mode `abi-combined` pada workflow Build RMX2030 Kernel. Contoh PowerShell dari repo:

```powershell
gh workflow run build.yml --ref master -f mode=abi-combined
```

Unduh hanya artifact `rmx2030-abi-combined-ram-<nomor>-<attempt>` dari run sukses di repo sendiri.
Ekstrak ke direktori baru. Cocokkan commit dan tag dengan GitHub. SHA-256 dalam manifest
mendeteksi perubahan file lokal, tetapi tidak mengautentikasi sumber kit.
Gunakan skrip dari commit yang sama. Jangan unggah boot pribadi ke CI.

Kit terbit setelah cek DWARF inode.o dan futex.o (632 byte, offset 352/360/392/576/624),
927 impor unik dari 38 modul, sertifikat publik vendor, MODULE_SIG_FORCE,
driver gauge dan ADC API 28, SHA-256 DTB dan overlay, serta kebersihan checkout.
Patch inode hanya di worktree sementara. Sisa CRC dilaporkan tanpa klasifikasi tambahan.
RTIC INCOMPLETE dapat muncul pada run sukses. Itu belum memberi izin untuk boot.

## C8.1 — Validasi lokal dengan Python 3.9+ dan PowerShell

Buka PowerShell di folder kit. Simpan backup original di direktori induk.
Gunakan backup Magisk yang berisi **boot sebelum patch**, atau hasil dekompresinya.
Jangan pakai dump boot aktif, bootc63.img lama atau recovery.
Pindahkan berkas hasil lama terlebih dahulu. Skrip tidak menimpanya.

```powershell
$original = '..\RMX2030_C63_boot_original.img.gz'
$tag = Read-Host 'Tag C63-<run_id>-<attempt> dari summary tanpa tanda #'
py -3 .\repack.py reference $original
if ($LASTEXITCODE -ne 0) { throw 'Referensi salah' }
py -3 .\repack.py pack $original --tag $tag
if ($LASTEXITCODE -ne 0) { throw 'STOP C8.1' }
py -3 .\repack.py verify $original --tag $tag
if ($LASTEXITCODE -ne 0) { throw 'STOP C8.1' }
Get-FileHash .\boot-test.img -Algorithm SHA256
```

Skrip mengecek SHA-256 seluruh image original 64 MiB, lalu menguji rekonstruksi payload
asli 13.455.360 byte. Header v1 1.648 byte, page 4.096, cmdline, alamat, versi OS,
ramdisk kosong dan second kosong dipertahankan. Ukuran kernel dan SHA-1 ID dihitung
ulang. Kernel ARM64 berada dalam satu stream gzip. Empat DTB hardware tetap identik
dalam urutan 19632, 19631, 19743, generic. Overlay indeks 3 diverifikasi terpisah
dan tidak ditambahkan ke image. Partisi dtbo yang sedang dipakai tidak diubah.

### Opsi A untuk uji RAM

Referensi original tetap wajib mempunyai lima FDT. Jika kit tidak berisi RTIC
dan audit mengonfirmasi tidak ada object, marker, DTS dan DTB RTIC, perintah
`pack` dan `verify` otomatis memakai empat DTB hardware. Periksa pesan
`OPTION A / RAM ONLY` serta SHA-256 indeks 0–3. Hanya FDT metadata RTIC
173 byte di posisi terakhir yang dihilangkan dari daftar. Hasil ini berbeda
dari susunan lengkap vendor. Verifikasi menolak FDT ekstra dan perubahan urutan.
Bila kit menyediakan RTIC baru, skrip memeriksa ikatannya dengan kernel baru.
RTIC tidak valid atau bukti yang tidak konsisten menghentikan proses.
Jangan menghapus berkas kit atau menyalin metadata lama.

Output RAM hanya
memuat payload Android yang disejajarkan ke page. Signature AVB dan footer partisi
original tidak berlaku untuk kernel baru dan tidak disalin. Pemeriksaan struktur
tidak menjamin bootloader menerima image. Jangan ubah vbmeta atau status kunci.

## C8.2 — Hanya setelah C8.1 lulus

1. Cadangkan data internal ke PC dan uji buka beberapa file cadangan. Siapkan
   baterai cukup, kabel stabil, ADB terotorisasi, serta cara reboot paksa yang
   sudah diketahui. Boot RAM tidak menulis image ke partisi boot, tetapi Android
   tetap bisa menulis /data. DWARF tidak menjamin integritas filesystem.
2. Rekam kondisi awal dari Android normal. Simpan output ini di PC.

```powershell
adb shell uname -a | Set-Content .\before-uname.txt
adb shell cat /proc/modules | Set-Content .\before-modules.txt
adb shell dumpsys battery | Set-Content .\before-battery.txt
adb shell cat /proc/sys/kernel/random/boot_id | Set-Content .\before-id.txt
```

3. Pastikan hanya satu perangkat tersambung. Masuk bootloader, periksa identitas
   perangkat di fastboot. Jika berbeda atau kosong, berhenti.

```powershell
adb reboot bootloader
fastboot devices
```

4. Sesudah identitas dan hasil verify cocok, nyalakan timer eksternal maksimal
   **5 menit sejak perintah boot**. Target uji 2–3 menit. Jangan gunakan flash.

```powershell
fastboot boot .\boot-test.img
```

5. Jika unduhan ditolak atau perangkat reboot sendiri, catat pesan dan hentikan uji.
   Setelah homescreen tampil dan ADB kembali, periksa identitas sebelum menilai hasil.
   Gunakan sesi PowerShell yang sama. Jangan menunggu ADB tanpa batas.

```powershell
adb shell uname -a | Tee-Object -FilePath .\test-uname.txt
$version = adb shell uname -v
if ($LASTEXITCODE -ne 0 -or "$version" -notlike "#$tag *") {
    adb reboot
    throw 'Build uji tidak terkonfirmasi'
}
adb shell getprop sys.boot_completed
adb shell cat /proc/sys/kernel/random/boot_id | Set-Content .\test-id.txt
adb shell cat /proc/modules | Set-Content .\test-modules.txt
adb shell lsmod | Set-Content .\test-lsmod.txt
adb shell dmesg 2>&1 | Set-Content .\test-dmesg.txt
adb shell logcat -b kernel -d 2>&1 | Set-Content .\test-kernel-log.txt
adb shell dumpsys battery | Tee-Object -FilePath .\test-battery.txt
Compare-Object (Get-Content .\before-modules.txt | ForEach-Object { ($_ -split ' ')[0] }) (Get-Content .\test-modules.txt | ForEach-Object { ($_ -split ' ')[0] })
Select-String -Path .\test-dmesg.txt,.\test-kernel-log.txt -Pattern 'disagrees about version|unknown symbol|invalid module format|verification failed|key was rejected|required key not available|permission denied|operation not permitted'
```

6. Periksa homescreen stabil, sys.boot_completed=1, modul wlan dan audio yang aktif
   saat baseline, koneksi Wi-Fi nyata, pemutaran audio dan mikrofon. Periksa perubahan
   status pengisian saat kabel dilepas dan disambung kembali, serta level dan suhu
   baterai yang wajar. Hentikan jika ada anomali. Boot original tanpa Magisk mungkin
   tidak menyediakan su. Log ditolak, kosong atau terpotong berarti bukti terbatas.
   Jangan simpulkan signature atau CRC lulus jika bukti tidak tersedia.
7. Periksa ulang identitas dan reboot segera setelah pengambilan data. Bila ADB
   terputus atau hang, gunakan reboot paksa yang sudah diketahui sebelum batas waktu.
   Jangan menunggu log atau pengujian lengkap melewati batas.

```powershell
adb shell uname -v
adb shell cat /proc/sys/kernel/random/boot_id
adb reboot
```

8. Setelah Android normal kembali, bandingkan `adb shell uname -a` dengan
   before-uname.txt. Boot ID selama uji harus tetap sama. Reboot kembali memuat
   boot yang terpasang, yang pada perangkat ini sebelumnya dipatch Magisk.
   Fastboot OKAY saja tidak membuktikan kernel uji berjalan. Jika boot gagal
   setelah validasi struktur, aktifkan C7.6 kembali dan periksa jalur pemulihan.
   Jangan otomatis melanjutkan ke flash.

## C9 dan C10

Pantau perubahan ABI dan layout VFS/inode secara terpisah. Utamakan penyimpanan
state tambahan di luar struct vendor jika memungkinkan. Menyembunyikan field dari
genksyms tidak menjaga offset runtime. Ulangi DWARF, cek modul dan tes hardware
sebelum menyimpulkan kompatibilitas.
