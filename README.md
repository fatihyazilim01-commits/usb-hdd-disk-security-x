# USB HDD DISK SECURITY X

**Windows 7 SP1 – Windows 11** uyumlu, tek `.exe` olarak USB ve harici HDD içinden çalışabilen, modern koyu temalı Rust koruma ve bütünlük aracı.

## Özellikler

- **Tek Tıkla Koruma / Bakım Modu (Salt-Okunur Kalkan):**
  - **GPT Diskler (UEFI Format USB, Ventoy GPT, Program HDD):** `GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY` bayrağını doğrudan bölüm tablosuna yazar. Disk başka bir Windows 7–11 bilgisayara takıldığında dahi otomatik salt-okunur bağlanır; Windows Defender arşivinizdeki araçları silemez, virüsler dosya yazamaz.
  - **MBR Diskler:** `IOCTL_DISK_SET_DISK_ATTRIBUTES` ile yerel salt-okunur koruma ve NTFS disklerde isteğe bağlı kök izin kilidi (`SetNamedSecurityInfoW`) uygular.
- **Format USB & Multiboot (Çoklu Bölüm) Dostu:**
  - Çift/çoklu bölümlü (**FAT32 + NTFS / exFAT**, **Ventoy**, **Rufus `UEFI_NTFS`**) multiboot USB ve HDD'lerde fiziksel diskteki tüm bölümleri haritalar.
  - Tek tıkla diskin tüm kilitlemeye uygun bölümlerini (**FAT32 + NTFS**) birlikte koruyabilir veya GPT disklerde sadece veri/arşiv bölümünü Bakım Moduna alabilirsiniz.
  - `C:\` sistem diski, sistemle aynı fiziksel disk, `EFI` / `MSR` / `VTOYEFI` / `UEFI_NTFS` önyükleme yardımcı bölümleri asla kilitlenmez; resmi Windows Kurulum `autorun.inf` dosyalarına dokunulmaz.
- **BLAKE3 Bütünlük İmzalama & Doğrulama:** Diski kilitlemeden önce tüm dosyaların BLAKE3 özetini alır; müşteriden döndüğünde değiştirilen, eklenen veya silinen dosyaları anında yakalar.
- **Kısayol Virüsü & Autorun Temizleyici:** Gizlenen (`Hidden + System`) gerçek klasörleri geri görünür yapar; şüpheli `.lnk`, `.vbs`, `.scr`, `autorun.inf` kalıntılarını güvenli karantinaya alır.
- **Yönetici PIN Koruması:** İsteğe bağlı tuzlu SHA-256 PIN ile koruma kaldırma işlemini kilitler.
- **GitHub Releases Otomatik Güncelleyici:** Yerleşik WinHTTP istemcisi ile GitHub Releases üzerinden yeni sürüm kontrolü yapar, `SHA256SUMS.txt` doğrulamasıyla güvenli güncelleme uygular.
- **Temiz Kod & Sıfır Alt Süreç:** `cmd.exe`, `powershell.exe` veya `diskpart.exe` çalıştırmaz; yalnızca belgeli Win32 API'lerini kullanır. Statik CRT (`/MT`) ve `/SWAPRUN:REMOVABLE` ile derlenir.

## Derleme (Windows 7–11 Uyumlu)

Gereksinimler:
- **Rust `1.77.2`** (`x86_64-pc-windows-msvc` — Windows 7 uyumluluğu için son resmi Tier-1 sürüm)
- **Visual Studio 2022 C++ Build Tools** + **Windows SDK**

```powershell
cargo test
cargo build --release
```

Çıktı dosyası: `target\release\UsbHddDiskSecurityX.exe`

## GitHub Üzerinden Otomatik Güncelleme Ayarı

1. Varsayılan güncelleme kaynağı `fatihyazilim01-commits/usb-hdd-disk-security-x` olarak ayarlıdır; dilerseniz uygulama içindeki **Güncelle** butonundan kendi GitHub `Kullanıcı Adı` ve `Depo Adı` bilginizi değiştirebilirsiniz.
2. Yeni sürüm yayınlamak için etiket (tag) oluşturun:
   ```bash
   git tag v1.0.1
   git push origin v1.0.1
   ```
   `.github/workflows/release.yml` otomatik olarak `UsbHddDiskSecurityX.exe` ve `SHA256SUMS.txt` dosyalarını GitHub Release'e yükler.
