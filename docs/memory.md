# Bellek

Apple M1, 16 GB, 8 thread. `memory` örneği 1 KiB ve üstündeki canlı bellek ayırmalarını sayar; anahtar üretimi,
serbest bırakılmış sayfalar ve dosya önbelleği dahil değildir. "Hazır" sütunu proof başlamadan önce tutulan SRS,
proving key ve tanığı, "tepe" sütunu proof sırasındaki en yüksek değeri gösterir.

## Merkle üyelik devresi

SRS bellekte:

| k | Önce: hazır | Önce: tepe | Şimdi: hazır | Şimdi: tepe | Tepe farkı |
|---|---|---|---|---|---|
| 14 | 56,7 MB | 71,8 MB | 10,6 MB | 25,7 MB | -%64 |
| 16 | 226,7 MB | 287,1 MB | 42,2 MB | 102,6 MB | -%64 |
| 18 | 906,6 MB | 1147,8 MB | 168,4 MB | 409,7 MB | -%64 |
| 20 | 3625,5 MB | 4590,3 MB | 672,7 MB | 1637,5 MB | -%64 |

SRS diskten okununca tepe değer:

| k | Önce | Şimdi | Şimdi, SRS'i bellekte tutmaya göre |
|---|---|---|---|
| 14 | 70,0 MB | 23,9 MB | -%7 |
| 16 | 278,8 MB | 94,3 MB | -%8 |
| 18 | 1114,4 MB | 376,3 MB | -%8 |
| 20 | 4456,2 MB | 1503,4 MB | -%8 |

## Yapay test devresi

SRS bellekte:

| k | Önce: tepe | Şimdi: tepe | Tepe farkı |
|---|---|---|---|
| 14 | 40,9 MB | 24,1 MB | -%41 |
| 16 | 163,3 MB | 96,1 MB | -%41 |
| 18 | 652,5 MB | 384,0 MB | -%41 |

## Ne değişti

"Önce" sürümünde proving key; sabit sütunların, permütasyon sütunlarının ve l0, l_last, l_active polinomlarının
genişletilmiş alandaki değerlerini saklıyordu. Merkle devresinde bu 11 polinom, her biri `8 * n * 32` byte demekti:
k = 18'de 738 MB, hazır belleğin %81'i.

Quotient coset coset hesaplandığı için bu değerler artık saklanmıyor. Her coset için gereken `n` değer, proving
key'deki katsayılardan üretilip o parça bitince bırakılıyor (`ProvingKey::values_on`). l_last ve l_active, l0'ın
kaydırılmış hâllerinden hesaplanıyor; onlar için ayrı FFT ve ayrı saklama gerekmiyor.

Proof değişmedi. Proving key dosyasının biçimi de aynı: iki devrede (k = 11 ve 8) iki dosya biçiminde de önceki sürümle
byte byte aynı dosya çıktı. Dosya bu yüzden hâlâ büyük; genişletilmiş değerler yazarken hesaplanıyor, okurken atlanıyor.

## Bedeli

k = 14'te, önceki sürümle dönüşümlü çalıştırılan proof süresinin ortancası:

| | 1 thread | 8 thread |
|---|---|---|
| Merkle | 1758 → 1951 ms (+%11) | 429 → 477 ms (+%11) |
| Yapay devre | 1550 → 1709 ms (+%10) | 424 → 458 ms (+%8) |

Daha büyük k'de iki sürüm dönüşümlü ölçülmedi. Ayrı oturumlardaki ölçümler k = 16'da 1683'e karşı 1890 ms, k = 18'de 6413'e
karşı 7272 ms verdi (+%12 ve +%13); oturum farkı da buna dahil. Bu sürümün süreleri: [resume.md](resume.md).

```bash
cargo run --release -p reprove-halo2 --example memory merkle 14 16 18
```
