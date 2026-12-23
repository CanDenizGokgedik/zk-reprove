# Bellek

Apple M1, 16 GB, 8 thread. `memory` örneği 1 KiB ve üstündeki canlı bellek ayırmalarını sayar; anahtar üretimi,
serbest bırakılmış sayfalar ve dosya önbelleği dahil değildir. "Hazır" sütunu proof başlamadan önce tutulan SRS,
proving key ve tanığı, "tepe" sütunu proof sırasındaki en yüksek değeri gösterir.

## Merkle üyelik devresi

| k | SRS bellekte: hazır | tepe | SRS diskten: hazır | tepe | Tepe farkı |
|---|---|---|---|---|---|
| 14 | 56,7 MB | 71,8 MB | 54,7 MB | 70,0 MB | -%3 |
| 16 | 226,7 MB | 287,1 MB | 218,4 MB | 278,8 MB | -%3 |
| 18 | 906,6 MB | 1147,8 MB | 873,1 MB | 1114,4 MB | -%3 |
| 20 | 3625,5 MB | 4590,3 MB | 3491,3 MB | 4456,2 MB | -%3 |

## Yapay test devresi

| k | SRS bellekte: hazır | tepe | SRS diskten: hazır | tepe | Tepe farkı |
|---|---|---|---|---|---|
| 14 | 24,2 MB | 40,9 MB | 22,1 MB | 39,7 MB | -%3 |
| 16 | 96,6 MB | 163,3 MB | 88,3 MB | 155,1 MB | -%5 |
| 18 | 386,1 MB | 652,5 MB | 352,6 MB | 619,2 MB | -%5 |

## Sonuç

**SRS'i diskten okumak bu devrelerde belleği neredeyse azaltmıyor.** k = 16'da proof'u yaklaşık %70 yavaşlattığı
için (bkz. [resume.md](resume.md)) bugünkü hâliyle tek başına değmez.

SRS yalnızca `2 * n * 64` byte'tır (k = 18'de 34 MB). Asıl yer proving key'de. Merkle devresinde 6 sabit sütun,
2 permütasyon sütunu ve l0, l_last, l_active polinomlarının genişletilmiş alandaki değerleri saklanır: 11 polinom,
her biri `8 * n * 32` byte. k = 18'de toplam 738 MB eder; hazır belleğin %81'i.

Quotient artık coset coset hesaplandığı için bu değerlerin hepsini birden tutmak gerekmiyor. Her coset için gereken
`n` değer, proving key'de zaten duran katsayılardan bir FFT ile üretilebilir. Bu henüz yapılmadı; ek FFT'lerin
süreye etkisi ölçülmeli.

```bash
cargo run --release -p reprove-halo2 --example memory merkle 14 16 18
```
