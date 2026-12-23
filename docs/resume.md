# Checkpoint ve resume

## Nasıl çalışıyor

Bellek içi KZG prover'ı commitment'ları MSM motoru (`MsmAccel`) üzerinden, sırayla hesaplar. Maskeler konum
indeksli olduğu için n'inci çağrının girdisi aynı işin her çalışmasında aynıdır. `ResumableMsm` bu motoru sarar:

1. Her commitment'ı hesapladıktan sonra checkpoint'e ekler ve dosyayı atomik olarak yeniler.
2. Devam ederken prover baştan çalışır; witness, maskeler, polinomlar ve transcript yeniden türetilir.
3. n'inci çağrıda polinomun etiketi (anahtarlı hash) yeniden hesaplanır. Kayıttakiyle aynıysa MSM atlanır.
   Değilse o kayıt ve sonrası atılır, commitment yeniden hesaplanır.

Commitment'lar için halo2 prover'ında değişiklik yapılmadı. Transcript kaydına da gerek kalmadı: commitment'lar aynı olduğu
için transcript kendiliğinden aynı çıkar.

### Quotient, parça parça

Commitment'lardan sonra en pahalı adım quotient polinomu h(X)'tir. Eskiden tek parça hesaplanıyordu ve ortasında
kesilirse baştan başlıyordu. Artık birbirinden bağımsız parçalara bölünüyor:

- Genişletilmiş alan, `n` boyutlu coset'lerin birleşimidir. Satır rotasyonları aynı coset içinde kaldığı için her
  coset, `n` boyutlu FFT'lerle tek başına hesaplanabilir (`evaluate_h_part`).
- Bir coset üzerinde X^n sabittir. h(X) = h_0(X) + X^n h_1(X) + ... orada derecesi n'den küçük bir polinoma iner.
  `d` parçalı bir quotient'i `d` coset belirler; katsayılar küçük bir Vandermonde sistemiyle bulunur
  (`quotient_from_parts`).
- Genişletilmiş alanın boyutu 2'nin kuvveti olmak zorunda olduğu için stok kod gerekenden fazla coset hesaplayabilir.
  Merkle devresinde 8 yerine 5 coset yetiyor. Yapay test devresinde ikisi de 4, orada fark yok.

Proof değişmez. Önceki sürümle iki devrede de (k = 14, 16) aynı hash'ler çıktı; snark-stream'in iki ayrı quotient
yolu da k = 10'da aynı katsayıları verdi.

Her parça `MsmAccel::cached` kancası üzerinden kendi dosyasında saklanır (`<ad>.<iş>.quotient.<parça>`). Witness
bilgisinden türediği için XChaCha20-Poly1305 ile şifrelenir; anahtar K'dan türetilir, her yazmada yeni rastgele nonce
kullanılır.

Dosya; işe (anahtar), parça numarasına ve o ana kadarki bütün etiketlere (AAD) bağlıdır. Başka bir durumdan kalan,
başka parçaya ait ya da bozulmuş dosya açılmaz ve yalnızca o parça yeniden hesaplanır. Bu, tasarım dokümanındaki
"yeniden türetilen değerle karşılaştır" kuralından farklıdır: değer yeniden hesaplanmaz, onu belirleyen girdilerin
aynı olduğu doğrulanır.

Proof güvenle saklandıktan sonra `discard_checkpoint` bütün dosyaları siler.

## Checkpoint dosyasında ne var

`magic | sürüm | job_id | sayı | (etiket, commitment)* | MAC`. Seed, witness, maske ya da polinom yok. Commitment'lar
zaten proof'un parçası. `job_id`, MAC anahtarı ve etiket anahtarı iş anahtarı K'dan türetilir; bu yüzden seed, devre,
girdi, witness ya da şema sürümü farklıysa checkpoint reddedilir.

Reddedilen dosya silinmez, `<ad>.rejected` olarak kenara alınır ve iş baştan başlar. Checkpoint yazılamazsa proof
yine tamamlanır, hata `save_error` ile bildirilir.

**Tasarım dokümanından farklar:** HMAC-SHA256 yerine anahtarlı BLAKE2b; aşama sınırı yerine her commitment'tan sonra
kayıt.

## Testler (k = 8)

E1 ve E2 ayrıca Merkle devresinde k = 11'de denendi ve aynı sonucu verdi.

| Deney | Ne denendi | Sonuç |
|---|---|---|
| E1 + E2 | Her commitment'tan ve her quotient parçasından sonra kesip 2, 4 veya 8 thread ile devam | Hep referans proof |
| E5 | Aynı dosyadan aynı anda iki devam | İki özdeş proof |
| E6 | Başka seed, başka devre, bozuk, yeni sürüm, yarım dosya | Hepsi reddedildi, iş baştan bitti |
| E6 | Küçük bir dosyada her byte'ı bozma ve her uzunlukta kesme | Hepsi reddedildi |
| Quotient | Bozuk veya silinmiş parça, silinmiş checkpoint, aynı yolda başka iş | Referans proof; yalnızca o parça yeniden hesaplandı |
| E7 | Gerçek süreci art arda `SIGKILL` ile öldürme, thread sayısını değiştirme | Referans proof |

`SIGKILL` süreç ölümünü dener, elektrik kesintisini değil. Ona karşı `fsync` kullanılıyor ama bu test edilmedi.

## Maliyet ve kazanç

> **Bu tablolar tek parça quotient'li önceki sürüme ait** (`bbd65ff`). Parçalı sürümün ölçümü eklenecek.

Apple M1, 8 thread, üç çalıştırmanın ortancası. "Devam" yüzdeleri checkpoint'siz baştan başlamaya göredir.

### Merkle üyelik devresi

20 seviyeli ağaçta toplu üyelik: gizli kimlikler ve yollar, tek açık kök. Hash, circomlib ile aynı parametreli
Poseidon (BN254, 8 + 57 tur); yayımlanmış test vektörüyle doğrulandı. 12 commitment var.

| | k = 14 | k = 16 | k = 18 |
|---|---|---|---|
| Üyelik sayısı | 11 | 46 | 186 |
| Quotient dosyası | 2,6 MB | 10,5 MB | 41,9 MB |
| Checkpoint'siz | 487 ms | 1815 ms | 7156 ms |
| Checkpoint yazarak | +%24 | +%10 | +%7 |
| 3/12'den devam (sürenin %16-19'unda kesinti) | %105 | %97 | %96 |
| 6/12'den devam (sürenin %67-75'inde, quotient hazır) | %51 | %43 | %39 |
| 9/12'den devam (sürenin %82-86'sında) | %33 | %29 | %27 |
| 12/12'den devam (sürenin sonunda) | %15 | %15 | %16 |

**Kazanç, quotient diske yazıldıktan sonra başlıyor; bu da sürenin yaklaşık %70'i.** Quotient hesabı tek parça
olduğu için ortasında kesilirse o ana kadarki iş kaybolur. Kesinti anı rastgele dağılıyorsa işlerin çoğunda
bugünkü resume belirgin bir süre kazandırmaz. Sıradaki iyileştirme quotient'i parça parça saklamak olmalı.

### Yapay test devresi

Bütün argümanları (lookup, shuffle, iki faz) içeren devre. 15 commitment.

| | k = 14 | k = 16 | k = 18 |
|---|---|---|---|
| Quotient dosyası | 2,1 MB | 8,4 MB | 33,6 MB |
| Checkpoint'siz | 452 ms | 1603 ms | 6154 ms |
| Checkpoint yazarak | +%25 | +%12 | +%8 |
| 3/15'ten devam | %114 | %105 | %103 |
| 7/15'ten devam | %96 | %93 | %92 |
| 11/15'ten devam (quotient hazır) | %49 | %47 | %45 |
| 15/15'ten devam (quotient hazır) | %23 | %25 | %27 |

Quotient yalnızca o noktada gerçekten diskte
olacaksa kullanıldı. Önbellek eklenmeden önce 15/15'ten devam k = 14'te %43, k = 16'da %49'du.

- **Kazanç geç kesintide.** Quotient saklanmadan önceki kesintilerde devam etmek baştan başlamak kadar
  sürüyor. Aşama 1-3'ün FFT'leri ve çarpım polinomları tekrarlanıyor.
- **Ek yükün payı k büyüdükçe azalıyor.** k > 18 ölçülmedi.

```bash
cargo run --release -p reprove-halo2 --example resume_cost
cargo run --release -p reprove-halo2 --example resume_cost merkle 14 16 18
```

## Sınırlar

- Streaming SRS modu MSM motorunu atladığı için checkpoint'e girmiyor.
- Quotient dosyaları toplam `d * n * 32` byte tutar: Merkle devresinde k = 20 için yaklaşık 168 MB. Seed ele geçerse dosya da okunur.
- Seed saklama ve taşıma çağıranın sorumluluğunda.
