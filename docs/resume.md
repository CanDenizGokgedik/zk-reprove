# Checkpoint ve resume

## Nasıl çalışıyor

Bellek içi KZG prover'ı commitment'ları MSM motoru (`MsmAccel`) üzerinden, sırayla hesaplar. Maskeler konum
indeksli olduğu için n'inci çağrının girdisi aynı işin her çalışmasında aynıdır. `ResumableMsm` bu motoru sarar:

1. Her commitment'ı hesapladıktan sonra checkpoint'e ekler ve dosyayı atomik olarak yeniler.
2. Devam ederken prover baştan çalışır; witness, maskeler, polinomlar ve transcript yeniden türetilir.
3. n'inci çağrıda polinomun etiketi (anahtarlı hash) yeniden hesaplanır. Kayıttakiyle aynıysa MSM atlanır.
   Değilse o kayıt ve sonrası atılır, commitment yeniden hesaplanır.

halo2 prover'ında bunun için değişiklik yapılmadı. Transcript kaydına da gerek kalmadı: commitment'lar aynı olduğu
için transcript kendiliğinden aynı çıkar.

## Dosyada ne var

`magic | sürüm | job_id | sayı | (etiket, commitment)* | MAC`. Seed, witness, maske ya da polinom yok. Commitment'lar
zaten proof'un parçası. `job_id`, MAC anahtarı ve etiket anahtarı iş anahtarı K'dan türetilir; bu yüzden seed, devre,
girdi, witness ya da şema sürümü farklıysa checkpoint reddedilir.

Reddedilen dosya silinmez, `<ad>.rejected` olarak kenara alınır ve iş baştan başlar. Checkpoint yazılamazsa proof
yine tamamlanır, hata `save_error` ile bildirilir.

**Tasarım dokümanından farklar:** HMAC-SHA256 yerine anahtarlı BLAKE2b; aşama sınırı yerine her commitment'tan sonra
kayıt; polinom önbelleği henüz yok.

## Testler (k = 8)

| Deney | Ne denendi | Sonuç |
|---|---|---|
| E1 + E2 | 15 commitment'ın her birinden sonra kesip 2, 4 veya 8 thread ile devam | Hep referans proof |
| E5 | Aynı dosyadan aynı anda iki devam | İki özdeş proof |
| E6 | Başka seed, başka devre, bozuk, yeni sürüm, yarım dosya | Hepsi reddedildi, iş baştan bitti |
| E6 | Küçük bir dosyada her byte'ı bozma ve her uzunlukta kesme | Hepsi reddedildi |
| E7 | Gerçek süreci art arda `SIGKILL` ile öldürme, thread sayısını değiştirme | Referans proof |

`SIGKILL` süreç ölümünü dener, elektrik kesintisini değil. Ona karşı `fsync` kullanılıyor ama bu test edilmedi.

## Maliyet ve kazanç

Apple M1, 8 thread, 15 commitment, üç çalıştırmanın ortancası. Checkpoint 1064 byte.

| | k = 14 | k = 16 |
|---|---|---|
| Checkpoint'siz | 415 ms | 1496 ms |
| Checkpoint yazarak | 539 ms (+%30) | 1667 ms (+%11) |
| 3/15'ten devam | 493 ms (%119) | 1550 ms (%104) |
| 7/15'ten devam | 417 ms (%100) | 1353 ms (%90) |
| 11/15'ten devam | 299 ms (%72) | 1056 ms (%71) |
| 15/15'ten devam | 180 ms (%43) | 733 ms (%49) |

Yüzdeler checkpoint'siz baştan başlamaya göre.

- **Kazancın bir tavanı var.** Yalnızca MSM'ler atlanıyor; FFT'ler, quotient ve değerlendirmeler tekrarlanıyor.
  Bütün commitment'lar hazırken bile sürenin %43-49'u harcanıyor.
- **Bu boyutlarda erken kesintide resume baştan başlamaktan hızlı değil.** Kayıt başına yaklaşık 10 ms ek yük var.
  Payı k büyüdükçe azalıyor, ama k > 16 ölçülmedi.

```bash
cargo run --release -p reprove-halo2 --example resume_cost
```

## Sınırlar

- Streaming SRS modu MSM motorunu atladığı için checkpoint'e girmiyor.
- Quotient önbelleği yok. Eklenirse witness bilgisinden türediği için şifreli olmalı.
- Seed saklama ve taşıma çağıranın sorumluluğunda.
