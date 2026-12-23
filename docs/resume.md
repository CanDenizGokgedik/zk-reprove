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

### Quotient önbelleği

Commitment'lardan sonra en pahalı adım quotient polinomudur. `MsmAccel::cached` kancası üzerinden ayrı bir dosyada
saklanır (`<ad>.<iş>.quotient`). Witness bilgisinden türediği için XChaCha20-Poly1305 ile şifrelenir; anahtar K'dan
türetilir, her yazmada yeni rastgele nonce kullanılır.

Quotient, iş ile ondan önce commit edilen polinomların fonksiyonudur. Dosya ikisine de bağlıdır: anahtar işe, ek
doğrulama verisi (AAD) o ana kadarki bütün etiketlerin hash'ine. Başka bir durumdan kalan ya da bozulmuş dosya
açılmaz ve quotient yeniden hesaplanır. Bu, tasarım dokümanındaki "yeniden türetilen değerle karşılaştır" kuralından
farklıdır: değer yeniden hesaplanmaz, onu belirleyen girdilerin aynı olduğu doğrulanır.

Proof güvenle saklandıktan sonra `discard_checkpoint` iki dosyayı da siler.

## Checkpoint dosyasında ne var

`magic | sürüm | job_id | sayı | (etiket, commitment)* | MAC`. Seed, witness, maske ya da polinom yok. Commitment'lar
zaten proof'un parçası. `job_id`, MAC anahtarı ve etiket anahtarı iş anahtarı K'dan türetilir; bu yüzden seed, devre,
girdi, witness ya da şema sürümü farklıysa checkpoint reddedilir.

Reddedilen dosya silinmez, `<ad>.rejected` olarak kenara alınır ve iş baştan başlar. Checkpoint yazılamazsa proof
yine tamamlanır, hata `save_error` ile bildirilir.

**Tasarım dokümanından farklar:** HMAC-SHA256 yerine anahtarlı BLAKE2b; aşama sınırı yerine her commitment'tan sonra
kayıt.

## Testler (k = 8)

| Deney | Ne denendi | Sonuç |
|---|---|---|
| E1 + E2 | 15 commitment'ın her birinden sonra kesip 2, 4 veya 8 thread ile devam | Hep referans proof |
| E5 | Aynı dosyadan aynı anda iki devam | İki özdeş proof |
| E6 | Başka seed, başka devre, bozuk, yeni sürüm, yarım dosya | Hepsi reddedildi, iş baştan bitti |
| E6 | Küçük bir dosyada her byte'ı bozma ve her uzunlukta kesme | Hepsi reddedildi |
| Önbellek | Bozuk dosya, silinmiş checkpoint, aynı yolda başka iş | Referans proof; bozuksa yeniden hesaplandı |
| E7 | Gerçek süreci art arda `SIGKILL` ile öldürme, thread sayısını değiştirme | Referans proof |

`SIGKILL` süreç ölümünü dener, elektrik kesintisini değil. Ona karşı `fsync` kullanılıyor ama bu test edilmedi.

## Maliyet ve kazanç

Apple M1, 8 thread, 15 commitment, üç çalıştırmanın ortancası. Tek test devresi.

| | k = 14 | k = 16 | k = 18 |
|---|---|---|---|
| Quotient dosyası | 2,1 MB | 8,4 MB | 33,6 MB |
| Checkpoint'siz | 452 ms | 1603 ms | 6154 ms |
| Checkpoint yazarak | +%25 | +%12 | +%8 |
| 3/15'ten devam | %114 | %105 | %103 |
| 7/15'ten devam | %96 | %93 | %92 |
| 11/15'ten devam (quotient hazır) | %49 | %47 | %45 |
| 15/15'ten devam (quotient hazır) | %23 | %25 | %27 |

Devam satırları, checkpoint'siz baştan başlamanın yüzdesidir. Quotient yalnızca o noktada gerçekten diskte
olacaksa kullanıldı. Önbellek eklenmeden önce 15/15'ten devam k = 14'te %43, k = 16'da %49'du.

- **Kazanç geç kesintide.** Quotient hesaplanmadan önceki kesintilerde (ilk yarı) devam etmek baştan başlamak
  kadar sürüyor. Aşama 1-3'ün FFT'leri ve çarpım polinomları tekrarlanıyor.
- **Ek yükün payı k büyüdükçe azalıyor.** k > 18 ölçülmedi.

```bash
cargo run --release -p reprove-halo2 --example resume_cost
```

## Sınırlar

- Streaming SRS modu MSM motorunu atladığı için checkpoint'e girmiyor.
- Quotient dosyası k ile büyür: bu devrede k = 20 için yaklaşık 134 MB beklenir. Seed ele geçerse dosya da okunur.
- Seed saklama ve taşıma çağıranın sorumluluğunda.
