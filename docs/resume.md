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

### Streaming SRS

`stream_srs` SRS'i dosyalara taşır. Bu modda MSM'i motor hesaplamaz, ama her commitment için motora yine sorulur
(`MsmAccel::commitment` kancası). Skalerler iki modda da aynı olduğu için etiketler de aynıdır: bir modda kesilen iş
diğerinde sürdürülebilir. İş anahtarına giren SRS özeti, SRS bellekten çıkmadan önce bir kez alınır; yoksa iki mod
farklı anahtar, dolayısıyla farklı proof üretirdi.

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

Proof güvenle saklandıktan sonra `discard_checkpoint` işin bütün dosyalarını siler; öldürülen çalışmalardan kalan
geçici dosyalar da buna dahildir. Aynı yoldaki başka bir işin dosyalarına dokunmaz.

## Checkpoint dosyasında ne var

`magic | sürüm | job_id | sayı | (etiket, commitment)* | MAC`. Seed, witness, maske ya da polinom yok. Commitment'lar
zaten proof'un parçası. `job_id`, MAC anahtarı ve etiket anahtarı iş anahtarı K'dan türetilir; bu yüzden seed, devre,
girdi, witness ya da şema sürümü farklıysa checkpoint reddedilir.

Reddedilen dosya silinmez, `<ad>.rejected.<benzersiz>` olarak kenara alınır ve iş baştan başlar. Checkpoint yazılamazsa proof
yine tamamlanır, hata `save_error` ile bildirilir.

**Tasarım dokümanından farklar:** HMAC-SHA256 yerine anahtarlı BLAKE2b; aşama sınırı yerine her commitment'tan sonra
kayıt.

## Testler (k = 8)

E1 ve E2 ayrıca Merkle devresinde k = 11'de denendi ve aynı sonucu verdi.

| Deney | Ne denendi | Sonuç |
|---|---|---|
| E1 + E2 | Her commitment'tan ve her quotient parçasından sonra kesip 2, 4 veya 8 thread ile devam | Hep referans proof |
| E3 | Her kayıttan sonra kesip bellek → streaming, streaming → bellek ve streaming → streaming devam | Referans proof |
| Streaming | Checkpoint tamamken SRS dosyaları silindi | Referans proof; SRS hiç okunmadı |
| E5 | Aynı dosyadan aynı anda iki devam | İki özdeş proof |
| E6 | Başka seed, başka devre, bozuk, yeni sürüm, yarım dosya | Hepsi reddedildi, iş baştan bitti |
| E6 | Küçük bir dosyada her byte'ı bozma ve her uzunlukta kesme | Hepsi reddedildi |
| Quotient | Bozuk veya silinmiş parça, silinmiş checkpoint, aynı yolda başka iş | Referans proof; yalnızca o parça yeniden hesaplandı |
| E7 | Gerçek süreci art arda `SIGKILL` ile öldürme, thread sayısını değiştirme | Referans proof |

`SIGKILL` süreç ölümünü dener, elektrik kesintisini değil. Ona karşı `fsync` kullanılıyor ama bu test edilmedi.

## Maliyet ve kazanç

> Süreler, proving key'in genişletilmiş değerleri bellekte tuttuğu önceki sürüme ait (`a10fd3e`). Bu değerler artık
> parça başına üretiliyor; proof k = 14'te yaklaşık %10 uzadı ([memory.md](memory.md)).

Apple M1, 8 thread, üç çalıştırmanın ortancası. "Devam" yüzdeleri checkpoint'siz baştan başlamaya göredir.
Parantez içindeki değer, kesintinin sürenin yaklaşık yüzde kaçında olduğudur.

### Merkle üyelik devresi

20 seviyeli ağaçta toplu üyelik: gizli kimlikler ve yollar, tek açık kök. Hash, circomlib ile aynı parametreli
Poseidon (BN254, 8 + 57 tur); yayımlanmış test vektörüyle doğrulandı. 12 commitment, 5 quotient parçası var.

| | k = 14 | k = 16 | k = 18 | k = 20 |
|---|---|---|---|---|
| Üyelik sayısı | 11 | 46 | 186 | 745 |
| Quotient dosyaları, toplam | 2,6 MB | 10,5 MB | 41,9 MB | 167,8 MB |
| Checkpoint'siz | 463 ms | 1683 ms | 6413 ms | 32127 ms |
| Checkpoint yazarak | +%28 | +%12 | +%8 | +%9 |
| Quotient başlamadan (%30-33) | %94 | %82 | %80 | %90 |
| 1/5 parça hazır (%40) | %88 | %77 | %76 | %93 |
| 2/5 parça hazır (%45) | %82 | %71 | %69 | %78 |
| 5/5 parça hazır (%60-68) | %63 | %54 | %51 | %52 |
| En sonda | %17 | %18 | %19 | %19 |

k = 20 ölçümü gürültülü: iş yaklaşık 4,6 GB bellek kullanıyor ve ölçüm sırasında 16 GB'lık makinede takas (swap) alanı
büyüdü. 1/5 parçanın 0/5'ten yavaş görünmesi de bunu gösteriyor.

### Yapay test devresi

Bütün argümanları (lookup, shuffle, iki faz) içeren devre. 15 commitment, 4 quotient parçası. Yalnızca k = 18
ölçüldü: checkpoint'siz 6356 ms, checkpoint yazarak +%12, dosyalar 33,6 MB.

| Kesinti anı | Devam |
|---|---|
| Quotient başlamadan (%39) | %86 |
| 1/4 parça hazır (%48) | %77 |
| 2/4 parça hazır (%55) | %69 |
| 4/4 parça hazır (%70) | %55 |
| En sonda | %28 |

### Streaming SRS (Merkle)

SRS bellekte tutulmaz, her commitment için diskten 65536 noktalık bloklarla okunur. Yüzdeler streaming modunda baştan
başlamaya göredir.

| | k = 14 | k = 16 |
|---|---|---|
| Checkpoint'siz | 824 ms | 2992 ms |
| Checkpoint yazarak | +%18 | +%18 |
| Quotient başlamadan (%35) | %80 | %80 |
| 2/5 parça hazır (%42) | %73 | %78 |
| 5/5 parça hazır (%52) | %63 | %71 |
| En sonda | %9 | %10 |

Aynı oturumda bellekteki SRS ile k = 16 proof'u 1769 ms sürdü; streaming yaklaşık %70 daha yavaş. Commitment'lar
daha pahalı olduğu için hepsini atlamak da daha çok kazandırıyor.

### Yorum

- **Kazanç artık quotient'in ortasında da var** ve her parçayla artıyor. Tek parça quotient'te ortadaki kesinti o
  ana kadarki quotient işini kaybettiriyordu.
- **Quotient'ten önceki kazanç sınırlı.** Atlanan yalnızca MSM'ler; FFT'ler ve çarpım polinomları tekrarlanıyor.
  Daha erken kesintiler bu sürümde ölçülmedi. Önceki sürümde sürenin %16-19'undaki kesintide kazanç yoktu
  (%96-105).
- **Quotient bittikten sonraki yüzdeler önceki sürümden biraz yüksek** (Merkle, k = 18: quotient bitince %39 yerine
  %51, en sonda %16 yerine %19). İki ölçüm ayrı oturumlarda alındı ve quotient sonrası kesinti noktaları birebir aynı
  değil (6/12 ve 5/12 commitment); farkın nedeni ayrıştırılmadı.
- **Ek yük k = 18 ve 20'de %8-9.** Küçük işlerde payı daha büyük.

### Parçalı hesabın proof süresine etkisi

Checkpoint'siz, 8 thread, önceki sürümle (`bbd65ff`) dönüşümlü çalıştırılarak ölçüldü:

| | k = 14 | k = 16 |
|---|---|---|
| Merkle (8 yerine 5 coset) | %8 daha kısa | %12 daha kısa |
| Yapay devre (ikisi de 4 coset) | %4 daha uzun | sonuç belirsiz, ölçüm gürültülü |

```bash
cargo run --release -p reprove-halo2 --example resume_cost
cargo run --release -p reprove-halo2 --example resume_cost merkle 14 16 18
```

## Sınırlar

- Streaming SRS yalnızca küçük devrelerde (testler k = 8 ve 11, süre ölçümü k = 14 ve 16) denendi; Merkle
  devresinde tepe belleği yalnızca %7-8 azaltıyor ([memory.md](memory.md)).
- SRS dosyalarının içeriği denetlenmiyor. Bozuk bir dosyayla hesaplanan commitment checkpoint'e de girer ve etiketi
  tutar; çıkan proof doğrulanmaz. Böyle bir durumda checkpoint silinip iş baştan başlatılmalı.
- snark-stream'in `SS_OOC_REPLACE` quotient yolu kullanılırsa quotient parçaları saklanmaz ve ara değerler diske
  şifresiz yazılır. ReProve bu yolu açmaz.
- Quotient dosyaları toplam `d * n * 32` byte tutar: Merkle devresinde k = 20 için yaklaşık 168 MB. Seed'i ele
  geçiren ve witness'ı tahmin edebilen biri dosyayı da açabilir ([seed.md](seed.md)).
