# Checkpoint ve resume

## Nasıl çalışıyor

Bellek içi KZG prover'ı commitment'ları MSM motoru (`MsmAccel`) üzerinden, sırayla hesaplar. Maskeler konum
indeksli olduğu için n'inci çağrının girdisi aynı işin her çalışmasında aynıdır. `ResumableMsm` bu motoru sarar:

1. Her commitment'ı hesapladıktan sonra checkpoint'e ekler. Dosyayı ayrı bir thread atomik olarak yeniler; prover diski
   beklemez.
2. Devam ederken prover baştan çalışır; witness, maskeler, polinomlar ve transcript yeniden türetilir.
3. n'inci çağrıda polinomun etiketi (anahtarlı hash) yeniden hesaplanır. Kayıttakiyle aynıysa MSM atlanır.
   Değilse iş durur (aşağıda).

Commitment'lar için halo2 prover'ında değişiklik yapılmadı. Transcript kaydına da gerek kalmadı: commitment'lar aynı olduğu
için transcript kendiliğinden aynı çıkar.

### Yazım ayrı thread'de

Kayıtlar sırayla tek bir thread'de yazılır. Kuyrukta en çok bir kayıt bekler; doluysa prover durur. Ani bir kesinti en çok
o sırada yazılan, kuyrukta bekleyen ve kuyruğa girmeyi bekleyen kayıtları kaybettirir; diskteki checkpoint her zaman
daha eski ama geçerli bir önektir. `prove_resumable` ancak her şey diske yazılınca döner. Bekleyen bir quotient
parçası `32 n` byte tutar.

### Streaming SRS

`stream_srs` SRS'i dosyalara taşır. Bu modda MSM'i motor hesaplamaz, ama her commitment için motora yine sorulur
(`MsmAccel::commitment` kancası). Skalerler iki modda da aynı olduğu için etiketler de aynıdır: bir modda kesilen iş
diğerinde sürdürülebilir. İş anahtarına giren SRS özeti, SRS bellekten çıkmadan önce bir kez alınır; yoksa iki mod
farklı anahtar, dolayısıyla farklı proof üretirdi.

Dosyalar yazılırken her bloğun özeti (BLAKE2b) bellekte tutulur ve her okumada karşılaştırılır. Dosya bozulmuş, kısalmış
ya da değişmişse yanlış commitment hiç hesaplanmaz: iş `Error::Srs` ile durur. Checkpoint sağlam kalır; dosya
düzeltilince iş kaldığı yerden sürer.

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

Bir etiketin tutmaması, aynı işin önceki çalışmasının farklı bir polinoma aynı maskelerle taahhüt verdiğini gösterir.
İş `Error::Diverged` ile durur, checkpoint olduğu gibi kalır ([security.md](security.md)).

## Checkpoint dosyasında ne var

`magic | sürüm | job_id | sayı | (etiket, commitment)* | MAC`. Seed, witness, maske ya da polinom yok. Commitment'lar
zaten proof'un parçası. `job_id`, MAC anahtarı ve etiket anahtarı iş anahtarı K'dan türetilir; bu yüzden seed, devre,
girdi, witness ya da şema sürümü farklıysa checkpoint reddedilir.

Aynı işi yürüten başka bir süreç daha ilerideyse onun checkpoint'i korunur.

Reddedilen dosya silinmez, `<ad>.rejected.<benzersiz>` olarak kenara alınır ve iş baştan başlar. Checkpoint yazılamazsa proof
yine tamamlanır, ilk hata `save_error` ile bildirilir. Sonraki kayıtlar yine denenir; her biri o ana kadarki bütün
commitment'ları içerdiği için kısa süren bir disk hatası ilerleme kaybettirmez.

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
| Rastgele | 40 senaryo (k = 6): aynı yolda iki iş; kesinti, thread sayısı ve bellek modu rastgele; dosyalar bozuluyor, siliniyor, yer değiştiriyor, eskisiyle değiştiriliyor | Hep referans proof |
| E7 | Gerçek süreci art arda `SIGKILL` ile öldürme, thread sayısını değiştirme | Referans proof |

Rastgele test, bilerek eklenen iki hatayı (quotient dosyasını konumuna bağlamamak, MAC'i denetlememek) ilk 20 senaryoda
yakaladı.

`scripts/kill_and_resume.sh` aynı denemeyi büyük boyutta yapar. k = 17'de her birkaç kayıtta bir öldürülen ve her seferinde
başka thread sayısıyla sürdürülen iş, kesintisiz proof'la aynı dosyayı verdi (CI'da çalışmaz).

`SIGKILL` süreç ölümünü dener. Elektrik kesintisinde diske inmemiş yazmalar da kaybolur. `scripts/power_loss.sh` bunu
checkpoint'in durduğu dosya sistemini iş sürerken kapatarak taklit eder. CI'da ext4 ve XFS'te 18'er kesintinin hiçbirinde
bildirilmiş bir kayıt kaybolmadı. `fsync` etkisizleştirildiğinde aynı deneme bütün kayıtları kaybetti. Veri güvende
olmadan "yazdım" diyen diskler kapsam dışı.

## Maliyet ve kazanç

Apple M1, 8 thread, üç çalıştırmanın ortancası. "Devam" yüzdeleri checkpoint'siz baştan başlamaya göredir.
Parantez içindeki değer, kesintinin sürenin yaklaşık yüzde kaçında olduğudur. Ölçülen sürüm: `7b66292`.

### Merkle üyelik devresi

20 seviyeli ağaçta toplu üyelik: gizli kimlikler ve yollar, tek açık kök. Hash, circomlib ile aynı parametreli
Poseidon (BN254, 8 + 57 tur); yayımlanmış test vektörüyle doğrulandı. 12 commitment, 5 quotient parçası var.

| | k = 14 | k = 16 | k = 18 | k = 20 † |
|---|---|---|---|---|
| Üyelik sayısı | 11 | 46 | 186 | 745 |
| Quotient dosyaları, toplam | 2,6 MB | 10,5 MB | 41,9 MB | 167,8 MB |
| Checkpoint'siz | 500 ms | 1890 ms | 7272 ms | 31966 ms |
| Checkpoint yazarak | +%30 | +%5 | +%8 | +%1 |
| Quotient başlamadan (%25-31) | %105 | %82 | %86 | %81 |
| 1/5 parça hazır (%33-39) | %103 | %74 | %84 | %90 |
| 2/5 parça hazır (%40-48) | %82 | %67 | %87 | %72 |
| 5/5 parça hazır (%63-74) | %58 | %46 | %52 | %47 |
| En sonda | %15 | %15 | %16 | %25 |

† k = 20 ölçümü gürültülü: sırasında takas (swap) alanı 1,9 GB'tan 4,5 GB'a çıktı ve yük ortalaması 23'e ulaştı. %1'lik ek
yük bu yüzden güvenilir değil. Diğer sütunlarda da birkaç puanlık oynama var: k = 18'de 2/5 parçanın 1/5'ten yavaş
görünmesi bunu gösteriyor.

Bu ölçümden sonra etiket hesabı çekirdeklere dağıtıldı (4096 katsayılık bloklar; checkpoint biçimi 2). k = 18'de bir
etiketin hesabı 13,8 ms'den 2,6 ms'ye, en sondaki kesintiden devam 1090 ms'den 995 ms'ye indi (dönüşümlü koşuların en
iyisi). Tablodaki süreler yenilenmedi. Eski biçimdeki checkpoint'ler reddedilir ve iş baştan başlar.

Sonra dosya yazımı ayrı bir thread'e alındı. Ek yük, iki sürümün dönüşümlü koşularında:

| | k = 14 | k = 16 | k = 18 |
|---|---|---|---|
| Prover diski beklerken | +%20-22 | +%0-9 | +%2-7 |
| Ayrı thread'de | +%4-5 | +%1-2 | ortanca +%2 |

k = 18'de yeni sürümün yedi koşusu -%5 ile +%12 arasında dağıldı (beşi +%0,6 ile +%2,3 arasında). Diğer sütunlarda sürüm başına iki
(k = 16) veya üç koşu var.

### Yapay test devresi

Bütün argümanları (lookup, shuffle, iki faz) içeren devre. 15 commitment, 4 quotient parçası. Yalnızca k = 18
ölçüldü: checkpoint'siz 6878 ms, checkpoint yazarak +%7, dosyalar 33,6 MB.

| Kesinti anı | Devam |
|---|---|
| Quotient başlamadan (%35) | %86 |
| 1/4 parça hazır (%45) | %79 |
| 2/4 parça hazır (%54) | %82 |
| 4/4 parça hazır (%71) | %60 |
| En sonda | %28 |

### Streaming SRS (Merkle)

SRS bellekte tutulmaz, her commitment için diskten 65536 noktalık bloklarla okunur. Yüzdeler streaming modunda baştan
başlamaya göredir.

| | k = 14 | k = 16 |
|---|---|---|
| Checkpoint'siz | 1113 ms | 3395 ms |
| Checkpoint yazarak | +%7 | +%11 |
| Quotient başlamadan (%29-34) | %68 | %82 |
| 1/5 parça hazır (%35-38) | %70 | %73 |
| 2/5 parça hazır (%42) | %69 | %66 |
| 5/5 parça hazır (%53-62) | %56 | %53 |
| En sonda | %7 | %8 |

Aynı oturumda bellekteki SRS ile k = 16 proof'u 1890 ms sürdü; streaming yaklaşık %80 daha yavaş. Commitment'lar
daha pahalı olduğu için hepsini atlamak da daha çok kazandırıyor.

### Yorum

- **Asıl kazanç quotient bittikten sonra.** Quotient bitince baştan başlamanın yaklaşık yarısı, en sonda k = 14-18'de
  yaklaşık altıda biri yetiyor. Quotient'in ortasında kazanç genel olarak artıyor ama ölçüm gürültüsüne yakın.
- **Quotient'ten önceki kazanç sınırlı.** Atlanan yalnızca MSM'ler; FFT'ler ve çarpım polinomları tekrarlanıyor.
  k = 14'te bu kesintide devam etmek baştan başlamaktan hızlı değil (%103-105).
- **Ek yük artık küçük:** k = 14'te %4-5, k = 16 ve 18'de yaklaşık %2. Tablolardaki ek yükler eski sürüme ait.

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
- SRS bellekteyse ya da dosyaları başka bir süreç yazdıysa (`streaming_params`) içeriği denetlenmez. Hesap sırasında
  bozulan bir commitment checkpoint'e doğru etiketle girer ve çıkan proof doğrulanmaz. Bu yüzden her proof
  yayımlanmadan önce doğrulanmalı; doğrulanmıyorsa checkpoint silinip iş baştan başlatılmalı.
- snark-stream'in `SS_OOC_REPLACE` quotient yolu kullanılırsa quotient parçaları saklanmaz ve ara değerler diske
  şifresiz yazılır. ReProve bu yolu açmaz.
- Quotient dosyaları toplam `d * n * 32` byte tutar: Merkle devresinde k = 20 için yaklaşık 168 MB. Seed'i ele
  geçiren ve witness'ı tahmin edebilen biri dosyayı da açabilir ([seed.md](seed.md)).
