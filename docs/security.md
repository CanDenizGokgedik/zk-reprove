# Güvenlik argümanı

Bu belge, türetilmiş maskelerin ve resume'un gizliliği neden bozmadığını anlatır. Yazılı bir argümandır; makine
denetiminden veya bağımsız incelemeden geçmedi.

## Türetme

```text
K  = BLAKE2b(anahtar = seed; sürüm, pp özeti, vk özeti, H(w), x)
K' = ChaCha20(K, akış = SequentialRng) çıktısının ilk 32 byte'ı
r  = ChaCha20(K', akış = etiket, blok = indeks) mod p        64 byte'tan bir alan elemanı
```

Checkpoint anahtarları (`job_id`, MAC, etiket ve quotient anahtarları) K'dan anahtarlı BLAKE2b ile, ayrı amaç
adlarıyla türetilir.

## Varsayımlar

1. Seed 32 byte, düzgün dağılımlı ve gizlidir.
2. Anahtarlı BLAKE2b bir PRF'tir; anahtarsız BLAKE2b çakışmaya dayanıklıdır.
3. ChaCha20, farklı (akış, blok) konumlarında rastgeleden ayırt edilemez.
4. K hem ChaCha20'de hem BLAKE2b'de anahtar olarak kullanılır. İkisinin aynı anahtarla birlikte güvenli kaldığı
   ayrıca varsayılır; bu, 2 ve 3'ten çıkmaz.
5. Stok halo2 proof'u, maskeleri düzgün rastgele olduğunda witness'ı gizler.
6. **`witness_bytes`, circuit'in atadığı bütün gizli değerleri belirler.** Bunu devreyi yazan sağlar.

## Tek proof

Sırayla değiştirerek ilerleriz; her adımda saldırgan farkı göremez:

1. K, farklı iş girdileri için bağımsız rastgele anahtarlarla değiştirilir (varsayım 2). İki farklı işin girdisi
   aynı kodlamaya düşmez: uzunluğu değişen tek alan x'tir ve sondadır. x bütün devrelerin bütün
   açık girdi sütunlarını, her listenin uzunluğuyla birlikte içerir. GWC ve SHPLONK ile açılan iki proof ayrı işlerdir.
2. K' ve checkpoint anahtarları bağımsız rastgele değerlerle değiştirilir (2, 3, 4).
3. Her r, düzgün rastgele 64 byte'ın mod p değeriyle değiştirilir (3). Bunun için hiçbir (etiket, indeks) iki kez
   kullanılmamalıdır. Etiketler 64 bite çakışmadan paketlenir; tekrarı `audit` özelliği çalıştırılan devrelerde arar.
4. 512 bitin 254 bitlik p'ye indirgenmesi, değer başına en çok 2^-258 sapma bırakır.

Sonuçta proof'un dağılımı, bağımsız rastgele maskeli stok proof'unkidir. Varsayım 5 geçerlidir.

Sıraya veya thread'e göre okumak bir şey değiştirmez: aynı dizinin elemanları farklı sırayla okunur.

## Kesinti ve devam

Varsayım 6 altında bütün prover mesajları ve challenge'lar işin girdilerinden ve K'dan belirlenir. Bu yüzden her
çalışma, kesilmiş olsun olmasın, **aynı** transcript'in bir önekidir. Aynı maskeyle iki farklı polinomun ya da aynı
taahhüde iki farklı challenge'ın görülmesi mümkün değildir. Devam sayısı saldırgana yeni denklem vermez.

Checkpoint'i gören biri şunları öğrenir:

- **Commitment'lar.** Proof'ta zaten vardır. Yarım kalan işte proof'un öneki görülür.
- **Etiketler, `job_id`, MAC.** Anahtarlı hash çıktılarıdır; anahtarı bilmeyene rastgele görünür.
- **Quotient dosyaları.** XChaCha20-Poly1305 ile şifrelidir. Boyutları ve sayıları devrenin ölçüsünü açık eder.
- **İşin tekrarı.** Aynı seed ve aynı girdiyle yapılan işler aynı proof'u ve `job_id`'yi verir; aynı oldukları anlaşılır.

## Varsayım 6 bozulursa

Witness üretimi belirlenimci değilse (sırası değişen bir `HashMap`, devre içinde çekilen rastgele değer) K aynı kalır
ama polinomlar değişir. Aynı maskeler farklı polinomlarda kullanılır; iki çalışmanın çıktısını gören biri bunların
farkını hesaplayabilir. Aynı şeye donanım hatası da yol açabilir.

MAC'i geçerli bir checkpoint'te etiketin tutmaması tam olarak bunu gösterir. Prover o anda `Error::Diverged`
ile durur ve checkpoint'e dokunmaz; böylece sonraki her çalışma da durur. İş yeni seed'le baştan yapılmalıdır. Her kayıttan
önce diskteki kayıt da okunup karşılaştırılır; aynı anda çalışan iki süreç farklı hesap yaparsa yalnızca biri biter.
Bunun için klasör kısa süre kilitlenir; kilit desteklemeyen dosya sistemlerinde tam aynı anda yapılan iki kayıt
birbirini kaçırabilir. Checkpoint yoksa, silindiyse ya da iki süreç farklı yol kullanıyorsa sapma fark edilmez. Bu denetim bir güvenlik ağıdır, varsayım 6'nın yerini tutmaz.

## Kapsam dışı

- Seed'in sızması: [seed.md](seed.md).
- Süreç belleğini okuyabilen saldırgan, yan kanallar, kasıtlı hata enjeksiyonu.
- ePrint 2026/1036'daki derleyiciyle birebir uyum. Bu argüman o makalenin teoremini kullanmıyor; karşılaştırma ayrıca
  yapılmalı.
