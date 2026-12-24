# Checkpoint modeli (TLA+)

`spec/Checkpoint.tla`, checkpoint açma, commitment hesaplama, kaydetme ve quotient parçası adımlarını modeller. TLC
aşağıdaki küçük boyutlarda bütün sıralamaları dener.

- Aynı yolda birden çok süreç çalışabilir; işleri aynı ya da farklı olabilir.
- Dosyaları ayrı bir thread yazar: prover, en çok iki kayıt beklerken ilerleyebilir.
- Süreç herhangi iki adım arasında öldürülebilir; bekleyen kayıtlar kaybolur.
- Diske erişen biri dosyayı bozabilir, silebilir, eski bir checkpoint'i geri koyabilir, quotient parçalarını
  değiştirebilir.

## Denetlenenler

- **ProofIsRight:** Proof'a yalnızca o işin doğru değerleri girer.
- **CheckpointIsRight:** Bozulmamış her checkpoint, kendi işinin commitment'larının bir önekidir.
- **EveryoneFinishes:** Kesintiler ve müdahaleler bitince her süreç tamamlanır.
- **ProgressIsKept:** Tek işte ve dürüst diskte, iki süreç birlikte çalışsa da kaydedilmiş commitment kaybolmaz.

## Sonuçlar

3 commitment (2'si quotient'ten önce), 2 quotient parçası:

| Ayar | Kapsam | Beklenen | Farklı durum |
|---|---|---|---|
| Safety | 2 süreç, 2 iş, 2 kesinti, 2 müdahale | Geçer | 6.193.944 |
| Liveness | 2 süreç, 2 iş, 1 kesinti, 1 müdahale | Geçer | 217.746 |
| Progress | 2 süreç, 1 iş, 3 kesinti | Geçer | 4.116 |
| NoAtomicSave | Dosya yerinde yazılırsa | **Hata:** kesinti kayıtlı ilerlemeyi siler | |
| NoJobCheck | İş kimliği denetlenmezse | Geçer: etiketler tek başına yeter | 9.348 |
| NoChecks | İş kimliği ve etiket denetlenmezse | **Hata:** başka işin commitment'ı proof'a girer | |

Hepsi beklendiği gibi çıktı. Hata vermesi gereken iki ayar, modelin bu sorunları yakalayabildiğini gösterir.

## Modelin söylemedikleri

- Kod ile model arasındaki uyum elle kuruldu; otomatik denetlenmiyor.
- Sonuçlar yukarıdaki boyutlar için geçerli. Daha büyük boyutlar için kanıt değil.
- Kriptografinin kusursuz, yeniden adlandırmanın atomik ve kalıcı, yeniden hesaplanan değerin aynı olduğu varsayılır.
  Sonuncusunu testler ve CI sınıyor.
- Disk dolması gibi yazma hataları ve seed dosyaları modelde yok.

## Bilinen bir yarış

Reddedilen dosya, okunduktan sonra ayrı bir adımda `.rejected.<benzersiz>` adına taşınır. Arada başka bir süreç geçerli bir
checkpoint yazarsa taşınan o olur. Taşıyan süreç dosyaya yeniden bakar: kendi işine aitse içindekileri devralıp geri
kaydeder. Başka bir işin dosyasıysa kenarda kalır; o iş çalışmaya devam ettikçe dosyasını yeniden yazar, ama tam o
sırada kesilirse ilerlemesini yeniden hesaplar. Model bunun proof'u bozmadığını gösteriyor. Yine de farklı işler için
ayrı yollar kullanın.

```bash
spec/check.sh tla2tools.jar   # TLA+ 1.7.4, Java gerekir
```
