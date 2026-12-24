# Checkpoint modeli (TLA+)

`spec/Checkpoint.tla`, checkpoint açma, commitment hesaplama, kaydetme ve quotient parçası adımlarını modeller. TLC
aşağıdaki küçük boyutlarda bütün sıralamaları dener.

- Aynı yolda birden çok süreç çalışabilir; işleri aynı ya da farklı olabilir.
- Süreç herhangi iki adım arasında öldürülebilir.
- Diske erişen biri dosyayı bozabilir, silebilir, eski bir checkpoint'i geri koyabilir, quotient parçalarını
  değiştirebilir.

## Denetlenenler

- **ProofIsRight:** Proof'a yalnızca o işin doğru değerleri girer.
- **CheckpointIsRight:** Bozulmamış her checkpoint, kendi işinin commitment'larının bir önekidir.
- **EveryoneFinishes:** Kesintiler ve müdahaleler bitince her süreç tamamlanır.
- **ProgressIsKept:** Tek süreçte ve dürüst diskte kaydedilmiş commitment kaybolmaz.

## Sonuçlar

3 commitment (2'si quotient'ten önce), 2 quotient parçası:

| Ayar | Kapsam | Beklenen | Farklı durum |
|---|---|---|---|
| Safety | 2 süreç, 2 iş, 2 kesinti, 2 müdahale | Geçer | 2.360.938 |
| Liveness | 2 süreç, 2 iş, 1 kesinti, 1 müdahale | Geçer | 99.588 |
| Progress | 1 süreç, 3 kesinti | Geçer | 104 |
| NoAtomicSave | Dosya yerinde yazılırsa | **Hata:** kesinti kayıtlı ilerlemeyi siler | |
| NoJobCheck | İş kimliği denetlenmezse | Geçer: etiketler tek başına yeter | 5.788 |
| NoChecks | İş kimliği ve etiket denetlenmezse | **Hata:** başka işin commitment'ı proof'a girer | |

Hepsi beklendiği gibi çıktı. Hata vermesi gereken iki ayar, modelin bu sorunları yakalayabildiğini gösterir.

## Modelin söylemedikleri

- Kod ile model arasındaki uyum elle kuruldu; otomatik denetlenmiyor.
- Sonuçlar yukarıdaki boyutlar için geçerli. Daha büyük boyutlar için kanıt değil.
- Kriptografinin kusursuz, yeniden adlandırmanın atomik ve kalıcı, yeniden hesaplanan değerin aynı olduğu varsayılır.
  Sonuncusunu testler ve CI sınıyor.
- Disk dolması gibi yazma hataları ve seed dosyaları modelde yok.

## Bilinen bir yarış

Reddedilen dosya, okunduktan sonra ayrı bir adımda `.rejected` adına taşınır. Arada başka bir süreç geçerli bir
checkpoint yazarsa taşınan o olur. Model bunun doğruluğu bozmadığını gösteriyor; bedeli o ilerlemenin yeniden
hesaplanmasıdır. Ayrıca ikinci bir ret, önceki `.rejected` dosyasının üzerine yazar. Bu yüzden farklı işler için ayrı
yollar kullanın.

```bash
spec/check.sh tla2tools.jar   # TLA+ 1.7.4, Java gerekir
```
