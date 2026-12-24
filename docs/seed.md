# Seed

Bütün maskeler gizli bir seed'den türetilir: `K = PRF(seed; sürüm, pp, vk, H(w), x)`. Yarıda kalan işi sürdürmek için
aynı seed gerekir. `reprove-seed` onu üretir, saklar ve taşır.

```bash
cargo build --release -p reprove-seed
reprove-seed new job.seed                    # rastgele seed üretir
reprove-seed protect job.seed job.seed.enc   # parolayla şifreli kopya
reprove-seed unprotect job.seed.enc job.seed # öteki makinede geri açar
reprove-seed id job.seed                     # iki makinede aynı seed mi?
```

## Seed sızarsa ne olur?

K'ya witness'ın özeti de girdiği için seed tek başına K'yı vermez. Ama witness'ı **tahmin edebilen** biri, her tahmin
için K'yı hesaplayıp proof veya checkpoint'teki `job_id` ile karşılaştırabilir. Witness az sayıda olasılıktan biriyse
(bir oy, bir yaş, bilinen bir listeden bir kişi) seed'in sızması gizliliği bitirir. Seed gizli kaldıkça bu karşılaştırma
yapılamaz.

Bu yüzden:

- **Her iş için yeni seed üretin.** Bir sızıntı yalnızca o işi etkiler.
- **Proof güvenle saklandıktan sonra seed'i ve checkpoint dosyalarını silin.** SSD ve yedekler silinen veriyi
  tutabilir; disk şifrelemesi bunu azaltır.
- **Aynı seed'i başka işte kullanmak maskeleri tekrarlatmaz**, çünkü K işin bütün girdilerine bağlıdır. Bütün girdiler
  aynıysa proof da aynıdır; iki proof'un aynı işe ait olduğu anlaşılır.

Seed'i kaybetmek proof'u geçersiz kılmaz. Yarım kalan iş yeni seed'le baştan başlar.

## Dosyalar

| | Seed dosyası | Korumalı kopya |
|---|---|---|
| İçerik | Seed açık hâlde, sağlama toplamıyla | XChaCha20-Poly1305 ile şifreli |
| Erişim | Yalnızca sahibi (0600); başkasına açıksa okunmaz | Parola |
| Kullanım | Prover'ın çalıştığı makinede | Taşırken ve yedeklerken |

- Seed işletim sisteminin üretecinden gelir. Var olan dosyanın üzerine hiçbir zaman yazılmaz.
- Parola anahtarı Argon2id ile (64 MiB, 3 geçiş) türetilir. Parametreler sürüme bağlıdır; dosya daha zayıfını
  isteyemez. Parola en az 12 karakter olmalı; uzunluk tek başına güçlü olduğunu göstermez.
- Parola yalnızca terminalden sorulur, komut satırına yazılmaz.
- `id`, seed'in anahtarlı 8 byte'lık özetidir. Rastgele üretilmiş bir seed hakkında işe yarar bilgi vermez.

## Sınırlar

- Erişim izni yalnızca Unix'te denetlenir ve ACL'lere bakılmaz. Aynı kullanıcıyla çalışan programlar seed'i okuyabilir.
- Seed ve K, proof sürerken bellektedir. Süreç belleğini okuyabilen bir saldırgan kapsam dışıdır.
- Seed donanım anahtarında veya bir gizli veri kasasında (HSM, KMS) tutulamıyor.
- Witness'ı taşımak ve korumak çağıranın sorumluluğundadır.
