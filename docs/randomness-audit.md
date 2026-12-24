# Rastgelelik tüketim denetimi (RQ1)

**Kapsam:** `halo2/` altındaki PSE halo2 fork'u (`halo2_backend` 0.4.0, KZG; GWC ve SHPLONK).
Bu fork'ta IPA yok. Yöntem: `rng`, `random(`, `OsRng`, `current_num_threads` ve `HashMap`/`HashSet`
kullanımlarının taranması, prover yolunun okunması.

`bf` = `cs.blinding_factors()`, `n` = 2^k. Yollar `halo2/halo2_backend/src/` altında.

| # | Aşama | Yer | Tür | Değer sayısı | Thread'e bağlı mı | Durum |
|---|---|---|---|---|---|---|
| 1 | 1 | `plonk/prover.rs`, `commit_phase` | Advice blinding satırları | blinding'li sütun başına `bf + 1` | Hayır | İndeksli |
| 2 | 1 | aynı | Advice `Blind` | blinding'li sütun başına 1 | Hayır | İndeksli † |
| 3 | 2 | `plonk/lookup/prover.rs`, `permute_expression_pair` | Permütasyonlu girdi ve tablo satırları | lookup başına `2(bf + 1)` | Hayır | İndeksli |
| 4 | 2 | aynı dosya, `lookup_commit_permuted` | `Blind` | lookup başına 2 | Hayır | İndeksli † |
| 5 | 3 | `plonk/permutation/prover.rs` | Çarpım polinomu satırları | küme başına `bf` | Hayır | İndeksli |
| 6 | 3 | aynı | `Blind` | küme başına 1 | Hayır | İndeksli † |
| 7 | 3 | `plonk/lookup/prover.rs`, `commit_product` | Çarpım satırları + `Blind` | lookup başına `bf` + 1 | Hayır | İndeksli († yalnız `Blind`) |
| 8 | 3 | `plonk/shuffle/prover.rs` | Çarpım satırları + `Blind` | shuffle başına `bf` + 1 | Hayır | İndeksli († yalnız `Blind`) |
| 9 | 4 | `plonk/vanishing/prover.rs`, `commit` | `random_poly` katsayıları | `n` | **Evet** (stokta) | İndeksli |
| 10 | 4 | aynı | `Blind` | 1 | Hayır | İndeksli † |
| 11 | 5 | aynı dosya, `construct` | h parçalarının `Blind`'ları | parça başına 1 | Hayır | İndeksli † |
| 12 | 7 | `poly/kzg/multiopen/{gwc,shplonk}/prover.rs` | | 0 (`rng` parametresi kullanılmıyor) | Hayır | |

† KZG'de `commit` ve `commit_lagrange`, `Blind` argümanını yok sayar. Bu değerler proof byte'larına
girmez.

"Thread'e bağlı mı" sütunu stok kodu, "Durum" bu repodaki kodu anlatır.

## Bulgular

1. **Thread sayısına bağlı tek nokta 9 numara.** Stok kod thread başına bir alt seed çekiyordu. Bu hem
   polinomu hem de sonraki çekimlerin RNG konumunu değiştiriyordu. KZG'de sonraki çekimler (10, 11) proof'a
   girmediği için gözlenen farkın tamamı `random_poly`'den geliyor.
2. **Diğer noktalar stokta sabit sırada çekiliyordu.** Kesintisiz çalışmada tekrar üretilebilirdiler, ama aşama
   ortasından devam etmek RNG'nin iç durumunu gerektirirdi. Artık hepsi konum indeksli: prover, çağıranın
   RNG'sinden başta yalnızca 32 byte'lık bir anahtar çeker ve bütün maskeler `(anahtar, etiket, satır)`
   üçlüsünden türer. `prover_draws_only_the_key` testi bunu denetler.
3. **Prover dışındaki `OsRng`:** `kzg/strategy.rs` içindeki kullanım toplu doğrulamaya (verifier) ait;
   `ParamsKZG::new` ise SRS üretimine. Proof byte'larını etkilemezler.

## Türetmenin maliyeti

Proof başına `n` değer çeken tek yer 9 numaradır; diğerleri sütun başına birkaç satırdır. O adımın değer üretimi, stok
yöntemle (thread başına bir ChaCha20 üreteci) dönüşümlü ölçüldü. Apple M1, 21 çalıştırmanın ortancası:

| k | 1 thread: stok → indeksli | 8 thread: stok → indeksli |
|---|---|---|
| 14 | 4,38 → 4,71 ms | 1,30 → 1,31 ms |
| 16 | 16,90 → 18,76 ms | 4,45 → 4,80 ms |
| 18 | 55,45 → 60,08 ms | 16,62 → 17,56 ms |
| 20 | 254,86 → 279,51 ms | 90,40 → 95,80 ms |

Fark %1-11 arasında. Ölçüm sırasında makine boş değildi; k = 18 ve 20'nin tekrarında mutlak süreler değişti, fark yine
%8-10 çıktı. 8 thread'de k = 20'deki fark yaklaşık 6 ms'dir; aynı boyutta Merkle proof'u yaklaşık 32 saniye sürüyor.
İş anahtarının ve etiketlerin hesaplanması buna dahil değildir.

```bash
cargo run --release -p reprove-halo2 --example derivation_cost
```

## Tasarım dokümanından sapmalar

- **İş anahtarı `vk_digest` ve şema sürümünü de içeriyor.** Dokümandaki `K = PRF(seed; pp, x, H(w))`
  tanımında devre yalnızca `job_id`'ye giriyor. Aynı seed, x ve w ile iki farklı devre (ya da etiketlerin anlamı
  değişmiş yeni bir ReProve sürümü) aynı K'yı alır ve aynı maskeleri farklı polinomlarda kullanırdı.
- **Etikete `circuit: u16` eklendi.** `(aşama, tür, sütun)` 48 bit; çok devreli proof'ta iki devrenin aynı sütunu
  aynı maskeyi alırdı. Kalan 16 bit devre indeksi oldu.
- **Anahtar RNG üzerinden geçiyor.** `create_proof` imzası değişmesin diye prover, K'yı doğrudan almaz;
  K'dan başlatılan RNG'nin ilk 32 byte'ını anahtar olarak kullanır. Sonuç yine yalnızca K'ya bağlıdır.

## Maske tekrarına karşı denetim

Konum indeksli türetmede yanlış bir etiket, iki polinomun aynı maskeyi almasına yol açar ve gizliliği zayıflatır.
`audit` özelliği açıkken aynı `(etiket, indeks)` ikinci kez istenirse program durur:

```bash
cargo test --release -p reprove-halo2 --features audit
```

Test devresinde 1 ve 3 devreli proof'larda tekrar bulunmadı. Bu bir ispat değildir; yalnızca çalıştırılan devreleri kapsar.
