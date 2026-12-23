# Rastgelelik tüketim denetimi (RQ1)

**Kapsam:** `halo2/` altındaki PSE halo2 fork'u (`halo2_backend` 0.4.0, KZG; GWC ve SHPLONK).
Bu fork'ta IPA yok. Yöntem: `rng`, `random(`, `OsRng`, `current_num_threads` ve `HashMap`/`HashSet`
kullanımlarının taranması, prover yolunun okunması.

`bf` = `cs.blinding_factors()`, `n` = 2^k. Yollar `halo2/halo2_backend/src/` altında.

| # | Aşama | Yer | Tür | Değer sayısı | Thread'e bağlı mı | Durum |
|---|---|---|---|---|---|---|
| 1 | 1 | `plonk/prover.rs`, `commit_phase` | Advice blinding satırları | blinding'li sütun başına `bf + 1` | Hayır | Sıralı |
| 2 | 1 | aynı | Advice `Blind` | blinding'li sütun başına 1 | Hayır | Sıralı † |
| 3 | 2 | `plonk/lookup/prover.rs`, `permute_expression_pair` | Permütasyonlu girdi ve tablo satırları | lookup başına `2(bf + 1)` | Hayır | Sıralı |
| 4 | 2 | aynı dosya, `lookup_commit_permuted` | `Blind` | lookup başına 2 | Hayır | Sıralı † |
| 5 | 3 | `plonk/permutation/prover.rs` | Çarpım polinomu satırları | küme başına `bf` | Hayır | Sıralı |
| 6 | 3 | aynı | `Blind` | küme başına 1 | Hayır | Sıralı † |
| 7 | 3 | `plonk/lookup/prover.rs`, `commit_product` | Çarpım satırları + `Blind` | lookup başına `bf` + 1 | Hayır | Sıralı († yalnız `Blind`) |
| 8 | 3 | `plonk/shuffle/prover.rs` | Çarpım satırları + `Blind` | shuffle başına `bf` + 1 | Hayır | Sıralı († yalnız `Blind`) |
| 9 | 4 | `plonk/vanishing/prover.rs`, `commit` | `random_poly` katsayıları | `n` | **Evet** (stokta) | **Konum indeksli** |
| 10 | 4 | aynı | `Blind` | 1 | Hayır | Sıralı † |
| 11 | 5 | aynı dosya, `construct` | h parçalarının `Blind`'ları | parça başına 1 | Hayır | Sıralı † |
| 12 | 7 | `poly/kzg/multiopen/{gwc,shplonk}/prover.rs` | | 0 (`rng` parametresi kullanılmıyor) | Hayır | |

† KZG'de `commit` ve `commit_lagrange`, `Blind` argümanını yok sayar. Bu değerler proof byte'larına
girmez; yalnızca sıralı RNG'yi ilerletir.

## Bulgular

1. **Thread sayısına bağlı tek nokta 9 numara.** Stok kod thread başına bir alt seed çekiyordu. Bu hem
   polinomu hem de sonraki çekimlerin RNG konumunu değiştiriyordu. KZG'de sonraki çekimler (10, 11) proof'a
   girmediği için gözlenen farkın tamamı `random_poly`'den geliyor.
2. **Diğer noktalar sabit sırada çekiliyor.** Sütunlar `BTreeSet` ile geziliyor; `HashSet` yalnızca üyelik testi
   için kullanılıyor. Kesintisiz çalışmada tekrar üretilebilirler, ama resume için yeterli değiller: aşama
   ortasından devam etmek RNG'nin iç durumunu gerektirir. 2. haftada 1, 3, 5, 7 ve 8 numaranın
   konum indeksli olması bu yüzden zorunlu.
3. **Prover dışındaki `OsRng`:** `kzg/strategy.rs` içindeki kullanım toplu doğrulamaya (verifier) ait;
   `ParamsKZG::new` ise SRS üretimine. Proof byte'larını etkilemezler.

## Tasarım dokümanından sapmalar

- **İş anahtarı `vk_digest` ve şema sürümünü de içeriyor.** Dokümandaki `K = PRF(seed; pp, x, H(w))`
  tanımında devre yalnızca `job_id`'ye giriyor. Aynı seed, x ve w ile iki farklı devre (ya da etiketlerin anlamı
  değişmiş yeni bir ReProve sürümü) aynı K'yı alır ve aynı maskeleri farklı polinomlarda kullanırdı.
- **Etikete `circuit: u16` eklendi.** `(aşama, tür, sütun)` 48 bit; çok devreli proof'ta iki devrenin aynı sütunu
  aynı maskeyi alırdı. Kalan 16 bit devre indeksi oldu.
- **Geçiş köprüsü:** Vanishing kaynağı şimdilik anahtarını çağıranın RNG'sinden çektiği 32 byte'tan alıyor.
  Böylece `create_proof` imzası değişmedi. Tüm noktalar dönüşünce doğrudan K kullanılacak.
