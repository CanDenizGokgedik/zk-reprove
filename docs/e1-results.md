# E1: thread sayısından bağımsızlık

**Ortam:** Apple M1 (8 çekirdek), macOS, Rust 1.90, release. **Devre:** iki fazlı advice, lookup, permutation
(public input dahil) ve shuffle içeren tek test devresi. Tek seed, k = 8, 10, 12; thread = 1, 2, 3, 4, 8; her biri iki kez.

| k | Stok: farklı proof | zk-reprove: farklı proof | Doğrulanan (her iki durumda) |
|---|---|---|---|
| 8 | 5 | **1** | 10/10 |
| 10 | 5 | **1** | 10/10 |
| 12 | 5 | **1** | 10/10 |

Doğrulama, fork'un değiştirilmemiş verifier koduyla yapıldı. `e1_threads` testi k = 8'de 300 thread'i de (thread > satır) dener.

Yeni hash'ler stok hash'lerin hiçbirine eşit değil ve olmaları da beklenmiyor: aynı seed'den farklı bir türetme yapılıyor.

**Gösterilmeyenler:** x86-64 (E4), streaming (E3), k > 12 ve maliyet. Merkle üyelik devresi yalnızca k = 11'de, 1, 2, 3 ve 8 thread ile denendi (hep aynı proof). Çok devreli proof yalnızca k = 8'de, 2 devre ve 1/8 thread ile denendi.
Süreler kontrollü ölçülmedi.

```bash
cargo run --release -p reprove-halo2 --example determinism
```
