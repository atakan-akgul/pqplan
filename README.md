# pqplan

Spring Boot tabanlı Java uygulamaları için kuantum sonrası kriptografiye (PQC) geçiş planlayıcısı (bitirme tezi).

Hedeflenen üç katman:
1. **Envanter tamamlama:** Maven bağımlılıkları, Semgrep ile üst seviye kütüphane kullanımları, Spring/Kafka
   konfigürasyonu; isteğe bağlı olarak CBOMkit CBOM'u ile birleştirme → CycloneDX 1.6 CBOM.
2. **Önceliklendirme:** kaynaklı karar tablosu (Kritik/Yüksek/Orta/Düşük).
3. **Geçiş önerisi:** sürüm duyarlı bilgi tabanı.

## Durum
| Sürüm | İçerik |
|---|---|
| 0.1.0 (Aralık 2026) | Maven bağımlılık tarayıcısı (pom.xml + `mvn dependency:tree` çıktısı), CycloneDX 1.6 çıktısı |
| 0.2.0 (Aralık 2026) | Spring/Kafka konfigürasyon tarayıcısı (server.ssl, SSL bundle'ları, OAuth2 resource server JWT, Kafka TLS/SASL) |

## Kurulum ve kullanım
```
pip install git+https://github.com/atakan-akgul/pqplan
pqplan scan <proje-dizini> --out <çıktı-dizini> --run-maven
# veya hazır bir bağımlılık ağacıyla:
pqplan scan <proje-dizini> --out <çıktı-dizini> --dep-tree dependency-tree.txt
```
Çıktı: `<çıktı-dizini>/cbom.json` (CycloneDX 1.6) ve `summary.txt`.

## Bağımlılık tarayıcısı
- Kriptografi açısından ilgili bileşenler `src/pqplan/data/crypto_libraries.yaml` kataloğundan eşleştirilir
  (jjwt, nimbus-jose-jwt, auth0 java-jwt, jose4j, BouncyCastle, Spring Security crypto/oauth2-jose, kafka-clients,
  Tomcat, Netty, Spring Boot).
- Geçişli bağımlılıklar için `mvn dependency:tree` çıktısı gerekir; verilmezse yalnızca `pom.xml`'deki doğrudan
  bağımlılıklar taranır ve bu durum özette not edilir.
- Maven kapsamı `test` olan bağımlılıklar üretim envanterine alınmaz, özetin "kapsam dışı" bölümünde listelenir.
- Her bileşen için `pqplan:path` özelliği, kök projeden o bağımlılığa giden zinciri verir.

## Konfigürasyon tarayıcısı
`src/main/resources/application*.yml|yaml|properties` (ve `bootstrap*`) dosyalarını okur:
- **Sunucu TLS'i** (`server.ssl.*`): `enabled: false` ise bulgu üretmez; anahtar deposu yolu/türü, protokoller,
  şifre takımları ve mTLS (`client-auth`) özellik olarak yazılır. Böylece Theia'nın içini okuyamadığı parolalı
  PKCS12 deposunun hangi TLS uç noktasında kullanıldığı envantere girer.
- **SSL bundle'ları** (`spring.ssl.bundle.{jks,pem}.<ad>`): tanım ve kullanıldığı yer (`server.ssl.bundle`,
  `spring.kafka.ssl.bundle`) birbirine bağlanır.
- **OAuth2 resource server JWT**: `jws-algorithms` yoksa Spring Security'nin varsayılanı RS256 **örtük** olarak
  raporlanır.
- **Kafka** (`spring.kafka[.producer|.consumer|.admin|.streams]`): `security.protocol` SSL/SASL_SSL, `ssl.*`,
  `properties.ssl.*`, `properties.sasl.mechanism` (PLAINTEXT için TLS bulgusu üretilmez).
- Spring'in gevşek bağlama kuralına uygun olarak `keyStore`, `key-store`, `key_store` aynı kabul edilir;
  çok belgeli YAML ve `spring.config.activate.on-profile` desteklenir; yorumlar yok sayılır.

## Testler
```
pip install -e .
python -m unittest discover -s tests -v
```

## Değerlendirme
Benchmark: https://github.com/atakan-akgul/pqc-bench
