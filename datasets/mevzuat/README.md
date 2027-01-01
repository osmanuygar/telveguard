# Mevzuat referans veri seti ve etiketleme rehberi

Bu klasör, Telveguard'ın mevzuat takip modüllerini ölçmek için uyum biriminin etiketlediği gerçek
mevzuat metinlerini tutar (Ar-Ge İP1). Etiketler, bir uyum uzmanının her metin için verdiği iki
kararı kaydeder:

1. **İlgili mi?** Bu metin Telveguard'ın bir çıktısını değiştiriyor mu? (İP2: toplayıcı)
2. **Neyi değiştiriyor?** Hangi alan, eski ve yeni değer, hangi tarihten itibaren ve metindeki hangi
   cümleye dayanarak? (İP3: etki analizi)

Modeller bu kararları uzmanla ne kadar aynı verdiğine göre ölçülür. Bu yüzden etiketler **bugünkü
Telveguard'ın ne yaptığına göre değil, metnin ne söylediğine göre** verilir.

## Klasör yapısı

```
datasets/mevzuat/
  README.md          bu rehber
  _sablon.yaml       yeni kayıt şablonu
  kayitlar/          her mevzuat metni için bir kayıt: <id>.yaml
  metinler/          her kaydın tam metni (düz metin): <id>.txt
```

Bir metin = bir kayıt. Aynı metin birden çok şeyi değiştiriyorsa kayıt birden çok **etki** içerir.

## Kapsam

**Kaynaklar** (`kaynak.tur`):

| Değer | Kaynak |
| --- | --- |
| `resmi_gazete` | Resmî Gazete'de yayımlanan kanun, yönetmelik, tebliğ |
| `kvkk_karar` | KVKK Kurul kararları |
| `kvkk_rehber` | KVKK rehberleri ve kılavuzları |
| `kvkk_duyuru` | KVKK duyuruları ve kamuoyu açıklamaları |
| `eur_lex` | AB mevzuatı (AI Act ve onu değiştiren düzenlemeler) |

**Dönem:** yayım tarihi **1 Ocak 2024 – 30 Kasım 2026** arasındaki metinler. Bu dönem, Telveguard
kataloğunun bugün dayandığı değişiklikleri (7499 sayılı Kanunla KVKK md. 9, AI Act, Digital Omnibus)
kapsar. Dönemde 50'den az ilgili metin çıkarsa başlangıç 1 Ocak 2022'ye çekilir (aşağıda: Hedef
büyüklük).

## Ne "ilgili" sayılır

Metin, aşağıdakilerden **en az birini** değiştiriyorsa ilgilidir (`ilgili: true`):

| Hedef (`hedef`) | Telveguard'da karşılığı | Örnek soru |
| --- | --- | --- |
| `katalog` | `gateway/app/catalog/regulation.yaml`: AI Act kullanım türleri, risk sınıfları, yürürlük tarihleri, yükümlülük metinleri, VERBİS kategorileri, yurt dışı aktarım notu | Yeni bir yasak mı geldi? Bir tarih ertelendi mi? Aktarım usulü değişti mi? |
| `politika` | `policies/*.yaml` kuralları: hangi veri hangi hedefe maskeli / engelli gider | Belirli bir veri türünün yurt dışına gönderilmesi yasaklandı mı? |
| `dedektor` | Tespit edilen kişisel veri türleri (TCKN, IBAN, plaka...) | Yeni bir kimlik numarası türü kişisel veri sayıldı mı? |
| `diger` | Yukarıdakilere girmeyen ama Telveguard'ı etkileyen | Denetim kaydı saklama süresi mi değişti? |

Telveguard'ın hiçbir çıktısını değiştirmeyen metin **ilgisizdir** (`ilgili: false`): başka bir
sektörü düzenleyen yönetmelik, belirli bir şirkete verilen ve yeni kural koymayan para cezası,
atama kararı gibi.

**Kararsız kalınan durumlar:** `ilgili: true` işaretleyin, gerekçeye kararsızlığı yazın ve `notlar`
alanına not düşün. Kaçırılan bir değişiklik, fazladan incelenen bir metinden daha pahalıdır.

## İlgisiz örnekler de gerekli

Model yalnızca ilgili metinlerle ölçülürse "her şey ilgili" diyen bir model de tam puan alır. Yanlış
alarm oranını ölçebilmek için ilgisiz metinler de etiketlenir:

- İlgili her metin için aynı kaynaktan, **aynı hafta** içinde yayımlanmış **en az 5 ilgisiz** metin
  ekleyin. Seçimi elle değil rastgele yapın (ör. o haftanın Resmî Gazete fihristinden her n'inci kayıt).
- İlgisiz kayıtta `etkiler` listesi olmaz; yalnızca kısa bir gerekçe yazılır.

## Kayıt nasıl doldurulur

1. `_sablon.yaml`'ı `kayitlar/<id>.yaml` olarak kopyalayın. **id** = `YYYY-kisa-ad` (yayım yılı +
   küçük harf, rakam ve tire), ör. `2024-kanun-7499`. Dosya adı ile `id` aynı olmalı.
2. Metnin tam halini `metinler/<id>.txt` dosyasına düz metin olarak koyun (resmî kaynaktan; PDF ise
   metni kopyalayın). Sayfa üst / alt bilgilerini silebilirsiniz, içeriği değiştirmeyin.
3. `kaynak` alanlarını doldurun: tür, resmî başlık, sayı, yayım tarihi, resmî URL. Kayıt toplayıcıdan
   (`packages/telveguard-mevzuat`) geliyorsa bu blok hazırdır; içindeki `kesif` alanını (belgenin
   bulunduğu liste, ör. `kvkk/ilke_kararlari`) silmeyin: filtrenin ölçümü onu kullanır.
4. `etiket.ilgili` ve `etiket.gerekce`.
5. İlgiliyse her değişiklik için bir **etki** ekleyin:

| Alan | Ne yazılır |
| --- | --- |
| `hedef` | `katalog`, `politika`, `dedektor` ya da `diger` |
| `alan` | Değişen şey. `katalog` için aşağıdaki listeden; diğerleri için kısa bir tanım |
| `islem` | `ekle` (yeni bir şey), `guncelle` (var olan değişti), `kaldir` (yürürlükten kalktı) |
| `eski` | Değişiklikten önceki değer (`guncelle`, `kaldir`) |
| `yeni` | Değişiklikten sonraki değer (`ekle`, `guncelle`) |
| `yururluk` | Bu etkinin uygulanmaya başladığı tarih. Yayım tarihinden farklı olabilir; metinde yoksa boş bırakın |
| `madde` | Metindeki madde / fıkra (ör. `md. 9/4`, `Ek III 4(a)`, `geçici md. 1`) |
| `kanit` | Değişikliği gösteren cümle (aşağıdaki kurala bakın) |

6. `etiketleyen.rumuz` ve `etiketleyen.tarih`.
7. Doğrulayın (aşağıda) ve ikinci göze verin.

### Kanıt kuralı

`kanit`, metinden **birebir** kopyalanmış, değişikliği gösteren **en kısa** cümle ya da cümle
parçasıdır. Doğrulayıcı alıntının metinde aynen geçtiğini kontrol eder (yalnızca satır sonu ve
fazla boşluk farkı yok sayılır). Kendi cümlenizle özetlemeyin; özet `gerekce` alanına yazılır.

Bu kural İP3'teki modelin de uyacağı kuraldır: model her önerisini metindeki bir cümleye dayandırmak
zorundadır. Referans veride özetlenmiş alıntı olursa modelin doğruluğu ölçülemez.

### Katalog alanları

`hedef: katalog` olduğunda `alan` şu biçimlerden biri olmalıdır (`<...>` yerine gerçek ad):

| Alan | Anlamı |
| --- | --- |
| `use_cases.<id>` | Bir kullanım türünün tamamı (yeni yasak / yüksek risk alanı eklenmesi, kaldırılması) |
| `use_cases.<id>.label` / `.risk` / `.ref` / `.applies_from` / `.extra_obligations` | Kullanım türünün adı, risk sınıfı, dayanak maddesi, yürürlük tarihi, ek yükümlülükleri |
| `use_cases.<id>.sources` | Kullanım türünün dayandığı kaynak listesi |
| `texts.ai_literacy` / `texts.high_risk_deployer` / `texts.high_risk_timing` / `texts.prohibited` / `texts.disclaimer` | Ortak yükümlülük metinleri |
| `sources.<id>` / `sources.<id>.title` / `.scope` / `.in_force` | Kataloğun dayandığı mevzuat kaydı |
| `verbis.categories.<VERI_TURU>` | Bir veri türünün VERBİS kategorisi (ör. `verbis.categories.TCKN`) |
| `verbis.transfer_basis_hint.text` | Yurt dışı aktarım dayanağı notu (KVKK md. 9) |
| `verbis.notes` | VERBİS taslağına eklenen notlar |

Kullanım türü adları (`recruitment`, `credit_scoring`, `chatbot_public`...) kataloğun kendisindedir.
Katalogda karşılığı olmayan yeni bir kullanım türü için kısa, İngilizce, alt çizgili bir ad uydurun
(ör. `use_cases.workplace_biometrics`) ve `islem: ekle` kullanın.

Doğrulayıcı alanın katalogda **bugün** var olup olmadığına bakmaz, yalnızca biçimine bakar: veri
seti geçmişteki değişiklikleri içerir, katalog ise bugünkü hali gösterir.

## İkinci göz

Her kayıt, etiketleyenden farklı bir uzman tarafından gözden geçirilir:

- Kabul ederse `ikinci_goz.karar: kabul`.
- Düzeltirse kaydı düzeltir, `karar: duzeltildi` yazar ve neyin değiştiğini `notlar`'a ekler.
- Anlaşmazlık kalırsa kayıt üçüncü bir uzmana gider; karar `notlar`'a yazılır.

Ölçümde yalnızca ikinci gözden geçmiş kayıtlar kullanılır. `duzeltildi` oranı, etiketleme
rehberinin ne kadar açık olduğunu da gösterir: yüksekse bu rehber güncellenir.

## Doğrulama

```bash
python3 scripts/mevzuat_veri_seti.py
```

Çıktı hataları dosya bazında listeler ve özet verir (kayıt, ilgili / ilgisiz, ikinci gözden geçen,
kaynak türüne göre dağılım). Aynı kontrol CI'da her PR'da koşar; hatalı kayıt birleştirilemez.

Denetlenenler: zorunlu alanlar, tarih biçimi, `id` = dosya adı, tekrar eden `id`, metin dosyasının
varlığı, ilgili kayıtta en az bir etki ve ilgisiz kayıtta hiç etki olmaması, katalog alanı biçimi,
kanıtın metinde birebir geçmesi, ikinci gözün etiketleyenden farklı olması.

## Gizlilik ve telif

- Etiketleyen ve ikinci göz için **gerçek ad değil rumuz** yazın (ör. `U1`, `U2`). Rumuz listesi
  uyum biriminde tutulur, repoya girmez.
- Kurum içi değerlendirme, müşteri adı ya da gizli bilgi yazmayın: veri seti yalnızca kamuya açık
  mevzuat metni ve bu metne dair etiket içerir.
- Kanun, yönetmelik ve resmî kararlar FSEK md. 31 uyarınca eser koruması dışındadır; AB mevzuatı
  EUR-Lex üzerinden yeniden kullanılabilir. Rehber gibi kurum yayınlarında kaynak URL'sini mutlaka yazın.

## Hedef büyüklük

İP1 geçidi şu üç koşul birlikte sağlanınca geçilir:

| Koşul | Hedef |
| --- | --- |
| İlgili kayıt | Dönemdeki ilgili metinlerin **tamamı**, en az **50** |
| İlgisiz kayıt | Her ilgili kayıt için en az 5, toplamda en az **250** |
| İkinci göz | Kayıtların **%100**'ü ikinci gözden geçmiş |

**Neden 50:** İP2'nin hedefi ilgili metinlerin %95'ini yakalamak. 50 ilgili kayıtta tek bir kaçırma
oranı 2 puan değiştirir, yani hedef anlamlı ölçülür; 10 kayıtta tek kaçırma 10 puan değiştirirdi.
Dönemde 50'den az ilgili metin varsa dönem 2022 başına uzatılır; o da yetmezse eldeki tüm ilgili
metinlerle devam edilir ve sonuçlar bu sınırlamayla raporlanır.

**Neden 5'e 1:** yanlış alarm oranı (İP2 hedefi: haftada en fazla 5 ilgisiz uyarı) ancak yeterince
ilgisiz metinle ölçülür. Gerçekte ilgisiz metinler çok daha fazladır; 5'e 1 etiketleme yükünü makul
tutan alt sınırdır.

**Kaynak dağılımı:** her kaynak türünden (`kaynak.tur`) ilgili kayıt olması hedeflenir; bir türde
dönem boyunca ilgili metin çıkmazsa bu, doğrulayıcı özetinde görünür ve raporda belirtilir.

**İş yükü tahmini:** ilgili kayıt başına yaklaşık 30 dakika (metni okuma, etkileri ve kanıtları
çıkarma), ilgisiz kayıt başına yaklaşık 5 dakika, ikinci göz kayıt başına bunun yarısı. Asgari hedef
için toplam yaklaşık 70 saat; iki uzmanla 4–6 haftalık yarı zamanlı iş. Bu bir tahmindir; ilk 20 kayıttan
sonra gerçek süreyle güncellenir.
