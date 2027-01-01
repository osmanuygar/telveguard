# telveguard-mevzuat

Telveguard Ar-Ge İP2: mevzuat kaynaklarını tarar, her belgenin tam metnini çıkarır ve KVKK / AI Act
açısından ilgili olabilecekleri **aday** olarak işaretler. Adaylar uyum birimine gider; ilgili
olanlar İP3'te etki analizine ve sonunda mevzuat kataloğu güncellemesine dönüşür.

Toplayıcı **merkez sunucuda** çalışır (internete çıkar). Kurum içindeki gateway'e girmez; kurumlara
yalnızca onaylanmış katalog paketi gider.

> Ar-Ge prototipi. PyPI'a yayınlanmaz, gateway ile birlikte sürümlenmez.

## Durum

| Kaynak | Durum |
| --- | --- |
| Resmî Gazete | Var: günlük fihrist, mükerrer sayılar, HTML ve PDF (taranmış sayfalar OCR) |
| KVKK | Var: İlke Kararları, Kurul Kararları, Kurul Karar Özetleri, Rehberler, Duyurular |
| EUR-Lex | Var: AI Act ve GDPR'ı değiştiren, düzelten, kaldıran ya da onlara dayanan bağlayıcı işlemler (CELLAR SPARQL) |

## Çalıştırma

```bash
# Docker (önerilen: OCR için Tesseract + Türkçe dil paketi imajda)
docker build -t telveguard-mevzuat packages/telveguard-mevzuat
docker run --rm -v /veri/mevzuat:/veri telveguard-mevzuat                       # günlük: Resmî Gazete + KVKK + EUR-Lex
docker run --rm -v /veri/mevzuat:/veri telveguard-mevzuat topla --cikti /veri --baslangic 2024-01-01 --bitis 2024-01-31
docker run --rm -v /veri/mevzuat:/veri telveguard-mevzuat topla --cikti /veri --kaynak kvkk --tum   # KVKK arşivi (bir kez)

# Doğrudan
pip install -e packages/telveguard-mevzuat
telve-mevzuat topla --cikti /veri/mevzuat --baslangic 2024-03-12
telve-mevzuat ozet  --cikti /veri/mevzuat
telve-mevzuat olc   --veri-seti datasets/mevzuat
```

Günlük çalıştırma için `--kaynak hepsi` ile `--baslangic` vermeden cron'a koyun (Docker imajının
varsayılanı): Resmî Gazete son başarılı günün ertesinden bugüne, KVKK her bölümde bilinen belgeye
ulaşana kadar toplanır; EUR-Lex'te ilişkili işlemler her seferinde sorulur, yalnızca yenileri indirilir. Başarısız bir gün (fihrist alınamadı, belge indirilemedi) "son başarılı gün"ü ilerletmez,
sonraki çalışmada tekrar denenir. Hata varsa çıkış kodu 1'dir.

| Ortam değişkeni | Anlamı |
| --- | --- |
| `MEVZUAT_USER_AGENT` | HTTP istemci adı (varsayılan `mevzuat-toplayici/<sürüm>`; kurum ya da kişi bilgisi içermez) |
| `MEVZUAT_CA_FILE` | Ek CA (PEM): merkez sunucu TLS'i açan bir kurum vekil sunucusunun arkasındaysa |
| `LOG_LEVEL` | `INFO` (varsayılan): her aday bir satır |

İstekler arasında varsayılan 1 saniye beklenir (`--bekleme`); 5xx ve bağlantı hatalarında üç
deneme yapılır.

## KVKK

`www.kvkk.gov.tr` liste sayfaları en yeniden eskiye taranır. İlk kurulumda `--tum` ile arşivin
tamamı (bugün ~86 liste sayfası), sonra günlük çalıştırmada her bölüm bilinmeyen belge içermeyen
ilk sayfada biter. `--bolum` ile tek bölüm seçilebilir.

| Bağlantı | Nasıl alınır |
| --- | --- |
| Resmî Gazete PDF'i (İlke / Kurul kararları) | Resmî Gazete uyarlayıcısıyla **aynı id** (`2026-rg-20261008-6`): aynı belge iki kez toplanmaz |
| KVKK içerik sayfası (karar özeti, duyuru) | Gövde + sayfadaki KVKK PDF ekleri (en fazla 5); id `YYYY-kvkk-<içerik no>` |
| KVKK PDF'i (rehber, bülten) | Tarih listede yoksa PDF'in oluşturulma tarihi (`toplama.tarih_tahmini: pdf_olusturma`) |
| Başka site (ör. mevzuat.gov.tr) | Alınmaz, `dis_baglanti` olarak sayılır |

Belgenin bulunduğu liste `kaynak.kesif`'e yazılır (ör. `kvkk/ilke_kararlari`). Bir belge önce Resmî
Gazete fihristinden toplanmış, sonra KVKK karar listesinde görülmüşse kaydına keşif eklenir ve filtre
yeniden çalışır; belge tekrar indirilmez.

"Veri İhlali Bildirimleri" bölümü toplanmaz: tek tek veri sorumlularının ihlal duyurularıdır, kural
koymaz.

## EUR-Lex

AB Yayın Ofisi'nin açık CELLAR SPARQL uç noktası (kayıt gerekmez). Tüm AB Resmî Gazetesi taranmaz;
izlenen işlemlerle ilişkili belgeler sorulur. Sorgunun kendisi ilk filtredir.

| İzlenen | CELEX | Neden |
| --- | --- | --- |
| AI Act | 32024R1689 | Katalogdaki risk sınıfları, tarihler ve yükümlülükler (Digital Omnibus: 32026R1744) |
| GDPR | 32016R0679 | Yurt dışı aktarımın AB karşılığı: yeterlilik kararları, standart sözleşme maddeleri |

İlişkiler: değiştiren (`amends`), düzelten (`corrects`), kaldıran (`repeals`), dayanağı olan (`based_on`:
uygulama / yetki devri işlemleri, kararlar). Alınanlar:

- **Bağlayıcı işlemler** (CELEX sektör 3) ve Resmî Gazete C serisindeki Komisyon kılavuzları (`52...XC`).
  Parlamento kararları, Komisyon iletişimleri ve öneriler alınmaz (`baglayici_degil`).
- **İngilizce sürümü olanlar.** Düzeltmeler dile özgüdür: AI Act'in dört düzeltmesinin hiçbiri İngilizce
  değil (ör. 32024R1689R(03) yalnızca Çekçe). İngilizce metni değiştirmeyen düzeltme kataloğu etkilemez
  (`ingilizce_yok`).

Metin CELLAR içerik eşleştirmesiyle alınır (XHTML, yoksa PDF); bağlantı olarak EUR-Lex sayfası saklanır.
id `YYYY-eurlex-<celex>` (ör. `2026-eurlex-32026r1744`), `kaynak.kesif` ör. `eurlex/ai_act_amends`.
Canlı deneme (1.1.2027): 111 ilişkili belge, 20'si alındı (AI Act 5, GDPR 15), hepsi XHTML, 21 sn.

## TLS

Doğrulama kapatılmaz. `www.kvkk.gov.tr` ara sertifikayı göndermiyor; tarayıcılar ve macOS eksiği
kendisi tamamlar, Python / Linux tamamlamaz. Eksik halka (`GlobalSign GCC R46 OV TLS CA 2025`)
`telveguard_mevzuat/ca/` altında, kaynağı ve parmak iziyle; certifi köklerine eklenir. Süresi 23.6.2029'da
biter; bitişe 60 gün kala test kırılır. Yenisini eklemek için sunucu sertifikasının AIA adresinden
indirip `openssl verify -CAfile $(python -m certifi)` ile doğrulayın ve aynı klasöre koyun.

## Çıktı

Çıktı klasörü veri setiyle (`datasets/mevzuat`) aynı düzendedir. Toplanan belge, etiket eklenerek
doğrudan veri seti kaydına dönüşür; uyum birimi metinleri tek tek aramaz.

```
<cikti>/belgeler/<id>.yaml   kaynak (veri seti biçimi) + filtre kararı + toplama bilgisi
<cikti>/metinler/<id>.txt    tam metin
<cikti>/durum.json           kaynak başına son başarılı gün, son çalışma, son hatalar
```

```yaml
id: 2024-rg-20240312-1
kaynak:                       # datasets/mevzuat kaydının kaynak bloğuyla aynı
  tur: resmi_gazete
  baslik: Ceza Muhakemesi Kanunu ile Bazı Kanunlarda Değişiklik Yapılmasına Dair Kanun
  sayi: '7499'
  yayim_tarihi: '2024-03-12'
  url: https://www.resmigazete.gov.tr/eskiler/2024/03/20240312-1.htm
  metin: metinler/2024-rg-20240312-1.txt
filtre:
  aday: true
  puan: 23
  eslesmeler:                 # her kural için metindeki yeri: neden aday olduğu görülür
  - kural: kvkk_kanun_atfi
    puan: 5
    alinti: '... MADDE 33- 24/3/2016 tarihli ve 6698 sayılı Kişisel Verilerin Korunması Kanununun 6 ncı ...'
toplama:
  bolum: YASAMA BÖLÜMÜ
  tur_basligi: KANUN
  bicim: htm
  parmak_izi: <sha256>
```

## İlgi filtresi

Kural tabanlı ilk aşama: `telveguard_mevzuat/kurallar.yaml`. Her kural tam metinde (başlık dahil)
bir kez sayılır, puanlar toplanır, eşik ve üstü aday olur.

- `alan: kesif` kuralları belgenin bulunduğu listeye bakar: KVKK İlke / Kurul Kararları listesindeki
  her belge kural koyar ve metni okunamasa da aday olur.
- `haric` kuralları başlığa bakar; eşleşen belge puanı ne olursa olsun aday olmaz ve kararda hangi
  kuralla elendiği yazılır. Dar tutulur: yalnızca ihlal duyurusunun kendi başlık biçimi ve etkinlik
  haberleri. Canlı denemede "veri ihlali bildirimi" geçen her başlığı eleyen geniş bir desen, kural koyan
  bir Kurul kararını (2019/271) eliyordu. Eşleşme büyük / küçük harf, Türkçe i / İ
/ ı ve şapka farkı gözetmez. Kurallar kod değişikliği olmadan YAML'dan ayarlanır; başka bir dosya
için `--kurallar`.

Öncelik yakalamadır. Neden tam metin: KVKK md. 9'u değiştiren 7499 sayılı Kanun'un başlığı "Ceza
Muhakemesi Kanunu ile Bazı Kanunlarda Değişiklik..." idi; başlığa bakan bir filtre onu kaçırırdı.

**Taranmış PDF:** Resmî Gazete'deki PDF belgelerin (Cumhurbaşkanı kararları, tebliğler, kurul
kararları, yargı kararları) gövdesi çoğunlukla taranmış görüntüdür. Metni olmayan ve görsel içeren
sayfa Tesseract ile okunur (`tesseract-ocr-tur`). Tesseract yoksa sayfa okunamayan sayılır, belge
`eksik_metin: true` ile işaretlenir ve `ozet` bunları ayrıca sayar: kör nokta sessiz kalmaz.

### OCR süresi

Docker imajında (Apple M1 Pro, 10 çekirdek, aarch64; Tesseract tek iş parçacığı, `OMP_THREAD_LIMIT=1`),
iki Resmî Gazete günü, 1 sn nezaket beklemesi dahil:

| Gün | Belge | Sayfa | OCR sayfası | Süre | OCR sayfa başına |
| --- | --- | --- | --- | --- | --- |
| 12.3.2024 | 24 | 128 | 104 | 108 sn | ~0,8 sn |
| 12.12.2026 | 6 | 277 | 270 (247'si tek bir tebliğde) | 943 sn | ~3,5 sn |

Fark sayfa yoğunluğundan: 2026'daki SGK Sağlık Uygulama Tebliği sık tablolu, küçük puntolu; 2024'teki
kararlar seyrek metin. İki gün ortalama için yetmez; aralık olarak okuyun.

- **Günlük çalıştırma:** en kötü ölçülen gün ~16 dakika; günlük cron için sorun değil.
- **Geçmişe dönük (2024-01-01 – 2026-12-31, 1.096 gün):** günde 100–270 OCR sayfası ve sayfa başına
  0,8–3,5 sn varsayımıyla tek süreçte ~1 ile ~12 gün arası. Hızlandırmak için yıl başına ayrı çıktı
  klasörüyle en fazla 3 kap paralel çalıştırın (her biri kendi `--baslangic` / `--bitis` aralığıyla; aynı
  klasöre paralel yazmayın, `durum.json` yarışır) ve sonra `belgeler/` + `metinler/` klasörlerini
  birleştirin. Kaynak sitelere yükü artırmamak için paralel kap sayısını düşük tutun.
- İlk bir ayı toplayıp `ozet` ile gerçek günlük OCR sayfa sayısını görmek tahmini daraltır.

## Ölçüm

```bash
telve-mevzuat olc --veri-seti datasets/mevzuat [--yalniz-gozden-gecen]
```

Uyum biriminin etiketlediği referans veri setinde yakalama (recall), kesinlik, kaçan ve yanlış alarm
veren kayıtlar. İP2 geçidi: yakalama ≥ %95; altındaysa çıkış kodu 2. Yanlış alarm gerçek akışta
ölçülür: `ozet` toplanan günlere göre haftalık aday sayısını verir (hedef ≤ 5).
