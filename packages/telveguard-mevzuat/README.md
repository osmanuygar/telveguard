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
| KVKK (karar, rehber, duyuru) | Sonraki adım |
| EUR-Lex | Sonraki adım |

## Çalıştırma

```bash
# Docker (önerilen: OCR için Tesseract + Türkçe dil paketi imajda)
docker build -t telveguard-mevzuat packages/telveguard-mevzuat
docker run --rm -v /veri/mevzuat:/veri telveguard-mevzuat                       # son başarılı günden bugüne
docker run --rm -v /veri/mevzuat:/veri telveguard-mevzuat topla --cikti /veri --baslangic 2024-01-01 --bitis 2024-01-31

# Doğrudan
pip install -e packages/telveguard-mevzuat
telve-mevzuat topla --cikti /veri/mevzuat --baslangic 2024-03-12
telve-mevzuat ozet  --cikti /veri/mevzuat
telve-mevzuat olc   --veri-seti datasets/mevzuat
```

Günlük çalıştırma için `--baslangic` vermeden cron'a koyun: son başarılı günün ertesinden bugüne
toplar. Başarısız bir gün (fihrist alınamadı, belge indirilemedi) "son başarılı gün"ü ilerletmez,
sonraki çalışmada tekrar denenir. Hata varsa çıkış kodu 1'dir.

| Ortam değişkeni | Anlamı |
| --- | --- |
| `MEVZUAT_USER_AGENT` | HTTP istemci adı (varsayılan `mevzuat-toplayici/<sürüm>`; kurum ya da kişi bilgisi içermez) |
| `LOG_LEVEL` | `INFO` (varsayılan): her aday bir satır |

İstekler arasında varsayılan 1 saniye beklenir (`--bekleme`); 5xx ve bağlantı hatalarında üç
deneme yapılır.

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
bir kez sayılır, puanlar toplanır, eşik ve üstü aday olur. Eşleşme büyük / küçük harf, Türkçe i / İ
/ ı ve şapka farkı gözetmez. Kurallar kod değişikliği olmadan YAML'dan ayarlanır; başka bir dosya
için `--kurallar`.

Öncelik yakalamadır. Neden tam metin: KVKK md. 9'u değiştiren 7499 sayılı Kanun'un başlığı "Ceza
Muhakemesi Kanunu ile Bazı Kanunlarda Değişiklik..." idi; başlığa bakan bir filtre onu kaçırırdı.

**Taranmış PDF:** Resmî Gazete'deki PDF belgelerin (Cumhurbaşkanı kararları, tebliğler, kurul
kararları, yargı kararları) gövdesi çoğunlukla taranmış görüntüdür. Metni olmayan ve görsel içeren
sayfa Tesseract ile okunur (`tesseract-ocr-tur`). Tesseract yoksa sayfa okunamayan sayılır, belge
`eksik_metin: true` ile işaretlenir ve `ozet` bunları ayrıca sayar: kör nokta sessiz kalmaz.

## Ölçüm

```bash
telve-mevzuat olc --veri-seti datasets/mevzuat [--yalniz-gozden-gecen]
```

Uyum biriminin etiketlediği referans veri setinde yakalama (recall), kesinlik, kaçan ve yanlış alarm
veren kayıtlar. İP2 geçidi: yakalama ≥ %95; altındaysa çıkış kodu 2. Yanlış alarm gerçek akışta
ölçülür: `ozet` toplanan günlere göre haftalık aday sayısını verir (hedef ≤ 5).
