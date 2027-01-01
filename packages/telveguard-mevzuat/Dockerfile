# Mevzuat toplayıcı (Ar-Ge İP2). Merkez sunucuda çalışır (internete çıkar); gateway imajına girmez.
#   docker build -t telveguard-mevzuat packages/telveguard-mevzuat
#   docker run --rm -v /veri/mevzuat:/veri telveguard-mevzuat              # günlük: Resmî Gazete + KVKK + EUR-Lex
#   docker run --rm -v /veri/mevzuat:/veri telveguard-mevzuat topla --cikti /veri --baslangic 2024-01-01 --bitis 2024-01-31
FROM python:3.12-slim
# Resmî Gazete PDF'lerinin gövdesi çoğunlukla taranmış görüntüdür: OCR zorunlu (Türkçe)
RUN apt-get update \
    && apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-tur \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /srv
COPY . /tmp/telveguard-mevzuat
RUN pip install --no-cache-dir /tmp/telveguard-mevzuat && rm -rf /tmp/telveguard-mevzuat
USER 1001
VOLUME ["/veri"]
ENTRYPOINT ["telve-mevzuat"]
CMD ["topla", "--cikti", "/veri", "--kaynak", "hepsi"]
