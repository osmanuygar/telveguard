"""TLS doğrulaması: certifi kökleri + paketteki ara sertifikalar (ca/*.pem) + isteğe bağlı kurum CA'sı.

Doğrulama hiçbir koşulda kapatılmaz. Bazı kamu siteleri (ör. www.kvkk.gov.tr) ara sertifikayı
göndermiyor; eksik halka ca/ altına, kaynağı ve parmak iziyle birlikte eklenir."""
import os
import ssl
from pathlib import Path
from typing import Optional

import certifi

CA_KLASORU = Path(__file__).parent / "ca"


def ssl_baglami(ek_ca: Optional[str] = None) -> ssl.SSLContext:
    """ek_ca ya da MEVZUAT_CA_FILE: merkez sunucu TLS'i açan bir vekil sunucunun arkasındaysa onun CA'sı."""
    ctx = ssl.create_default_context(cafile=certifi.where())
    for pem in sorted(CA_KLASORU.glob("*.pem")):
        ctx.load_verify_locations(cafile=str(pem))
    ek = ek_ca or os.getenv("MEVZUAT_CA_FILE")
    if ek:
        ctx.load_verify_locations(cafile=ek)
    return ctx
