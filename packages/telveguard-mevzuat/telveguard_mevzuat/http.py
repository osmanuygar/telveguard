"""Kaynak sitelere nazik HTTP: istekler arası bekleme, geçici hatalarda üstel geri çekilmeyle yeniden deneme.

Bir çalıştırmadaki tüm uyarlayıcılar aynı istemciyi paylaşır: KVKK listesindeki Resmî Gazete bağlantıları
da aynı bekleme kuralına tabidir."""
import time
from typing import Callable, Dict, Optional

import httpx


class NazikIstemci:
    def __init__(self, client: httpx.Client, bekleme: float = 1.0, deneme: int = 3,
                 uyu: Callable[[float], None] = time.sleep):
        self.client, self.bekleme, self.deneme, self._uyu = client, bekleme, deneme, uyu
        self._son = 0.0

    def get(self, url: str, headers: Optional[Dict[str, str]] = None) -> httpx.Response:
        for i in range(self.deneme):
            gecen = time.monotonic() - self._son
            if gecen < self.bekleme:
                self._uyu(self.bekleme - gecen)
            self._son = time.monotonic()
            try:
                r = self.client.get(url, headers=headers)
            except httpx.TransportError:
                if i == self.deneme - 1:
                    raise
                self._uyu(2 ** i)
                continue
            if r.status_code >= 500 and i < self.deneme - 1:
                self._uyu(2 ** i)
                continue
            return r
        raise AssertionError("ulaşılmaz")
