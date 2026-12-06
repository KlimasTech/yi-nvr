# yi-nvr

Lekki, minimalistyczny panel NVR dla kamer [yi-cam](https://github.com/KlimasTech/yi-cam) oraz dowolnych kamer RTSP. Jedna ciemna strona po polsku (wspólny styl z `yi-cam`), wbudowany podgląd na żywo przez **go2rtc** oraz własny serwer **FTP** do odbierania nagrań i zdjęć z kamer z automatyczną retencją.

Wszystko działa w jednym procesie / kontenerze: `aiohttp` (panel WWW + API + proxy do go2rtc), `pyftpdlib` (serwer FTP w wątku) oraz `go2rtc` (podproces nasłuchujący wyłącznie na `127.0.0.1`).

## Funkcje panelu

- **Podgląd**: siatka kamer (`1`, `2`, `4`, `6`, `8` kafelków), strumień podglądowy (`sub`) w siatce i pełna jakość (`main`) na pełnym ekranie, transmisja przez WebRTC / MSE / MP4 (go2rtc).
- **Nagrania**: przeglądanie plików przysłanych przez kamery na FTP (z podziałem na kamery), odtwarzanie wideo i podgląd zdjęć w przeglądarce, usuwanie plików.
- **Kamery**: dodawanie, edycja, zmiana kolejności, włączanie/wyłączanie oraz test połączenia dla dwóch typów źródeł:
  - **RTSP** (`rtsp://…`, strumień główny i opcjonalny pomocniczy),
  - **go2rtc (yi-cam)** — połączenie bezpośrednio z `GO2RTC_WEB` na porcie `1984` kamery (`HTTP-FLV`).
- **Ustawienia**:
  - logowanie administratora (wymagane przy pierwszym uruchomieniu) oraz opcjonalne hasło podglądu (`view`),
  - konfiguracja serwera FTP (włącz/wyłącz, port, użytkownik, losowo generowane hasło, zakres portów pasywnych, opcjonalny `public_ip`),
  - automatyczna retencja nagrań (limit dni i limit GB — domyślnie `14 dni` / `50 GB`),
  - status usług (`go2rtc`, `FTP`, ostatnie zdarzenia FTP, zajętość dysku).

## Uruchomienie (Docker)

1. Dostosuj ścieżkę wolumenu `/data` w `docker-compose.yml` do katalogu na swoim hoście (domyślnie jest tam ścieżka z OMV):
   ```yaml
   volumes:
     - ./data:/data
   ```
2. Zbuduj i uruchom kontener:
   ```bash
   docker compose up -d --build
   ```
3. Otwórz panel w przeglądarce pod `http://<adres-serwera>:8099` i ustaw hasło administratora (min. 6 znaków).

Kontener domyślnie działa w `network_mode: host` (ułatwia FTP pasywny i WebRTC bez NAT-u).

### Porty

| Port | Przeznaczenie |
|---|---|
| `8099` | Panel WWW i API (proxy do go2rtc) |
| `2121` | Wbudowany serwer FTP dla kamer |
| `30000-30009` | Zakres portów pasywnych FTP |
| `8555` | WebRTC (go2rtc) |

### Zmienne środowiskowe

| Zmienna | Domyślnie | Opis |
|---|---|---|
| `NVR_DATA` | `/data` (w Dockerze) | Katalog na `config.json`, `sessions.json`, `go2rtc.yaml` i `ftp/` |
| `NVR_PORT` | `8099` | Port panelu WWW |
| `NVR_WEBRTC_PORT` | `8555` | Port WebRTC dla go2rtc |
| `NVR_PUBLIC_IP` | *(puste)* | Zewnętrzny adres IP dla FTP/WebRTC (jeśli nie ustawiony w panelu) |
| `GO2RTC_BIN` | `go2rtc` | Ścieżka do binarki `go2rtc` |

## Rozwój / budowanie UI

Panel WWW składa się z `ui/head.html` + `ui/body.html` do pojedynczego pliku `app/static/index.html`:

```bash
python build.py   # generuje app/static/index.html i sprawdza JS przez node --check
```

Układ projektu:

```text
app/main.py          backend aiohttp + proxy go2rtc + serwer FTP (pyftpdlib) + retencja
app/static/index.html zbudowany panel WWW (wynik build.py)
ui/head.html         style i nagłówek (spójne z yi-cam)
ui/body.html         interfejs i logika JS panelu
build.py             składanie index.html + weryfikacja składni JS
Dockerfile           obraz Python 3.12-slim + go2rtc
docker-compose.yml   uruchomienie kontenera
```
