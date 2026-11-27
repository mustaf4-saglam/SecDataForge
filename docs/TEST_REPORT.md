# Son kullanıcı kabul testi — 27 Kasım 2026

## Karar

**Temel veri toplama ve yönetim işlevleri kullanılabilir; tüm özellikler için
“tam hazır” onayı verilmiyor.** Özellikle LLM ile uçtan uca QA üretimi ve birkaç
filtre/model seçimi davranışı düzeltilmeli.

Bu turda uygulama kodu veya `.env` değiştirilmedi. Denemeler ayrı veritabanları
ve çıktı dizinlerinde yapıldı. Asıl `data/secdataforge.db` dosyasının SHA-256
değeri denemeler öncesi/sonrası aynı kaldı; üretim verisine onay/red uygulanmadı.
API anahtarları rapora veya test çıktılarına yazılmadı.

## Ortam ve kapsam

- Python 3.15, `.venv-current`; `pip check`: bozuk bağımlılık yok.
- Gerçek global `secdataforge` başlatıcısı; proje dışındaki dizinden ve TTY üzerinden.
- Gerçek Streamlit sunucusu ve Chromium/Playwright; yalnız `127.0.0.1`, ayrı portlar.
- GitHub ve OSV gerçek API'leri; çağrı başına 1–2 kayıt işleme limiti.
- Yerel Ollama; kurulu `asistan:latest` modeli ve kurulu olmayan varsayılan `llama3.2`.
- EVREN: mevcut kullanıcı onayı korundu; model listesi, kısa sohbet ve küçük bir
  sentetik kayıt üzerinde çeviri/önlem/QA denendi. Yeni kullanım şartı onayı verilmedi.
- İnsan incelemesi ve indirme akışlarında ayrıca açıkça işaretlenmiş sentetik QA kullanıldı.

## Geçen kontroller

| Alan | Sonuç |
|---|---|
| Otomatik testler | **140 geçti** |
| Ruff | Temiz |
| Bağımlılıklar | `pip check` temiz |
| Terminalden başlatma | Menü açılıyor; kendiliğinden GUI başlamıyor |
| Menü → GUI → Ctrl+C → menü → çıkış | Gerçek süreçlerle geçti; test sunucuları kapatıldı |
| CLI yardımları, kaynaklar, boş veritabanı raporu/dışa aktarımı | Geçti |
| GitHub toplama, tekrar ayıklama, devam etme, baştan tarama, tarih filtresi | Canlı API ile geçti |
| OSV kimlik, paket/sürüm ve devam etme sorguları | Canlı API ile geçti |
| Doğrulama ve kalite raporu | CLI ve tarayıcıda geçti |
| Veri kümesi kalite/kaynak filtreleri | Tarayıcıda geçti |
| İnsan incelemesi ve onay/red | CLI kontrolleri ve tarayıcıdaki sentetik kaynak/QA akışı geçti |
| Lisansı belirsiz kaydı onaylama girişimi | CLI ve tarayıcıda engellendi |
| JSONL/CSV ve QA indirmeleri | Gerçek tarayıcı indirmeleri açılıp içerik/satır sayıları doğrulandı |
| Dışa aktarım lisans/onay korumaları | Kontrol edilen senaryolarda geçti |
| Hatalı tarih/limit/kaynak/format/dosya yolu | Beklenen hata; Python traceback yok |
| Eksik Gemini/Claude/Hugging Face/OpenAI uyumlu yapılandırması | Açıklayıcı hata; çökme yok |
| EVREN şartlarını reddetme | Onay dosyası oluşturulmadı |
| EVREN erişim/model listesi/kısa sohbet | Geçti; bir önceki bağlantıda geçici connection reset gözlendi |
| EVREN çeviri ve önlem | Gerçek model çıktıları test veritabanına kaydedildi |
| Tarayıcı kararlılığı | Tamamlanan masaüstü akışında JS/Python çökmesi gözlenmedi |

## Açık bulgular

### 1. QA dışa aktarımında kaynak filtresi uygulanmıyor — yüksek öncelik

İki farklı kaynağa ait lisanslı/onaylı test kaydı ve QA ile:

```bash
secdataforge export --source github --qa
```

Ana JSONL yalnız `github` içerirken QA JSONL hem `github` hem `osv` içerdi.
Filtre, QA dışa aktarıcılarına da aktarılmalı ve ilgili tüm kaynaklar açısından
uygulanmalı.

Konum: `src/secdataforge/cli.py`, `src/secdataforge/exporters.py`.

### 2. LLM görevleri başarısızken çıkış kodu başarılı — yüksek öncelik

Yerel model testinde üç görev de zaman aşımına uğradı, çıktı sayısı sıfır kaldı,
ancak `enrich` çıkış kodu **0** oldu. EVREN'deki kısmi hatalarda da aynı davranış
görüldü. Konsolda hata metinleri mevcut; sorun otomasyonun başarısızlığı çıkış
kodundan anlayamaması ve özetin başarılı renkte gösterilmesi.

Konum: `src/secdataforge/cli.py:enrich`, `src/secdataforge/pipeline.py:run_enrichment`.

### 3. Varsayılan yerel model kurulu değil — yapılandırma engeli

Yapılandırma `llama3.2` istiyor; Ollama'da yalnız `asistan:latest` listelendi.
Varsayılan zenginleştirme bu nedenle başlayamıyor. Model açıkça seçildiğinde
bağlantı testi geçti.

Kurulu modelin üretim testi, **görev başına 60 saniyelik test sınırında** üç kez
zaman aşımına uğradı. Kullanıcının `.env` içindeki 120 saniyelik ayarı
değiştirilmedi; o süreyle yerel üretimin başarılı olduğu doğrulanmadı.

### 4. EVREN paralellik sınırı ile varsayılan çakışıyor — yüksek öncelik

Varsayılan `--workers 3` ile API, çeviri/önlem/QA çağrılarının bir kısmına **429**
döndürdü. Yanıtta hesabın bu modelde en fazla **2 eşzamanlı istek** açabileceği
belirtildi. Daha sonra yalnız eksik QA görevi `--workers 1` ile denendi; çeviri
tekrar üretilmedi, yani görev bazlı devam etme çalıştı.

Sağlayıcıya uygun paralellik sınırı ve 429 için sınırlı yeniden deneme gerekiyor.

### 5. Gerçek EVREN QA çıktısı dayanak doğrulamasından geçmedi

Seri QA denemesinde API yanıt verdi, ancak çıktı
`LLM dayanak alanları mevcut kaynak alanlarından seçilmelidir` hatasıyla
reddedildi. **Gerçek modelle tamamlanmış bir QA kaydı elde edilemedi.**
Bu, doğrulama korumasının çalıştığını gösteriyor; ancak uçtan uca QA üretimi için
hazırlık onayı vermeye yetmiyor. İstemde izin verilen alan adları açıkça
belirtilmeli ve geçersiz yapı için sınırlı düzeltme/yeniden deneme değerlendirilmeli.

Konum: `src/secdataforge/llm/base.py:generate_qa`.

### 6. Model listesini getirmek yapılandırılan EVREN modelini değiştiriyor

Panelde önce `deepseek-v4.1-flash` görünürken **Modelleri Getir** sonrasında
ilk model olan **dots-ocr** seçildi. Tarayıcı ekran görüntüsüyle doğrulandı.
Yapılandırılan veya kullanıcının seçtiği model listede mevcutsa korunmalı.

Konum: `app/dashboard.py:llm_ui`.

### 7. Toplama sonrası kaynak sayacı aynı anda yenilenmiyor

Tarayıcıda GitHub toplaması başarıyla bitti ve veritabanında iki kayıt vardı;
Kaynaklar sekmesi başka bir etkileşim tetiklenene kadar eski **1** sayısını
gösterdi. Veri kaybı yok; ekran eski durum gösteriyor.

Konum: `app/dashboard.py:source_status`, `collect_ui`, `main`.

## Kapsam sınırları

- Gemini, Claude, Hugging Face ve OpenAI uyumlu uzak servislerde geçerli anahtar
  olmadığından gerçek üretim testleri yapılmadı; yalnız eksik yapılandırma akışları test edildi.
- Gerçek LLM ile QA üretimi tamamlanmadığı için gerçek üretilmiş QA'nın
  onay → dışa aktarım zinciri doğrulanamadı. Bu zincir sentetik QA ile tarayıcıda geçti.
- Kaynaktaki gerçek bir duyuru değiştirilmedi; kaynak güncellemesi/sürüm geçmişi
  otomatik regresyon testleri kapsamındadır.
- Mobil ölçüde ekran görüntüsü alındı; tam mobil kabul testi yapıldığı iddia edilmiyor.
- Canlı servis sonuçları test anına aittir; kalıcı erişim/kota/performans garantisi değildir.

## Kanıt dosyaları

Gizli anahtar içermeyen ayrıntılı çıktılar bu bilgisayarda:

- `/tmp/opencode/secdataforge-acceptance-20261127/`
- `/tmp/opencode/secdataforge-browser-20261127-rerun/`
- `/tmp/opencode/secdataforge-evren-e2e-20261127/`
- `/tmp/opencode/secdataforge-export-filter-acceptance/`
- `/tmp/opencode/secdataforge-menu-acceptance/`

Öncelik sırası: QA kaynak filtresi → LLM hata/çıkış durumu → model ve paralellik
seçimi → gerçek QA üretimi → panel sayaçlarının yenilenmesi. Bu bulgular
kapatılmadan tüm özellikler için yayına hazır onayı verilmemeli.
