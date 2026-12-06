# Denetim ekranı

Bu yerel uygulama mevcut audit ve provenance SQLite dosyalarını salt okunur açar.
Görev ve istek seçimi, nihai karar/gerekçe, permit durumu, araç sonucu, olay akışı,
isteğe ait kaynak ilişkileri ve JSON raporu içerir. Gateway ve yürütme akışı değişmez.

## İlk çalıştırma — Mac / Linux

Python 3.11+ kullanın. Komutları depo kökünde çalıştırın.
Bağımlılıklar zaten kuruluysa sanal ortam adımlarını atlayabilirsiniz.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -e .
PYTHONPATH=src python -m demo.audit_viewer
PYTHONPATH=src python -m secure_agent.audit.viewer --audit-db data/audit-viewer-demo/audit.db
```

Tarayıcı: http://127.0.0.1:8765

Demo, normal okuma, README sonrası korunan hedef reddi, okuma hatası ve teslim
bildirimi eksik okuma ve bunu izleyen REVIEW kararı için altı örnek istek üretir. Hiçbir araç veya model çalışmaz;
permit ve karar olayları sentetik örneklerdir. Gerçek test sonucu olarak sunulmaz.
Hedef dizin varsa üzerine yazılmaz. Yeni örnek için
`--directory data/baska-ornek` kullanın.

Windows PowerShell:

```powershell
$env:PYTHONPATH = "src"
python -m demo.audit_viewer
python -m secure_agent.audit.viewer --audit-db data/audit-viewer-demo/audit.db
```

## Gerçek kayıtlar

```bash
PYTHONPATH=src python -m secure_agent.audit.viewer \
  --audit-db data/audit.db \
  --graph-db data/audit-provenance.db
```

Graph yolu verilmezse audit dosyasının yanındaki `<ad>-provenance.db` kullanılır.
Ekran eksik veritabanı oluşturmaz. Dosya yanlışsa kayıt hatası gösterir.
Başka port için `--port 8766` kullanın.

Uygulama ayrı bir servis olarak yalnızca `127.0.0.1` adresinde dinler.
Çok kullanıcılı kimlik doğrulama/yetkilendirme bu sürümün kapsamı dışındadır;
bu görüntüleyiciyi dış ağa veya ortak bir reverse proxy arkasına açmayın.
Host başlıkları yerel isimlerle sınırlıdır. Harici CDN veya JavaScript paketi yoktur.

## Dosyalar

| Dosya | Sorumluluk |
| --- | --- |
| `src/secure_agent/audit/reader.py` | Salt okunur sorgular, görev/istek özetleri, kayıt ve graph kapsam kontrolü |
| `src/secure_agent/audit/viewer.py` | Ayrı FastAPI uygulaması, GET API'leri ve yerel başlatıcı |
| `src/secure_agent/audit/static/index.html` | Türkçe ekranın yapısı |
| `src/secure_agent/audit/static/style.css` | Masaüstü ve mobil görünüm |
| `src/secure_agent/audit/static/app.js` | API bağlantısı, zaman akışı, SVG graph ve JSON indirme |
| `demo/audit_viewer.py` | Yeni klasörde açıkça örnek olarak adlandırılmış veri üretimi |
| `tests/integration/test_audit_viewer.py` | Salt okunurluk, kapsam ayrımı, hata ve eksik veri senaryoları |

## API

- `GET /api/audit/tasks`: Audit kayıtlarından çıkarılan görev kimlikleri; Task Registry değildir.
- `GET /api/audit/requests?task_id=...&limit=50&offset=0`: Sayfalı istek özetleri.
- `GET /api/audit/request?request_id=...`: Olaylar, gözlenen riskler, ilişkiler ve bütünlük durumu.

Görev kimliği çelişen istekler tüm istekler görünümünde uyarıyla gösterilir;
bir görevin listesine atanmaz. Metin araması yalnızca yüklenen sayfada çalışır.
İstek sayfası en fazla 100, tek isteğin ayrıntısı en fazla 1000 olay döndürür.
Büyük olay kümesi otomatik kesilmez; okuma hatası olarak bildirilir.

Kaynak içerikleri, düzenleme içerikleri, imza, nonce ve keyfi metadata API'ye
aktarılmaz. Metadata bilinen alanlarla sınırlandırılır. Tarayıcı metinleri
`textContent` ile oluşturur; audit metni HTML olarak çalıştırılmaz.
JSON raporu ekranda gösterilen aynı filtrelenmiş kanıtları içerir.

## Kanıtın sınırları

- ALLOW, aracın başarılı çalıştığı anlamına gelmez; araç sonucu ayrı gösterilir.
- Karar anındaki risk işaretleri kayıtlı `graph_assessment` olaylarından gelir.
  Kaynak ilişkileri ise seçilen graph veritabanının mevcut görünümüdür.
- Başarılı okumada kaynak/teslim ilişkisi eksikse `incomplete`;
  veritabanı bulunamıyor/bozuksa `unavailable` gösterilir. İkisi temiz sonuç sayılmaz.
- Graph verisi istek ve görev kimliğiyle sınırlandırılır. Kaynak kimliği audit sonucu
  ile eşleşmelidir. Dosyalar bağımsız anlık görüntülerdir; eşzamanlı yazımlarda yenileme gerekebilir.
- Teslim bildirimi, modelin içeriği kullandığını veya sonraki isteğin ondan kaynaklandığını kanıtlamaz.
- Log bütünlüğü mekanizması henüz uygulanmadı. `integrity.status = not_implemented`
  açıkça gösterilir. Tutarlı kayıtlar, değiştirilemez kayıtlar anlamına gelmez.
- Mevcut salt okunur sorgular prototip içindir; çok büyük veri kümelerinde
  görev indeksleri ve artımlı sorgular ayrıca değerlendirilmelidir.

## Kontrol

```bash
PYTHONPATH=src python -m pytest tests/integration/test_audit_viewer.py -q
```
