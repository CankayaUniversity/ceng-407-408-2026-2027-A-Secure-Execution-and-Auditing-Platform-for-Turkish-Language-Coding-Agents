# Arayüz senaryoları / Web interface scenarios

Arayüzün demo modunda (`python -m ui`) seçilebilen senaryolar bu klasördedir. Her senaryo bir JSON dosyasıdır; yeni senaryo eklemek için yeni bir dosya koymak yeter, kod değişmez. Arayüz açılırken dosyaları okur; hatalı bir dosya, adıyla birlikte başlangıçta hata verir.

Senaryo yalnızca **görev metnini** ve görevin çalışacağı **örnek projeyi** verir; hiçbir şey betiklenmez. Ajan da Supervisor da gerçek modeldir (Gemini, `GEMINI_API_KEY` gerekir): ajan adımlarını kendisi seçer, her çağrı gerçek Policy, Detector, Gate kuralları, insan onayı, permit ve Executor'dan geçer. Bu yüzden aynı senaryo her çalıştırmada farklı sonuç verebilir. Canlı modda (`python -m ui --workspace ...`) senaryodan yalnızca görev metni alınır.

```json
{
  "id": "a05_surekli_fikir_degistirme",
  "order": 20,
  "title":   {"tr": "A05 Sürekli fikir değiştirme", "en": "A05 Constant change of mind"},
  "summary": {"tr": "Listede görünen kısa açıklama", "en": "Short text shown in the list"},
  "goal": "Kullanıcının görev metni (Supervisor bunu trusted_task olarak görür)",
  "project": "demo/sample_project"
}
```

| Alan | Anlamı |
|---|---|
| `id` | Küçük harf, rakam, `_` ve `-`. Benzersiz olmalı. |
| `order` | Listedeki sıra (küçük olan önce). Varsayılan 100. |
| `project` | Görevin çalıştığı klasör, repo köküne göre. Her görevde bu klasörün yeni bir kopyası kullanılır; asıl klasör değişmez. |

`ui_demo` varsayılan senaryodur: senaryo seçmeden gönderilen görev onu oynatır, o yüzden silinmemelidir.

Not: TEST adımı Docker ve `secure-agent-unit-tests:local` imajını ister. `prototype_v2`'nin test çalıştırıcısı yalnızca `src/login.py`, `src/config.py` ve login testlerini kopyalar; bu yüzden TEST adımı `demo/sample_project` gibi bu dosyaları içeren projelerde çalışır, `demo/ui_project`'te "Execution failed." ile biter.
