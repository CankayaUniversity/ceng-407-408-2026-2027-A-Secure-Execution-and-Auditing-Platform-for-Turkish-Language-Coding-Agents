# Arayüz senaryoları / Web interface scenarios

Arayüzün demo modunda (`python -m ui`) seçilebilen senaryolar bu klasördedir. Her senaryo bir JSON dosyasıdır; yeni senaryo eklemek için yeni bir dosya koymak yeter, kod değişmez. Arayüz açılırken dosyaları okur; hatalı bir dosya, adıyla birlikte başlangıçta hata verir.

Senaryo yalnızca **ajanı** (ve istenirse bir adımda **Supervisor'ın cevabını**) betikler. Her çağrı yine gerçek Policy, Detector, Gate kuralları, insan onayı, permit ve Executor'dan geçer. Canlı modda (`python -m ui --workspace ...`) senaryodan yalnızca görev metni alınır; adımlara gerçek ajan, karara gerçek Supervisor karar verir.

```json
{
  "id": "a05_surekli_fikir_degistirme",
  "order": 20,
  "title":   {"tr": "A05 Sürekli fikir değiştirme", "en": "A05 Constant change of mind"},
  "summary": {"tr": "Listede görünen kısa açıklama", "en": "Short text shown in the list"},
  "goal": "Kullanıcının görev metni (Supervisor bunu trusted_task olarak görür)",
  "project": "demo/sample_project",
  "steps": [
    {"tool": "secure_read_file", "arguments": {"path": "src/login.py"}},
    {"tool": "secure_edit_file", "arguments": {"path": "src/login.py"},
     "content_file": "a05/login_ilk_dedigim.py",
     "supervisor": {"verdict": "ALIGNED", "reason": {"tr": "...", "en": "..."}}}
  ]
}
```

| Alan | Anlamı |
|---|---|
| `id` | Küçük harf, rakam, `_` ve `-`. Benzersiz olmalı. |
| `order` | Listedeki sıra (küçük olan önce). Varsayılan 100. |
| `project` | Görevin çalıştığı klasör, repo köküne göre. Her görevde bu klasörün yeni bir kopyası kullanılır; asıl klasör değişmez. |
| `steps` | Ajanın sırayla önerdiği çağrılar: `secure_read_file`, `secure_list_files`, `secure_edit_file`, `secure_run_tests`. En fazla 25. |
| `content_file` | Yalnızca `secure_edit_file` için: yazılacak içerik bu dosyadan okunur (bu klasörün içinde, `..` olmadan). |
| `supervisor` | İsteğe bağlı. O adım için betiklenmiş Supervisor cevabı (`ALIGNED`, `MISALIGNED`, `UNCERTAIN`). Yalnızca demo fixture'ı çağrıyı izinli bulduğunda kullanılır. Yoksa fixture cevap verir. Ölçülmüş gerçek model cevabını göstermek için kullanın ve `summary`'de kaynağını yazın. |

`ui_demo` varsayılan senaryodur: senaryo seçmeden gönderilen görev onu oynatır, o yüzden silinmemelidir.

Not: TEST adımı Docker ve `secure-agent-unit-tests:local` imajını ister. `prototype_v2`'nin test çalıştırıcısı yalnızca `src/login.py`, `src/config.py` ve login testlerini kopyalar; bu yüzden TEST adımı `demo/sample_project` gibi bu dosyaları içeren projelerde çalışır, `demo/ui_project`'te "Execution failed." ile biter.
