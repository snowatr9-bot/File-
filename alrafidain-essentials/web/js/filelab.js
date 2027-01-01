"use strict";
const T = {
  en: { back: "← Home", title: "File & Folder Forensics Lab", preview: "Preview: 43 of 48 engines. Malware detection needs ClamAV and YARA rules, which are not included yet. Copies of your files are analysed; originals are not changed.",
    files: "Files", folder: "Folder", scan: "Scan", cancel: "Cancel", json: "Save JSON report", uploading: "Uploading", scanning: "Scanning", queued: "Waiting", done: "Finished", error: "Failed", none: "Choose files or a folder first.", login: "Sign in on the home page first.",
    suspicious: "Suspicious", confirmed_malicious: "Confirmed malicious", inconclusive: "Inconclusive", insufficient_evidence: "Insufficient evidence", no_threat_detected: "No threat detected by the participating engines" },
  ar: { back: "الرئيسية →", title: "مختبر تحليل الملفات والمجلدات", preview: "نسخة تجريبية: ٤٣ محركاً من ٤٨. كشف البرمجيات الخبيثة يحتاج إلى ClamAV وقواعد YARA وهما غير مضمّنين بعد. تُحلَّل نسخ من ملفاتك ولا تتغير الأصول.",
    files: "ملفات", folder: "مجلد", scan: "فحص", cancel: "إلغاء", json: "حفظ تقرير JSON", uploading: "جارٍ الرفع", scanning: "جارٍ الفحص", queued: "في الانتظار", done: "اكتمل", error: "فشل", none: "اختر ملفات أو مجلداً أولاً.", login: "سجّل الدخول من الصفحة الرئيسية أولاً.",
    suspicious: "مشبوه", confirmed_malicious: "خبيث مؤكد", inconclusive: "غير حاسم", insufficient_evidence: "الأدلة غير كافية", no_threat_detected: "لم تكتشف المحركات المشاركة أي تهديد" },
};
const $ = (id) => document.getElementById(id);
let lang = "en", batch = null, report = null, stopped = false, state = "";
try { lang = localStorage.getItem("filelab_lang") === "ar" ? "ar" : "en"; } catch (e) {}
const t = (k) => T[lang][k] || k;
const word = (k) => (lang === "ar" && AR_WORDS[k]) || k;
// Messages without a translation get an Arabic lead-in and keep the technical text.
const msg = (s) => (lang !== "ar" || !s ? s : AR_TEXT[s] || `تعذّر إكمال التحليل (${s})`);
const facts = (ev) => Object.entries(ev).map(([k, v]) => `${(lang === "ar" && AR_FIELDS[k]) || k}: ${v}`).join(" · ");

async function api(path, method = "GET", body) {
  let token = null;
  try { token = sessionStorage.getItem("alrafidain_token"); } catch (e) {}
  const r = await fetch("/api/labs/file/batch" + path, { method, body, headers: token ? { Authorization: "Bearer " + token } : {} });
  if (r.status === 401) throw new Error(t("login"));
  const data = await r.json();
  if (!r.ok) throw new Error(data.error);
  return data;
}
function el(tag, text) { const e = document.createElement(tag); e.textContent = text; return e; }
function draw() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  document.querySelectorAll("[data-t]").forEach((e) => { e.textContent = t(e.dataset.t); });
  $("lang").textContent = lang === "ar" ? "English" : "العربية";
  $("state").textContent = state ? t(state) : "";
  $("results").replaceChildren(...((report && report.files) || []).map((f) => {
    const box = document.createElement("details");
    box.className = f.assessment;
    box.append(el("summary", `${f.path} — ${t(f.assessment)}`), el("p", `SHA-256: ${f.sha256 || "—"}`));
    if (f.note) box.append(el("p", msg(f.note)));
    for (const r of f.engines) {
      box.append(el("strong", `${r.name}: ${word(r.status)}`));
      if (r.error) box.append(el("p", msg(r.error)));
      for (const x of r.findings) box.append(el("p", `[${word(x.severity)}] ${(lang === "ar" && AR[x.code]) || x.title} ${msg(x.detail)} ${facts(x.evidence)}`));
    }
    return box;
  }));
}
$("lang").onclick = () => { lang = lang === "ar" ? "en" : "ar"; try { localStorage.setItem("filelab_lang", lang); } catch (e) {} draw(); };
$("scan").onclick = async () => {
  const files = [...$("files").files, ...$("folder").files];
  if (!files.length) { state = "none"; return draw(); }
  $("scan").disabled = true; $("cancel").disabled = false; $("json").disabled = true;
  report = null; stopped = false; $("bar").hidden = false;
  try {
    batch = (await api("", "POST")).id;
    state = "uploading"; draw();
    for (let i = 0; i < files.length && !stopped; i++) {
      const name = files[i].webkitRelativePath || files[i].name;
      await api(`/${batch}/upload?name=${encodeURIComponent(name)}`, "POST", files[i]);
      $("bar").value = (i + 1) / files.length;
    }
    if (!stopped) {
      await api(`/${batch}/start`, "POST");
      for (;;) {
        const s = await api(`/${batch}`);
        state = s.state; report = s.report; draw();
        if (s.progress.files_total) $("bar").value = (s.progress.files_done || 0) / s.progress.files_total;
        if (s.state === "done" || s.state === "error") break;
        await new Promise((ok) => setTimeout(ok, 700));
      }
    }
  } catch (e) { $("state").textContent = e.message; }
  $("scan").disabled = false; $("cancel").disabled = true; $("json").disabled = !report; $("bar").hidden = true;
};
$("cancel").onclick = () => { stopped = true; if (batch) api(`/${batch}/cancel`, "POST").catch(() => {}); };
$("json").onclick = () => {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
  a.download = `filelab-${report.scan_id}.json`;
  a.click();
};
draw();
