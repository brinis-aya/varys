// Interface language: English (source), French, Arabic (right-to-left).
// t("English text") returns the translation, or the English text when none exists yet,
// so an untranslated string never breaks a page. {name} placeholders are filled from `vars`.
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";

export const LANGS = [
  ["en", "English"],
  ["fr", "Français"],
  ["ar", "العربية"],
];

const FR = {
  // navigation
  Monitor: "Surveiller", Operate: "Agir", Administration: "Administration", Dashboard: "Tableau de bord",
  Devices: "Appareils", "Network map": "Carte réseau", Evidence: "Preuves", Scans: "Analyses", Reports: "Rapports",
  "Check catalogue": "Catalogue des contrôles", Users: "Utilisateurs", Settings: "Paramètres",
  Remediation: "Remédiation", Compliance: "Conformité", Vulnerabilities: "Vulnérabilités", "Add a server": "Ajouter un serveur",
  "Jump to…": "Aller à…", "Sign out": "Se déconnecter", Administrator: "Administrateur", "Viewer (read only)": "Lecteur (lecture seule)",
  "evidence, not screenshots": "des preuves, pas des captures", Language: "Langue",
  // common
  Loading: "Chargement", "Loading…": "Chargement…", Retry: "Réessayer", Save: "Enregistrer", Cancel: "Annuler", Close: "Fermer",
  Copy: "Copier", "Copied": "Copié", Status: "Statut", Owner: "Responsable", "Due date": "Échéance", Note: "Note",
  Device: "Appareil", Check: "Contrôle", Severity: "Gravité", Priority: "Priorité", Importance: "Importance", Tags: "Étiquettes",
  Notes: "Notes", All: "Tous", Active: "En cours", Overdue: "En retard", "Accepted risk": "Risque accepté", Fixed: "Corrigé",
  Open: "Ouvert", "In progress": "En cours de correction", Edit: "Modifier", Delete: "Supprimer", Revoke: "Révoquer",
  Pass: "Conforme", Fail: "Non conforme", Port: "Port", Product: "Produit", Version: "Version", Score: "Score",
  low: "faible", normal: "normale", high: "haute", critical: "critique", medium: "moyenne",
  "Linux (Debian/Ubuntu)": "Linux (Debian/Ubuntu)", "Windows (PowerShell, admin)": "Windows (PowerShell, admin)",
  // login / setup
  "Sign in": "Se connecter", Username: "Nom d'utilisateur", Password: "Mot de passe", "Signing in…": "Connexion…",
  // dashboard
  "Posture score": "Score de sécurité", "Open fixes": "Corrections ouvertes", "Compliance": "Conformité",
  "Most urgent failed checks": "Contrôles en échec les plus urgents", "Recent changes (drift)": "Changements récents (dérive)",
  "Latest runs": "Dernières exécutions", "Checks passed": "Contrôles réussis", "Checks failed": "Contrôles en échec",
  "Evidence records": "Enregistrements de preuve", "At risk": "À risque", "overdue": "en retard",
  "See the fix list →": "Voir la liste des corrections →", "See compliance →": "Voir la conformité →",
  // remediation
  "Fix tracking": "Suivi des corrections",
  "Every failed check becomes a fix to track. A fix is closed only when a new scan proves it: the passing evidence record is the proof.":
    "Chaque contrôle en échec devient une correction à suivre. Elle n'est clôturée que lorsqu'une nouvelle analyse le prouve : l'enregistrement conforme est la preuve.",
  "How to fix": "Comment corriger", "Fix commands": "Commandes de correction", "Re-check now": "Revérifier maintenant",
  "Re-check started": "Revérification lancée", "Opened by": "Ouvert par", "Proof of fix": "Preuve de correction",
  "Reason for accepting the risk": "Raison de l'acceptation du risque", "Review the decision on": "Réexaminer la décision le",
  "Nothing to fix here.": "Rien à corriger ici.", "Reopened {n}×": "Rouvert {n}×",
  "Review the commands before running them. Test on one machine first.":
    "Relisez les commandes avant de les exécuter. Testez d'abord sur une seule machine.",
  "No fix command for this check yet.": "Pas encore de commande de correction pour ce contrôle.",
  // compliance
  "Compliance by framework": "Conformité par référentiel", "Controls": "Contrôles", "Control": "Contrôle",
  "covered": "couverts", "fully met": "entièrement satisfaits", "not covered yet": "pas encore couvert",
  "Failing items": "Éléments en échec", "Score over time": "Évolution du score",
  "Indicative mapping": "Correspondance indicative",
  // vulnerabilities
  "Known vulnerabilities": "Vulnérabilités connues", "Possible vulnerabilities found": "Vulnérabilités possibles trouvées",
  "No known vulnerable version found on the scanned services.": "Aucune version vulnérable connue sur les services analysés.",
  "Custom feed": "Flux personnalisé", "Upload a JSON feed": "Importer un flux JSON", "Remove the custom feed": "Supprimer le flux personnalisé",
  "built-in": "intégrées", custom: "personnalisées",
  // agents
  "Install the Wazuh agent on a server": "Installer l'agent Wazuh sur un serveur",
  "Wazuh manager address": "Adresse du manager Wazuh", "Agent name (optional)": "Nom de l'agent (facultatif)",
  "Generate the commands": "Générer les commandes", "Next steps": "Étapes suivantes", Platform: "Plateforme",
  // share
  "Auditor links": "Liens auditeur", "Create a link": "Créer un lien", "Valid for (days)": "Valide pendant (jours)",
  Label: "Libellé", "Expires": "Expire", "Uses": "Utilisations", "Last used": "Dernière utilisation",
  "Copy this link now: it is shown only once.": "Copiez ce lien maintenant : il n'est affiché qu'une seule fois.",
  "Read-only auditor view": "Vue auditeur en lecture seule", "Verify integrity": "Vérifier l'intégrité",
  "Export PDF": "Exporter en PDF", "Export CSV": "Exporter en CSV", "This link expires on {date}.": "Ce lien expire le {date}.",
  "Chain intact": "Chaîne intacte", "Integrity problem detected": "Problème d'intégrité détecté",
  // anchoring & digest
  "Evidence anchoring": "Ancrage des preuves", "Anchor now": "Ancrer maintenant", "Weekly summary": "Résumé hebdomadaire",
  "Preview": "Aperçu", "Send now": "Envoyer maintenant", "Organisation name": "Nom de l'organisation",
  Anchors: "Ancres", Method: "Méthode", Records: "Enregistrements", Verify: "Vérifier", Valid: "Valide",
  "Download .tsr": "Télécharger .tsr", "Anchoring & summary": "Ancrage et résumé",
};

const AR = {
  Monitor: "المراقبة", Operate: "التشغيل", Administration: "الإدارة", Dashboard: "لوحة القيادة", Devices: "الأجهزة",
  "Network map": "خريطة الشبكة", Evidence: "الأدلة", Scans: "عمليات الفحص", Reports: "التقارير",
  "Check catalogue": "دليل الفحوصات", Users: "المستخدمون", Settings: "الإعدادات", Remediation: "المعالجة",
  Compliance: "الامتثال", Vulnerabilities: "الثغرات", "Add a server": "إضافة خادم", "Jump to…": "انتقال إلى…",
  "Sign out": "تسجيل الخروج", Administrator: "مسؤول", "Viewer (read only)": "مطّلع (قراءة فقط)",
  "evidence, not screenshots": "أدلة، لا لقطات شاشة", Language: "اللغة",
  Loading: "جارٍ التحميل", "Loading…": "جارٍ التحميل…", Retry: "إعادة المحاولة", Save: "حفظ", Cancel: "إلغاء", Close: "إغلاق",
  Copy: "نسخ", Copied: "تم النسخ", Status: "الحالة", Owner: "المسؤول", "Due date": "تاريخ الاستحقاق", Note: "ملاحظة",
  Device: "الجهاز", Check: "الفحص", Severity: "الخطورة", Priority: "الأولوية", Importance: "الأهمية", Tags: "الوسوم",
  Notes: "ملاحظات", All: "الكل", Active: "قيد المعالجة", Overdue: "متأخر", "Accepted risk": "خطر مقبول", Fixed: "تم الإصلاح",
  Open: "مفتوح", "In progress": "قيد الإصلاح", Edit: "تعديل", Delete: "حذف", Revoke: "إلغاء", Pass: "ناجح", Fail: "فاشل",
  Port: "المنفذ", Product: "المنتج", Version: "الإصدار", Score: "النتيجة",
  low: "منخفضة", normal: "عادية", high: "عالية", critical: "حرجة", medium: "متوسطة",
  "Linux (Debian/Ubuntu)": "لينكس (Debian/Ubuntu)", "Windows (PowerShell, admin)": "ويندوز (PowerShell بصلاحيات المسؤول)",
  "Sign in": "تسجيل الدخول", Username: "اسم المستخدم", Password: "كلمة المرور", "Signing in…": "جارٍ تسجيل الدخول…",
  "Posture score": "مؤشر الأمان", "Open fixes": "إصلاحات مفتوحة",
  "Most urgent failed checks": "أكثر الفحوصات الفاشلة إلحاحًا", "Recent changes (drift)": "التغييرات الأخيرة",
  "Latest runs": "آخر عمليات التشغيل", "Checks passed": "فحوصات ناجحة", "Checks failed": "فحوصات فاشلة",
  "Evidence records": "سجلات الأدلة", "At risk": "معرّض للخطر", overdue: "متأخرة",
  "See the fix list →": "← عرض قائمة الإصلاحات", "See compliance →": "← عرض الامتثال",
  "Fix tracking": "متابعة الإصلاحات",
  "Every failed check becomes a fix to track. A fix is closed only when a new scan proves it: the passing evidence record is the proof.":
    "كل فحص فاشل يصبح إصلاحًا للمتابعة. لا يُغلق الإصلاح إلا عندما يثبته فحص جديد: سجل الدليل الناجح هو الإثبات.",
  "How to fix": "طريقة الإصلاح", "Fix commands": "أوامر الإصلاح", "Re-check now": "إعادة الفحص الآن",
  "Re-check started": "بدأت إعادة الفحص", "Opened by": "فُتح بواسطة", "Proof of fix": "إثبات الإصلاح",
  "Reason for accepting the risk": "سبب قبول الخطر", "Review the decision on": "مراجعة القرار في",
  "Nothing to fix here.": "لا يوجد ما يحتاج إلى إصلاح هنا.", "Reopened {n}×": "أُعيد فتحه {n} مرة",
  "Review the commands before running them. Test on one machine first.":
    "راجع الأوامر قبل تشغيلها. جرّبها على جهاز واحد أولًا.",
  "No fix command for this check yet.": "لا يوجد أمر إصلاح لهذا الفحص بعد.",
  "Compliance by framework": "الامتثال حسب المرجع", Controls: "الضوابط", Control: "الضابط", covered: "مغطاة",
  "fully met": "مستوفاة بالكامل", "not covered yet": "غير مغطى بعد", "Failing items": "العناصر الفاشلة",
  "Score over time": "تطور النتيجة", "Indicative mapping": "ربط استرشادي",
  "Known vulnerabilities": "الثغرات المعروفة", "Possible vulnerabilities found": "ثغرات محتملة",
  "No known vulnerable version found on the scanned services.": "لم يُعثر على إصدار معروف بثغرة في الخدمات المفحوصة.",
  "Custom feed": "قائمة مخصصة", "Upload a JSON feed": "رفع قائمة JSON", "Remove the custom feed": "حذف القائمة المخصصة",
  "built-in": "مدمجة", custom: "مخصصة",
  "Install the Wazuh agent on a server": "تثبيت وكيل Wazuh على خادم", "Wazuh manager address": "عنوان مدير Wazuh",
  "Agent name (optional)": "اسم الوكيل (اختياري)", "Generate the commands": "توليد الأوامر", "Next steps": "الخطوات التالية",
  Platform: "النظام",
  "Auditor links": "روابط المدقق", "Create a link": "إنشاء رابط", "Valid for (days)": "صالح لمدة (أيام)", Label: "التسمية",
  Expires: "ينتهي", Uses: "مرات الاستخدام", "Last used": "آخر استخدام",
  "Copy this link now: it is shown only once.": "انسخ هذا الرابط الآن: لن يظهر إلا مرة واحدة.",
  "Read-only auditor view": "عرض المدقق (قراءة فقط)", "Verify integrity": "التحقق من السلامة", "Export PDF": "تصدير PDF",
  "Export CSV": "تصدير CSV", "This link expires on {date}.": "ينتهي هذا الرابط في {date}.", "Chain intact": "السلسلة سليمة",
  "Integrity problem detected": "تم اكتشاف مشكلة في السلامة",
  "Evidence anchoring": "تثبيت الأدلة خارجيًا", "Anchor now": "التثبيت الآن", "Weekly summary": "الملخص الأسبوعي",
  Preview: "معاينة", "Send now": "إرسال الآن", "Organisation name": "اسم المؤسسة", Anchors: "نقاط التثبيت", Method: "الطريقة",
  Records: "السجلات", Verify: "تحقق", Valid: "صالح", "Download .tsr": "تنزيل ‎.tsr", "Anchoring & summary": "التثبيت والملخص",
};

const DICTS = { fr: FR, ar: AR };

function initial() {
  try {
    const saved = localStorage.getItem("varys_lang");
    if (saved && (saved === "en" || DICTS[saved])) return saved;
  } catch {
    /* storage unavailable */
  }
  const nav = (navigator.language || "en").slice(0, 2);
  return DICTS[nav] ? nav : "en";
}

const LangContext = createContext({ lang: "en", setLang: () => {}, t: (s) => s });

export function LangProvider({ children }) {
  const [lang, setLangState] = useState(initial);
  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  }, [lang]);
  const setLang = useCallback((l) => {
    setLangState(l);
    try {
      localStorage.setItem("varys_lang", l);
    } catch {
      /* storage unavailable */
    }
  }, []);
  const t = useCallback(
    (s, vars) => {
      let out = (DICTS[lang] && DICTS[lang][s]) || s;
      if (vars) Object.entries(vars).forEach(([k, v]) => (out = out.replaceAll(`{${k}}`, v)));
      return out;
    },
    [lang]
  );
  const value = useMemo(() => ({ lang, setLang, t }), [lang, setLang, t]);
  return <LangContext.Provider value={value}>{children}</LangContext.Provider>;
}

export function useT() {
  return useContext(LangContext);
}

export function LanguagePicker({ compact = false }) {
  const { lang, setLang, t } = useT();
  return (
    <select aria-label={t("Language")} value={lang} onChange={(e) => setLang(e.target.value)}
      style={compact ? { padding: "4px 6px", width: "auto" } : undefined}>
      {LANGS.map(([k, label]) => <option key={k} value={k}>{label}</option>)}
    </select>
  );
}
