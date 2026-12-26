"""MacCompat GUI - فاحص ملفات ماك (Mach-O) وتقرير التوافق.
يقرأ الملف فقط ولا ينفّذه أبداً. زر التشغيل معطّل لأن المحمِّل لم يُكتب بعد."""
import os, sys, tkinter as tk
from tkinter import ttk, filedialog, messagebox
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools"))
import macho_inspect as M
import bridge_plan as B

VERDICT = {"impl": ("قابل للتشغيل في وضع المستخدم", "#1b7f3b"),
           "stub": ("جزئي: يحتاج بدائل للمكتبات", "#b36b00"),
           "none": ("مكتبات غير معروفة", "#b36b00"),
           "vm": ("يحتاج آلة افتراضية", "#b3261e")}
ORDER = ["impl", "stub", "none", "vm"]
FONT = ("Segoe UI", 11)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("MacCompat - فاحص تطبيقات ماك")
        self.geometry("820x600"); self.minsize(640, 460)
        top = ttk.Frame(self, padding=10); top.pack(fill="x")
        ttk.Button(top, text="اختر ملف ماك...", command=self.pick).pack(side="right")
        self.run_btn = ttk.Button(top, text="تشغيل (غير متوفر بعد)", state="disabled")
        self.run_btn.pack(side="right", padx=8)
        self.path_lbl = ttk.Label(top, text="لم يُختر ملف", font=FONT)
        self.path_lbl.pack(side="left", fill="x", expand=True)
        self.verdict = tk.Label(self, text="", font=("Segoe UI", 14, "bold"), anchor="e")
        self.verdict.pack(fill="x", padx=12, pady=(4, 0))
        self.info = tk.Label(self, text="", font=FONT, anchor="e", justify="right")
        self.info.pack(fill="x", padx=12)
        nb = ttk.Notebook(self); nb.pack(fill="both", expand=True, padx=10, pady=10)
        self.deps = ttk.Treeview(nb, columns=("st", "name", "note"), show="headings")
        for c, t, w in (("st", "الحالة", 70), ("name", "المكتبة", 330), ("note", "الملاحظة", 330)):
            self.deps.heading(c, text=t); self.deps.column(c, width=w, anchor="w")
        self.segs = tk.Text(nb, font=("Consolas", 10), wrap="none")
        self.syms = ttk.Treeview(nb, columns=("sym", "lib"), show="headings")
        self.syms.heading("sym", text="الرمز المستورد"); self.syms.column("sym", width=330)
        self.syms.heading("lib", text="من مكتبة"); self.syms.column("lib", width=400)
        nb.add(self.deps, text="المكتبات المطلوبة"); nb.add(self.syms, text="الرموز المستوردة")
        nb.add(self.segs, text="المقاطع والتفاصيل")
        self.after(100, lambda: None)

    def pick(self):
        p = filedialog.askopenfilename(title="اختر ملف Mach-O (تنفيذي أو dylib)")
        if p: self.load(p)

    def load(self, path):
        self.path_lbl.config(text=path)
        self.deps.delete(*self.deps.get_children()); self.segs.delete("1.0", "end")
        self.syms.delete(*self.syms.get_children())
        try:
            with open(path, "rb") as f: imgs = M.parse_file(f.read())
        except (M.MachOError, OSError) as ex:
            self.verdict.config(text="ليس ملف ماك صالحاً", fg="#b3261e")
            self.info.config(text=str(ex)); return
        img = next((i for i in imgs if i.arch in ("x86_64", "arm64")), imgs[0])
        worst = "impl"
        for _k, name, _v in img.dylibs:
            st, note = B.classify(name)
            if ORDER.index(st) > ORDER.index(worst): worst = st
            self.deps.insert("", "end", values=(st, name, note))
        for sym, ordn in img.undefined:
            lib = img.dylibs[ordn - 1][1] if 1 <= ordn <= len(img.dylibs) else "?"
            self.syms.insert("", "end", values=(sym, lib))
        if img.encrypted: worst = "vm"
        txt, col = VERDICT[worst]
        self.verdict.config(text=txt, fg=col)
        self.info.config(text=f"{img.arch} | {img.filetype} | {img.platform or '?'} {img.minos} | "
                              f"موقّع: {'نعم' if img.has_code_signature else 'لا'} | شرائح: {len(imgs)}")
        self.segs.insert("end", M.report(imgs))


if __name__ == "__main__":
    app = App()
    if len(sys.argv) > 1: app.load(sys.argv[1])
    if "--selftest" in sys.argv: app.after(300, app.destroy)
    app.mainloop()
