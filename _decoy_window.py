# -*- coding: utf-8 -*-
import tkinter as tk, random, time
root = tk.Tk()
root.title("系统资源监视器")
root.geometry("900x600+60+60")
txt = tk.Text(root, font=("Consolas", 11))
txt.pack(fill="both", expand=True)
names = ["svchost.exe", "explorer.exe", "dwm.exe", "spoolsv.exe", "SearchIndexer.exe"]
def tick():
    line = "%s  PID=%d  CPU=%.2f%%  MEM=%dKB\n" % (
        time.strftime("%H:%M:%S"), random.choice(names),
        random.uniform(0, 3), random.randint(8000, 60000))
    txt.insert("end", line)
    txt.see("end")
    root.after(1200, tick)
txt.insert("end", "=== 系统进程快照（只读） ===\n")
tick()
root.mainloop()
