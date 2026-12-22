#!/usr/bin/env python3
"""Interfaz gráfica de apiprobe. Requiere apiprobe.py en la misma carpeta."""

import html
import os
import queue
import threading
import time
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, ttk
from types import SimpleNamespace

import requests
import urllib3

import API_scaner as core

COLORES = {"2xx": "#3ddc84", "3xx": "#4fc3f7", "4xx": "#ffd54f",
           "5xx": "#ff5252", "aviso": "#ff80ff"}

class App:
    def __init__(self, raiz):
        self.raiz = raiz
        self.cola = queue.Queue()
        self.parar = threading.Event()
        raiz.title("apiprobe - pruebas de métodos HTTP")
        raiz.geometry("850x650")

        marco = ttk.Frame(raiz, padding=10)
        marco.pack(fill="both", expand=True)
        marco.columnconfigure(1, weight=1)

        def etiqueta(texto, fila):
            ttk.Label(marco, text=texto).grid(row=fila, column=0, sticky="nw", pady=3)

        etiqueta("URLs (una por línea)", 0)
        self.urls = tk.Text(marco, height=4)
        self.urls.grid(row=0, column=1, sticky="ew", pady=3)
        etiqueta("Cabeceras (Nombre: valor)", 1)
        self.cabeceras = tk.Text(marco, height=3)
        self.cabeceras.grid(row=1, column=1, sticky="ew", pady=3)
        etiqueta("Cuerpo (POST/PUT/PATCH)", 2)
        self.cuerpo = tk.Text(marco, height=3)
        self.cuerpo.grid(row=2, column=1, sticky="ew", pady=3)

        etiqueta("Métodos", 3)
        caja = ttk.Frame(marco)
        caja.grid(row=3, column=1, sticky="w")
        self.metodos = {}
        for i, m in enumerate(core.SEGUROS + core.INTRUSIVOS):
            self.metodos[m] = tk.BooleanVar(value=m in core.SEGUROS)
            ttk.Checkbutton(caja, text=m, variable=self.metodos[m]).grid(
                row=0, column=i, padx=4)

        etiqueta("Reporte (.txt)", 4)
        caja = ttk.Frame(marco)
        caja.grid(row=4, column=1, sticky="ew", pady=3)
        #direccion de txt
        self.salida = tk.StringVar(
            value=os.path.expanduser(f"Resultados/apiprobe_{datetime.now():%Y%m%d_%H%M%S}.txt"))
        ttk.Entry(caja, textvariable=self.salida).pack(side="left", fill="x", expand=True)

        caja = ttk.Frame(marco)
        caja.grid(row=5, column=1, sticky="w", pady=6)
        self.insegura = tk.BooleanVar()
        ttk.Checkbutton(caja, text="No verificar TLS", variable=self.insegura).pack(side="left")
        self.boton = ttk.Button(caja, text="Iniciar", command=self.iniciar)
        self.boton.pack(side="left", padx=10)
        ttk.Button(caja, text="Detener", command=self.parar.set).pack(side="left")

        self.log = tk.Text(marco, state="disabled", bg="#111", fg="#ddd")
        self.log.grid(row=6, column=0, columnspan=2, sticky="nsew")
        for tag, color in COLORES.items():
            self.log.tag_config(tag, foreground=color, font=("monospace", 10, "bold"))
        marco.rowconfigure(6, weight=1)
        self.revisar_cola()

    def elegir(self):
        ruta = filedialog.asksaveasfilename(defaultextension=".txt",
                                            filetypes=[("Texto", "*.txt")])
        if ruta:
            self.salida.set(ruta)

    def iniciar(self):
        urls = [u.strip() for u in self.urls.get("1.0", "end").splitlines() if u.strip()]
        metodos = [m for m, v in self.metodos.items() if v.get()]
        salida = self.salida.get().strip()
        if not (urls and metodos and salida):
            messagebox.showwarning("Faltan datos", "Indica URL, método y archivo de reporte.")
            return
        lineas = [x for x in self.cabeceras.get("1.0", "end").splitlines() if x.strip()]
        try:
            cabeceras = core.leer_cabeceras(lineas)
        except SystemExit as e:
            messagebox.showerror("Cabeceras", str(e))
            return
        if set(metodos) & set(core.INTRUSIVOS) and not messagebox.askyesno(
                "Métodos intrusivos",
                "POST, PUT, PATCH o DELETE pueden modificar o borrar datos.\n"
                "¿Tienes autorización y quieres continuar?"):
            return
        # Los widgets se leen aquí; el hilo solo recibe datos
        args = SimpleNamespace(data=self.cuerpo.get("1.0", "end").strip() or None,
                               timeout=10, insecure=self.insegura.get())
        self.parar.clear()
        self.boton.config(state="disabled")
        self.log.config(state="normal")
        self.log.delete("1.0", "end")
        self.log.config(state="disabled")
        threading.Thread(target=self.ejecutar, daemon=True,
                         args=(urls, metodos, cabeceras, salida, args)).start()

    def ejecutar(self, urls, metodos, cabeceras, salida, args):
        try:
            sesion = requests.Session()
            sesion.trust_env = False
            sesion.headers.update(cabeceras)
            nombres = {n.lower() for n in cabeceras}
            con_auth = bool(nombres & core.SENSIBLES)
            if args.data and "content-type" not in nombres:
                sesion.headers["Content-Type"] = "application/json"
            if args.insecure:
                urllib3.disable_warnings()
            avisos = errores = 0
            fd = os.open(salida, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            base = os.path.splitext(salida)[0]
            ruta_html = base + ".html"
            if ruta_html == salida:
                ruta_html = base + "_color.html"
            fd_html = os.open(ruta_html, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as rep, \
                    os.fdopen(fd_html, "w", encoding="utf-8") as web:
                web.write('<!DOCTYPE html><meta charset="utf-8"><title>Reporte apiprobe</title>'
                          '<body style="background:#111;color:#ddd">'
                          '<pre style="white-space:pre-wrap">\n')
                def log(texto, tag=None):
                    rep.write(texto + "\n")
                    rep.flush()
                    # escapar: las respuestas de la API no son de confianza
                    linea = html.escape(texto)
                    if tag:
                        linea = f'<b style="color:{COLORES[tag]}">{linea}</b>'
                    web.write(linea + "\n")
                    web.flush()
                    self.cola.put((texto, tag))

                log(f"REPORTE APIPROBE - {datetime.now():%Y-%m-%d %H:%M:%S}")
                for url in urls:
                    log(f"\n=== {url} ===")
                    for metodo in metodos:
                        if self.parar.is_set():
                            break
                        try:
                            r, muestra, ms = core.probar(sesion, url, metodo, args)
                        except (requests.RequestException, ValueError) as e:
                            errores += 1
                            log(f"[{metodo}] ERROR: {e}", "aviso")
                            continue
                        log(f"[{metodo}] {r.status_code} {r.reason} | {ms:.0f} ms",
                            f"{r.status_code // 100}xx")
                        for n in ("Content-Type", "Allow", "Location", "Server"):
                            if n in r.headers:
                                log(f"    {n}: {r.headers[n]}")
                        if muestra:
                            log(f"    Cuerpo: {muestra!r}")
                        for a in core.analizar(metodo, r, con_auth):
                            avisos += 1
                            log(f"    [!] {a}", "aviso")
                        time.sleep(0.2)
                estado = "Detenido" if self.parar.is_set() else "Finalizado"
                log(f"\n{estado}: {avisos} aviso(s), {errores} error(es)")
            self.cola.put((f"Reportes guardados en: {salida} y {ruta_html}", None))
        except Exception as e:
            self.cola.put((f"ERROR: {e}", "aviso"))
        finally:
            self.cola.put((None, None))

    def revisar_cola(self):
        while not self.cola.empty():
            texto, tag = self.cola.get()
            if texto is None:
                self.boton.config(state="normal")
                continue
            self.log.config(state="normal")
            self.log.insert("end", texto + "\n", tag or ())
            self.log.see("end")
            self.log.config(state="disabled")
        self.raiz.after(100, self.revisar_cola)


if __name__ == "__main__":
    ventana = tk.Tk()
    App(ventana)
    ventana.mainloop()