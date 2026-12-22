#!/usr/bin/env python3
"""apiprobe: prueba métodos HTTP en APIs y guarda un reporte en texto.
Úsalo solo en sistemas propios o con autorización por escrito."""

import argparse
import os
import sys
import time
from datetime import datetime

try:
    import requests
    import urllib3
except ImportError:
    sys.exit("Falta requests: sudo apt install python3-requests")

SEGUROS = ["GET", "HEAD", "OPTIONS", "TRACE"]
INTRUSIVOS = ["POST", "PUT", "PATCH", "DELETE"]  # pueden modificar datos
SENSIBLES = {"authorization", "cookie", "x-api-key", "x-auth-token"}


def argumentos():
    p = argparse.ArgumentParser(description="Probador de métodos HTTP para APIs")
    origen = p.add_mutually_exclusive_group(required=True)
    origen.add_argument("-u", "--url", help="URL de un endpoint")
    origen.add_argument("-l", "--lista", help="archivo con una URL por línea")
    p.add_argument("-H", "--header", action="append", default=[],
                   help='cabecera "Nombre: valor" (repetible)')
    p.add_argument("-d", "--data", help="cuerpo para POST/PUT/PATCH (JSON por defecto)")
    p.add_argument("-m", "--metodos", help="lista separada por comas, ej. GET,POST")
    p.add_argument("--intrusivos", action="store_true",
                   help="incluye POST, PUT, PATCH y DELETE (pueden alterar datos)")
    p.add_argument("-o", "--salida", help="archivo de reporte .txt")
    p.add_argument("-t", "--timeout", type=float, default=10)
    p.add_argument("--delay", type=float, default=0.2, help="pausa entre peticiones (s)")
    p.add_argument("-k", "--insecure", action="store_true", help="no verificar TLS")
    return p.parse_args()


def leer_cabeceras(lista):
    cabeceras = {"User-Agent": "apiprobe/1.0"}
    for h in lista:
        nombre, sep, valor = h.partition(":")
        if not sep:
            sys.exit(f"Cabecera inválida: {h}")
        cabeceras[nombre.strip()] = valor.strip()
    return cabeceras


def elegir_metodos(args):
    if not args.metodos:
        return SEGUROS + (INTRUSIVOS if args.intrusivos else [])
    metodos = [m.strip().upper() for m in args.metodos.split(",") if m.strip()]
    bloqueados = [m for m in metodos if m not in SEGUROS]
    if bloqueados and not args.intrusivos:
        sys.exit(f"{', '.join(bloqueados)} requiere --intrusivos")
    return metodos


def analizar(metodo, r, con_auth):
    avisos = []
    ok = 200 <= r.status_code < 300
    permitidos = r.headers.get("Allow", "")
    if metodo == "TRACE" and ok:
        avisos.append("TRACE aceptado: conviene deshabilitarlo")
    if metodo == "OPTIONS" and permitidos:
        riesgosos = [m for m in ("PUT", "DELETE", "PATCH", "TRACE") if m in permitidos.upper()]
        if riesgosos:
            avisos.append(f"Allow anuncia: {', '.join(riesgosos)} (verificar permisos)")
    if metodo in INTRUSIVOS and ok and not con_auth:
        avisos.append(f"{metodo} respondió {r.status_code} sin credenciales: revisar")
    if r.status_code >= 500 and r.status_code != 501:  # 501 = método no soportado
        avisos.append("Error del servidor: revisar manejo de entradas")
    if r.headers.get("Access-Control-Allow-Origin") == "*":
        avisos.append("CORS abierto a cualquier origen (*)")
    return avisos


def probar(sesion, url, metodo, args):
    cuerpo = args.data if metodo in ("POST", "PUT", "PATCH") else None
    inicio = time.time()
    with sesion.request(metodo, url, data=cuerpo, timeout=args.timeout,
                        verify=not args.insecure, allow_redirects=False,
                        stream=True) as r:
        muestra = next(r.iter_content(300), b"")
    return r, muestra.decode("utf-8", "replace"), (time.time() - inicio) * 1000


def main():
    args = argumentos()
    cabeceras = leer_cabeceras(args.header)
    metodos = elegir_metodos(args)

    if args.url:
        urls = [args.url]
    else:
        try:
            with open(args.lista, encoding="utf-8") as f:
                urls = [x.strip() for x in f if x.strip() and not x.startswith("#")]
        except OSError as e:
            sys.exit(f"No se pudo leer la lista: {e}")
    if not urls:
        sys.exit("No hay URLs para probar")

    sesion = requests.Session()
    sesion.trust_env = False  # evita credenciales de ~/.netrc
    sesion.headers.update(cabeceras)
    nombres = {n.lower() for n in cabeceras}
    con_auth = bool(nombres & SENSIBLES)
    if args.data and "content-type" not in nombres:
        sesion.headers["Content-Type"] = "application/json"
    if args.insecure:
        urllib3.disable_warnings()

    salida = args.salida or f"apiprobe_{datetime.now():%Y%m%d_%H%M%S}.txt"
    total_avisos = errores = 0

    # 0o600: el reporte puede contener datos de la API
    fd = os.open(salida, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as rep:
        def log(texto, pantalla=True):
            rep.write(texto + "\n")
            rep.flush()
            if pantalla:
                print(texto)

        log(f"REPORTE APIPROBE - {datetime.now():%Y-%m-%d %H:%M:%S}")
        log(f"Métodos: {', '.join(metodos)}")
        visibles = [f"{n}: {'***' if n.lower() in SENSIBLES else v}"
                    for n, v in cabeceras.items()]
        log("Cabeceras: " + " | ".join(visibles))

        for url in urls:
            log(f"\n=== {url} ===")
            for metodo in metodos:
                try:
                    r, muestra, ms = probar(sesion, url, metodo, args)
                except requests.RequestException as e:
                    errores += 1
                    log(f"[{metodo}] ERROR: {e}")
                    continue
                log(f"[{metodo}] {r.status_code} {r.reason} | {ms:.0f} ms | "
                    f"{r.headers.get('Content-Type', '-')}")
                for nombre in ("Allow", "Location", "Server"):
                    if nombre in r.headers:
                        log(f"    {nombre}: {r.headers[nombre]}", False)
                if muestra:
                    log(f"    Cuerpo: {muestra!r}", False)
                for aviso in analizar(metodo, r, con_auth):
                    total_avisos += 1
                    log(f"    [!] {aviso}")
                time.sleep(args.delay)

        log(f"\nResumen: {len(urls)} URL(s), {total_avisos} aviso(s), {errores} error(es)")

    print(f"Reporte guardado en: {salida}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nInterrumpido; el reporte parcial quedó guardado.")
