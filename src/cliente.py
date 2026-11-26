#!/usr/bin/env python3
"""
Cliente Unificado.
Configura IP, puerto y certificados y ejecuta los 4 modos en TCP directo o TLS 1.3.
"""

import os
import sys
import json
import subprocess
import time

SRC_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(SRC_DIR)
CONFIG_FILE = os.path.join(ROOT_DIR, "config", "robots.json")


def limpiar_pantalla():
    os.system("clear" if os.name == "posix" else "cls")


def leer_configuracion():
    defecto = {
        "id": 0,
        "ip": "10.172.18.18",
        "puerto": 3000,
        "tipo": "primaria",
        "ca_cert": os.path.expanduser("~/pki/publico/ca.crt"),
        "cert": os.path.expanduser("~/pki/cliente-a/cliente-a.crt"),
        "key": os.path.expanduser("~/pki/cliente-a/cliente-a.key"),
        "base_pos": [0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
    }
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                cfg = json.load(f)
                if isinstance(cfg, list) and len(cfg) > 0:
                    defecto.update(cfg[0])
                    return defecto
        except Exception:
            pass
    return defecto


def guardar_configuracion(cfg_robot):
    os.makedirs(os.path.dirname(CONFIG_FILE), exist_ok=True)
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump([cfg_robot], f, indent=4)


def modificar_red():
    actual = leer_configuracion()
    print("\n--- CONFIGURACIÓN DE RED Y CERTIFICADOS (C1) ---")
    print("(Pulsa Enter para mantener el valor actual entre corchetes)")

    nueva_ip = input(f"IP de la pasarela/robot [{actual['ip']}]: ").strip() or actual["ip"]
    nuevo_puerto = input(
        f"Puerto (3000 Pasarela / 30001 Primaria / 30003 RT) [{actual['puerto']}]: "
    ).strip()
    puerto_int = int(nuevo_puerto) if nuevo_puerto.isdigit() else actual["puerto"]

    if puerto_int == 30001:
        tipo_asignado = "primaria"
    elif puerto_int == 30003:
        tipo_asignado = "realtime"
    else:
        tipo_sugerido = actual.get("tipo") or "primaria"
        tipo_asignado = (
            input(
                f"Tipo de interfaz del robot detrás de la pasarela (primaria/realtime) [{tipo_sugerido}]: "
            ).strip()
            or tipo_sugerido
        )

    ca_cert = input(f"Ruta CA (.crt) [{actual['ca_cert']}]: ").strip() or actual["ca_cert"]
    cert = input(f"Ruta certificado cliente (.crt) [{actual['cert']}]: ").strip() or actual["cert"]
    key = input(f"Ruta clave cliente (.key) [{actual['key']}]: ").strip() or actual["key"]

    actual.update(
        {
            "ip": nueva_ip,
            "puerto": puerto_int,
            "tipo": tipo_asignado,
            "ca_cert": os.path.expanduser(ca_cert),
            "cert": os.path.expanduser(cert),
            "key": os.path.expanduser(key),
        }
    )

    try:
        guardar_configuracion(actual)
        print(f"\n[ÉXITO] {CONFIG_FILE} actualizado correctamente.")
    except Exception as e:
        print(f"\n[ERROR] No se pudo guardar el archivo: {e}")

    input("\nPulsa Enter para continuar...")


def ejecutar_script(nombre_archivo, extra_args=None):
    ruta_script = os.path.join(SRC_DIR, nombre_archivo)
    if not os.path.exists(ruta_script):
        print(f"\n[ERROR] No se encuentra el archivo '{ruta_script}'.")
        input("\nPulsa Enter para continuar...")
        return

    cmd = [sys.executable, ruta_script] + (extra_args or [])
    print(f"\n[INFO] Lanzando: {' '.join(cmd)}")
    try:
        proc = subprocess.Popen(cmd)
        # Si el usuario pulsa Ctrl+C, el hijo también recibe SIGINT;
        # esperamos a que el hijo termine su cierre TLS ordenado (close_notify)
        while True:
            try:
                proc.wait()
                break
            except KeyboardInterrupt:
                pass
    except Exception as e:
        print(f"\n[ERROR] Fallo al ejecutar {nombre_archivo}: {e}")

    try:
        input("\nEjecución finalizada. Pulsa Enter para volver al menú...")
    except (KeyboardInterrupt, EOFError):
        pass


def main():
    while True:
        limpiar_pantalla()
        cfg = leer_configuracion()

        print("==================================================")
        print("  PANEL DE CONTROL - UNIVERSAL ROBOTS UR3e")
        print("==================================================")
        print(f"  -> Destino actual : {cfg['ip']} : {cfg['puerto']} ({cfg['tipo']})")
        print(f"  -> CA             : {cfg['ca_cert']}")
        print(f"  -> Cert cliente   : {cfg['cert']}")
        print("--------------------------------------------------")
        print("  [1] Configurar IP, Puerto y Certificados (JSON)")
        print("---------------- MODOS TCP DIRECTO --------------")
        print("  [2] Interfaz Primaria (TCP directo)")
        print("  [3] Interfaz Tiempo Real (TCP directo)")
        print("  [4] Multirobot (TCP directo)")
        print("  [5] Enseñar y Reproducir (TCP directo)")
        print("--------------- MODOS SEGUROS TLS 1.3 -----------")
        print("  [6] Primaria TLS")
        print("  [7] Tiempo Real TLS")
        print("  [8] Multirobot TLS")
        print("  [9] Enseñar y Reproducir TLS")
        print("  [0] Salir del programa")
        print("==================================================")

        opcion = input("\nSelecciona una opción (0-9): ").strip()

        if opcion == "1":
            modificar_red()
        elif opcion == "2":
            ejecutar_script("primaria_tls.py", ["--directo"])
        elif opcion == "3":
            ejecutar_script("tiempo_real_tls.py", ["--directo"])
        elif opcion == "4":
            ejecutar_script("multirobot_tls.py", ["--directo"])
        elif opcion == "5":
            ejecutar_script("ensenar_reproducir_tls.py", ["--directo"])
        elif opcion == "6":
            ejecutar_script("primaria_tls.py")
        elif opcion == "7":
            ejecutar_script("tiempo_real_tls.py")
        elif opcion == "8":
            ejecutar_script("multirobot_tls.py")
        elif opcion == "9":
            ejecutar_script("ensenar_reproducir_tls.py")
        elif opcion == "0":
            print("\nCerrando panel de control...")
            break
        else:
            print("\n[ERROR] Opción no válida.")
            time.sleep(1)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nCerrando panel de control.")