#!/usr/bin/env python3
"""
Cliente Interfaz Tiempo Real UR3e sobre TLS 1.3 y modo TCP directo.
"""

import socket
import ssl
import struct
import time
import os
import json
import getpass
import argparse
import pybullet
from UR3e_rg2.dynamic_ur3e import UR3eRG2

FPS_VISUALIZADOR = 60.0
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_FILE = os.path.join(ROOT_DIR, "config", "robots.json")


def cargar_config(args):
    """Carga configuración desde robots.json permitiendo sobreescribir con argparse (C1)."""
    cfg = {
        "ip": "10.172.18.18",
        "puerto": 30003 if args.directo else 3000,
        "ca_cert": os.path.expanduser("~/pki/publico/ca.crt"),
        "cert": os.path.expanduser("~/pki/cliente-a/cliente-a.crt"),
        "key": os.path.expanduser("~/pki/cliente-a/cliente-a.key"),
    }

    if os.path.exists(args.config):
        try:
            with open(args.config, "r", encoding="utf-8") as f:
                robots_cfg = json.load(f)
                if isinstance(robots_cfg, list) and len(robots_cfg) > 0:
                    r0 = robots_cfg[0]
                    cfg["ip"] = r0.get("ip", cfg["ip"])
                    if not args.directo:
                        cfg["puerto"] = r0.get("puerto", cfg["puerto"])
                    elif r0.get("puerto") == 30003:
                        cfg["puerto"] = 30003
                    cfg["ca_cert"] = r0.get("ca_cert", cfg["ca_cert"])
                    cfg["cert"] = r0.get("cert", cfg["cert"])
                    cfg["key"] = r0.get("key", cfg["key"])
        except Exception as e:
            print(f"[AVISO] No se pudo leer {args.config}: {e}")

    if args.ip:
        cfg["ip"] = args.ip
    if args.puerto:
        cfg["puerto"] = args.puerto
    if args.ca:
        cfg["ca_cert"] = os.path.expanduser(args.ca)
    if args.cert:
        cfg["cert"] = os.path.expanduser(args.cert)
    if args.key:
        cfg["key"] = os.path.expanduser(args.key)

    return cfg


def cerrar_tls_ordenado(sock_tls):
    """Envía alerta close_notify antes de cerrar el socket TLS."""
    try:
        sock_tls.settimeout(1.0)
        sock_tls.unwrap().close()
    except (ssl.SSLError, OSError):
        try:
            sock_tls.close()
        except OSError:
            pass


def crear_contexto_tls(cfg, sin_cert=False):
    """Crea contexto TLS 1.3 cliente validando solo contra la CA del laboratorio."""
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    contexto.minimum_version = ssl.TLSVersion.TLSv1_3

    try:
        contexto.load_verify_locations(cafile=cfg["ca_cert"])
    except (FileNotFoundError, ssl.SSLError, OSError) as e:
        print(f"[FATAL] No se pudo cargar el certificado de la CA ({cfg['ca_cert']}): {e}")
        return None

    if not sin_cert:
        try:
            pwd = getpass.getpass("\n[TLS] Contraseña de la clave del cliente: ")
            contexto.load_cert_chain(certfile=cfg["cert"], keyfile=cfg["key"], password=pwd)
        except FileNotFoundError as e:
            print(f"[FATAL] Faltan ficheros de certificado/clave: {e}")
            return None
        except ssl.SSLError as e:
            print(f"[FATAL] Contraseña incorrecta o clave no válida: {e}")
            return None
    else:
        print("[AVISO] Modo prueba sin certificado cliente (--sin-cert).")

    return contexto


def main():
    parser = argparse.ArgumentParser(description="Cliente UR3e Tiempo Real (TLS 1.3 / TCP directo)")
    parser.add_argument("--config", default=CONFIG_FILE, help="Fichero JSON de configuración")
    parser.add_argument("--ip", help="IP de la pasarela (o del robot con --directo)")
    parser.add_argument("--puerto", type=int, help="Puerto (3000 pasarela / 30003 directo)")
    parser.add_argument("--ca", help="Ruta al certificado CA")
    parser.add_argument("--cert", help="Ruta al certificado cliente")
    parser.add_argument("--key", help="Ruta a la clave cliente")
    parser.add_argument("--directo", action="store_true", help="Conectar directo al robot por TCP sin TLS (C7)")
    parser.add_argument("--sin-cert", action="store_true", help="No presentar certificado cliente (prueba de rechazo)")
    parser.add_argument("--sin-gui", action="store_true", help="Ejecutar sin ventana gráfica PyBullet")
    args = parser.parse_args()

    cfg = cargar_config(args)
    es_tls = not args.directo
    etiqueta = "TLS" if es_tls else "DIRECTO"

    contexto = None
    if es_tls:
        contexto = crear_contexto_tls(cfg, sin_cert=args.sin_cert)
        if contexto is None:
            return

    vis = None
    robot_id = 0
    if not args.sin_gui:
        print("Iniciando visualizador PyBullet...")
        vis = UR3eRG2()

    periodo_dibujo = 1.0 / FPS_VISUALIZADOR
    alerta_previa = False

    salir = False
    while not salir:
        sock_raw = None
        sock_activo = None
        try:
            if vis is not None and not pybullet.isConnected():
                print("\n[INFO] Ventana PyBullet cerrada.")
                break

            print(f"\n[RED] Conectando a {cfg['ip']}:{cfg['puerto']} ({etiqueta} Tiempo Real)...")
            t_inicio_conn = time.perf_counter()
            sock_raw = socket.create_connection((cfg["ip"], cfg["puerto"]), timeout=5.0)

            if es_tls:
                sock_activo = contexto.wrap_socket(sock_raw, server_hostname=cfg["ip"])
                t_fin_conn = time.perf_counter()

                cert = sock_activo.getpeercert()
                sujeto = dict(campo[0] for campo in cert.get("subject", []))
                print("[TLS] ¡Túnel seguro establecido (Tiempo Real)!")
                print(f"  - Tiempo conexión + handshake: {(t_fin_conn - t_inicio_conn) * 1000.0:.2f} ms")
                print(f"  - Versión TLS     : {sock_activo.version()}")
                print(f"  - Suite de cifrado: {sock_activo.cipher()[0]}")
                print(f"  - Sujeto pasarela : CN={sujeto.get('commonName', 'Desconocido')}")
                print(f"  - Caducidad       : {cert.get('notAfter')}")
            else:
                sock_activo = sock_raw
                t_fin_conn = time.perf_counter()
                print(f"[TCP] Conexión directa RT establecida en {(t_fin_conn - t_inicio_conn) * 1000.0:.2f} ms")

            sock_activo.settimeout(0.3)
            buffer = bytearray()
            t_ultimo_dibujo = 0.0
            q_ultimo = None
            safety_mode = 1.0

            n_tramas = 0
            tiempo_tramas_acum = 0.0

            while True:
                if vis is not None and not pybullet.isConnected():
                    print("\n[INFO] Ventana PyBullet cerrada. Cerrando túnel TLS...")
                    salir = True
                    break

                try:
                    t_inicio_recv = time.perf_counter()
                    datos = sock_activo.recv(16384)
                    t_fin_recv = time.perf_counter()
                except TimeoutError:
                    continue

                if not datos:
                    if es_tls:
                        print(
                            "[RED] Conexión cerrada por la pasarela después del handshake "
                            "(cliente no autorizado o robot no disponible)."
                        )
                    else:
                        print("[RED] El robot cerró la conexión (FIN TCP).")
                    break

                # C10: Tiempo medio cada 250 lecturas (~2 s a 125 Hz)
                n_tramas += 1
                tiempo_tramas_acum += (t_fin_recv - t_inicio_recv) * 1000.0
                if n_tramas % 250 == 0:
                    print(
                        f"  [MÉTRICA C10 - {etiqueta} RT] Tiempo medio por lectura (últimas 250): "
                        f"{tiempo_tramas_acum / 250.0:.3f} ms"
                    )
                    tiempo_tramas_acum = 0.0

                buffer.extend(datos)
                while len(buffer) >= 4:
                    (L,) = struct.unpack_from(">i", buffer, 0)
                    if L < 300 or L > 65536:
                        raise ValueError("Longitud RT inválida")
                    if len(buffer) < L:
                        break

                    paquete = bytes(buffer[:L])
                    del buffer[:L]

                    (robot_mode,) = struct.unpack_from(">d", paquete, 756)
                    (safety_mode,) = struct.unpack_from(">d", paquete, 764)

                    if int(robot_mode) == 7:
                        q_ultimo = struct.unpack_from(">6d", paquete, 252)

                ahora = time.time()
                if vis is not None and q_ultimo is not None and (ahora - t_ultimo_dibujo) >= periodo_dibujo:
                    vis.move_robot(robot_id, list(q_ultimo))
                    t_ultimo_dibujo = ahora

                alerta_actual = int(safety_mode) > 2
                if alerta_actual and not alerta_previa:
                    print("\n[ALERTA] Parada protectora o Seta física registrada.")
                alerta_previa = alerta_actual

        except ConnectionRefusedError:
            print("[ERROR TCP] Conexión rechazada por el destino.")
        except TimeoutError:
            print("[ERROR TCP] Destino inalcanzable: tiempo de espera agotado.")
        except ssl.SSLCertVerificationError as e:
            print(f"[ERROR TLS] Certificado de la pasarela no válido: {e.verify_message}")
            salir = True
        except ssl.SSLError as e:
            print(f"[ERROR TLS] Certificado del cliente rechazado o alerta TLS: {e.reason}")
            salir = True
        except (KeyboardInterrupt, pybullet.error):
            print("\n[INFO] Cierre solicitado. Cerrando túnel TLS ordenadamente...")
            salir = True
        except OSError as e:
            print(f"[ERROR RED] Conexión interrumpida: {e}")
        except ValueError as e:
            print(f"[ERROR PROTOCOLO] {e}")
        finally:
            if es_tls and isinstance(sock_activo, ssl.SSLSocket):
                cerrar_tls_ordenado(sock_activo)
            elif sock_raw:
                try:
                    sock_raw.close()
                except OSError:
                    pass

        if not salir:
            print("[RED] Reintentando en 3 segundos...")
            try:
                for _ in range(30):
                    if vis is not None and not pybullet.isConnected():
                        salir = True
                        break
                    time.sleep(0.1)
            except KeyboardInterrupt:
                salir = True

    if vis is not None and pybullet.isConnected():
        pybullet.disconnect()
    print("[OK] Cliente Tiempo Real cerrado correctamente.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[INFO] Cancelado por el usuario.")