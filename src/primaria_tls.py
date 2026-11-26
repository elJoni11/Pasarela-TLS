#!/usr/bin/env python3
"""
Cliente Interfaz Primaria UR3e sobre TLS 1.3 y modo TCP directo.
"""

import socket
import ssl
import struct
import time
import os
import threading
import json
import getpass
import argparse
import pybullet
from UR3e_rg2.dynamic_ur3e import UR3eRG2

FPS_VISUALIZADOR = 60.0
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_FILE = os.path.join(ROOT_DIR, "config", "robots.json")

estado_robot = {
    "q_actual": None,
    "isProgramRunning": False,
    "isEmergencyStopped": False,
}
lock = threading.Lock()
evento_salir = threading.Event()


def cargar_config(args):
    """Carga IP, puerto y rutas PKI desde robots.json permitiendo sobreescribir con argparse (C1)."""
    cfg = {
        "ip": "10.172.18.18",
        "puerto": 30001 if args.directo else 3000,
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
                    elif r0.get("puerto") == 30001:
                        cfg["puerto"] = 30001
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
    """Envía alerta close_notify antes de cerrar el socket."""
    try:
        sock_tls.settimeout(1.0)
        sock_tls.unwrap().close()
    except (ssl.SSLError, OSError):
        try:
            sock_tls.close()
        except OSError:
            pass


def decodificar_mensaje_estado(mensaje):
    """Lógica de aplicación (decodificación TLV del UR3e) intacta (C6)."""
    longitud_total = len(mensaje)
    posicion = 5
    q_actual = None
    is_program_running = False
    is_emergency_stopped = False
    robot_mode = -1

    while posicion + 5 <= longitud_total:
        tam_sub, tipo_sub = struct.unpack_from(">iB", mensaje, posicion)
        if tam_sub < 5 or (posicion + tam_sub) > longitud_total:
            break

        if tipo_sub == 0 and tam_sub >= 47:
            datos_modo = struct.unpack_from(">Q???????B", mensaje, posicion + 5)
            is_emergency_stopped = datos_modo[4] or datos_modo[5]
            is_program_running = datos_modo[6]
            robot_mode = datos_modo[8]

        elif tipo_sub == 1:
            q_actual_temp = []
            for j in range(6):
                offset_art = posicion + 5 + (j * 41)
                if offset_art + 8 <= longitud_total:
                    (q_j,) = struct.unpack_from(">d", mensaje, offset_art)
                    q_actual_temp.append(q_j)
            if len(q_actual_temp) == 6:
                q_actual = q_actual_temp

        posicion += tam_sub

    if robot_mode == 7:
        return q_actual, is_program_running, is_emergency_stopped
    return None, is_program_running, is_emergency_stopped


def crear_contexto_tls(cfg, sin_cert=False):
    """Configura el contexto TLS 1.3 cliente (C1, C2, C3, C4)."""
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # Valida cadena, serverAuth y SAN
    contexto.minimum_version = ssl.TLSVersion.TLSv1_3   # C4: Solo TLS 1.3

    try:
        contexto.load_verify_locations(cafile=cfg["ca_cert"])
    except (FileNotFoundError, ssl.SSLError, OSError) as e:
        print(f"[FATAL] No se pudo cargar el certificado de la CA ({cfg['ca_cert']}): {e}")
        return None

    if not sin_cert:
        try:
            pwd = getpass.getpass("\nIntroduce la contraseña de la clave del cliente: ")
            contexto.load_cert_chain(certfile=cfg["cert"], keyfile=cfg["key"], password=pwd)
        except FileNotFoundError as e:
            print(f"[FATAL] No se encuentran el certificado o la clave del cliente: {e}")
            return None
        except ssl.SSLError as e:
            print(f"[FATAL] Contraseña incorrecta o clave incompatible con el certificado: {e}")
            return None
    else:
        print("[AVISO] Modo prueba sin certificado cliente (--sin-cert).")

    return contexto


def hilo_receptor(cfg, contexto, modo_directo):
    """Hilo de comunicación TCP directo (C7) o TLS 1.3 (C2-C10)."""
    ip_destino = cfg["ip"]
    puerto = cfg["puerto"]
    etiqueta = "DIRECTO" if modo_directo else "TLS"

    while not evento_salir.is_set():
        sock_raw = None
        sock_activo = None
        es_tls = not modo_directo

        try:
            print(f"\n[RED] Conectando a {ip_destino}:{puerto} ({etiqueta})...")
            t_inicio_conn = time.perf_counter()
            sock_raw = socket.create_connection((ip_destino, puerto), timeout=5.0)

            if es_tls:
                # C3: server_hostname comprueba la IP contra la extensión SAN de la pasarela
                sock_activo = contexto.wrap_socket(sock_raw, server_hostname=ip_destino)
                t_fin_conn = time.perf_counter()

                # C5: Mostrar datos criptográficos negociados y certificado de la pasarela
                cert = sock_activo.getpeercert()
                sujeto = dict(campo[0] for campo in cert.get("subject", []))
                print("[TLS] ¡Túnel seguro establecido!")
                print(f"  - Tiempo conexión + handshake: {(t_fin_conn - t_inicio_conn) * 1000.0:.2f} ms")
                print(f"  - Versión TLS     : {sock_activo.version()}")
                print(f"  - Suite de cifrado: {sock_activo.cipher()[0]}")
                print(f"  - Sujeto pasarela : CN={sujeto.get('commonName', 'Desconocido')}")
                print(f"  - Caducidad       : {cert.get('notAfter')}")
            else:
                sock_activo = sock_raw
                t_fin_conn = time.perf_counter()
                print(f"[TCP] Conexión directa establecida en {(t_fin_conn - t_inicio_conn) * 1000.0:.2f} ms")

            sock_activo.settimeout(0.3)
            buffer = bytearray()
            n_tramas = 0
            tiempo_tramas_acum = 0.0
            primera_lectura = True

            # Bucle de recepción (lógica idéntica en TCP y TLS - C6)
            while not evento_salir.is_set():
                try:
                    t_inicio_recv = time.perf_counter()
                    datos = sock_activo.recv(4096)
                    t_fin_recv = time.perf_counter()
                except TimeoutError:
                    continue

                if not datos:
                    # C8: Cierre post-handshake (cliente no autorizado o robot no disponible)
                    if es_tls:
                        print(
                            "[RED] Conexión cerrada por la pasarela después del handshake "
                            "(posible cliente no autorizado o robot no disponible)."
                        )
                    else:
                        print("[RED] El robot cerró la conexión (FIN TCP).")
                    break

                primera_lectura = False

                # C10: Métrica de tiempo medio cada 50 tramas
                n_tramas += 1
                tiempo_tramas_acum += (t_fin_recv - t_inicio_recv) * 1000.0
                if n_tramas % 50 == 0:
                    media_ms = tiempo_tramas_acum / 50.0
                    print(f"  [MÉTRICA C10 - {etiqueta}] Tiempo medio por trama (últimas 50): {media_ms:.3f} ms")
                    tiempo_tramas_acum = 0.0

                buffer.extend(datos)
                while len(buffer) >= 5:
                    L, T = struct.unpack_from(">iB", buffer, 0)
                    if L < 5 or L > 65536:
                        raise ValueError("Buffer desalineado.")
                    if len(buffer) < L:
                        break

                    mensaje = bytes(buffer[:L])
                    del buffer[:L]

                    if T == 16:
                        q, is_running, is_stop = decodificar_mensaje_estado(mensaje)
                        with lock:
                            if q is not None:
                                estado_robot["q_actual"] = q
                            estado_robot["isProgramRunning"] = is_running
                            estado_robot["isEmergencyStopped"] = is_stop

        # C8 y C9: Diagnóstico diferenciado (de excepción más concreta a más general)
        except ConnectionRefusedError:
            print("[ERROR TCP] Conexión rechazada por el destino (puerto cerrado o servicio detenido).")
        except TimeoutError:
            print("[ERROR TCP] Destino inalcanzable: tiempo de espera agotado.")
        except ssl.SSLCertVerificationError as e:
            print(f"[ERROR TLS] Certificado de la pasarela no válido: {e.verify_message}")
            break  # Error de configuración/certificado: no reintentar en bucle
        except ssl.SSLError as e:
            # C9: En TLS 1.3 el rechazo del certificado cliente por la pasarela llega en la primera lectura
            print(f"[ERROR TLS] Certificado del cliente rechazado o alerta TLS de la pasarela: {e.reason}")
            break  # Evita inundar el log de la pasarela en errores de certificado
        except OSError as e:
            print(f"[ERROR RED] Conexión interrumpida tras el handshake o error de red: {e}")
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

        if not evento_salir.is_set():
            print("[RED] Reintentando en 3 segundos...")
            evento_salir.wait(3.0)


def main():
    parser = argparse.ArgumentParser(description="Cliente UR3e Interfaz Primaria (TLS 1.3 / TCP directo)")
    parser.add_argument("--config", default=CONFIG_FILE, help="Fichero JSON de configuración")
    parser.add_argument("--ip", help="IP de la pasarela (o del robot en modo --directo)")
    parser.add_argument("--puerto", type=int, help="Puerto de conexión (3000 pasarela / 30001 directo)")
    parser.add_argument("--ca", help="Ruta al certificado de la CA del laboratorio")
    parser.add_argument("--cert", help="Ruta al certificado del cliente")
    parser.add_argument("--key", help="Ruta a la clave privada del cliente")
    parser.add_argument("--directo", action="store_true", help="Conectar directamente al robot por TCP sin TLS (C7)")
    parser.add_argument("--sin-cert", action="store_true", help="No presentar certificado cliente (prueba de rechazo)")
    parser.add_argument("--sin-gui", action="store_true", help="Ejecutar sin abrir ventana PyBullet (solo consola)")
    args = parser.parse_args()

    cfg = cargar_config(args)

    contexto = None
    if not args.directo:
        contexto = crear_contexto_tls(cfg, sin_cert=args.sin_cert)
        if contexto is None:
            return

    vis = None
    robot_id = 0
    if not args.sin_gui:
        print("Iniciando visualizador PyBullet...")
        vis = UR3eRG2()

    periodo_dibujo = 1.0 / FPS_VISUALIZADOR
    t = threading.Thread(target=hilo_receptor, args=(cfg, contexto, args.directo), daemon=True)
    t.start()

    alerta_previa = False
    try:
        while t.is_alive():
            t_inicio = time.time()

            # Detectar cierre de la ventana PyBullet (clic en la X)
            if vis is not None and not pybullet.isConnected():
                print("\n[INFO] Ventana PyBullet cerrada. Cerrando conexión TLS...")
                break

            with lock:
                q_ultimo = estado_robot["q_actual"]
                alerta_actual = estado_robot["isEmergencyStopped"]

            if vis is not None and q_ultimo is not None:
                vis.move_robot(robot_id, list(q_ultimo))

            if alerta_actual and not alerta_previa:
                print("\n[ALERTA] Parada protectora o Seta física registrada.")
            alerta_previa = alerta_actual

            tiempo_espera = periodo_dibujo - (time.time() - t_inicio)
            if tiempo_espera > 0:
                time.sleep(tiempo_espera)
    except (KeyboardInterrupt, pybullet.error):
        print("\n[INFO] Cierre solicitado. Cerrando túnel TLS ordenadamente...")
    finally:
        evento_salir.set()
        t.join(timeout=2.0)
        if vis is not None and pybullet.isConnected():
            pybullet.disconnect()
        print("[OK] Cliente primario cerrado correctamente.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[INFO] Cancelado por el usuario.")