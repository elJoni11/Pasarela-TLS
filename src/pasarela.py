#!/usr/bin/env python3
"""
Pasarela segura TLS 1.3 con autenticación mutua (mTLS) para protección de comunicaciones con el robot UR3e.
"""

import socket
import ssl
import threading
import json
import logging
import getpass
import sys
import argparse
import os

# Registro global de sesiones activas para cierre ordenado (P16)
sesiones_lock = threading.Lock()
sesiones_activas = []  # Lista de tuplas (stop_event, hilo_worker)


# ---------------------------------------------------------------------------
# UTILIDADES DE RED Y CIERRE ORDENADO (P14, P16)
# ---------------------------------------------------------------------------
def configurar_keepalive(sock):
    """Activa TCP Keepalive para detectar caídas físicas de red sin matar sesiones inactivas."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_KEEPIDLE"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 5)
        if hasattr(socket, "TCP_KEEPINTVL"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 2)
        if hasattr(socket, "TCP_KEEPCNT"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    except OSError:
        pass


def cerrar_tls_ordenado(tls_sock):
    """Envía la alerta close_notify si es posible y cierra el socket TLS."""
    try:
        tls_sock.settimeout(2.0)
        raw_sock = tls_sock.unwrap()
        raw_sock.close()
    except (ssl.SSLError, OSError):
        try:
            tls_sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# HILOS DE REENVÍO BIDIRECCIONAL TRANSPARENTE (P10, P12, P15)
# ---------------------------------------------------------------------------
def reenviar(origen, destino, stop_event, direccion_nombre):
    """
    Copia bytes continuamente de 'origen' a 'destino' sin interpretarlos.
    Usa timeout corto de sondeo (0.5 s) para responder al evento de parada
    sin cortar conexiones inactivas y sin provocar carreras al llamar a unwrap().
    """
    try:
        while not stop_event.is_set():
            try:
                datos = origen.recv(4096)
            except TimeoutError:
                continue

            if not datos:
                logging.info(f"[{direccion_nombre}] Detección de fin de flujo (0 bytes).")
                break

            destino.sendall(datos)
    except (ssl.SSLError, OSError) as e:
        if not stop_event.is_set():
            logging.info(f"[{direccion_nombre}] Corte detectado: {e}")
    finally:
        stop_event.set()


# ---------------------------------------------------------------------------
# GESTOR DE SESIÓN POR CADA CLIENTE (P7, P8, P9, P11, P13, P14)
# ---------------------------------------------------------------------------
def gestionar_cliente(raw_client_sock, client_addr, ctx, config, stop_event):
    ip_origen = client_addr[0]
    logging.info(f"Nueva conexión TCP aceptada desde {client_addr}")

    # P8: Límite de tiempo estricto para completar el handshake
    raw_client_sock.settimeout(config["pasarela"]["handshake_timeout"])

    tls_conn = None
    robot_sock = None
    cn_cliente = "DESCONOCIDO"

    try:
        try:
            tls_conn = ctx.wrap_socket(raw_client_sock, server_side=True)
        except ssl.SSLError as e:
            logging.warning(f"Handshake fallido desde {client_addr}: {e}")
            raw_client_sock.close()
            return
        except OSError as e:
            logging.warning(f"Fallo de conexión o timeout durante el handshake con {client_addr}: {e}")
            raw_client_sock.close()
            return

        # P9: Extraer datos del certificado y de la sesión TLS negociada
        version_negociada = tls_conn.version()
        suite_negociada = tls_conn.cipher()
        peercert = tls_conn.getpeercert()

        sujeto = dict(campo[0] for campo in peercert.get("subject", []))
        cn_cliente = sujeto.get("commonName", "DESCONOCIDO")

        logging.info(
            f"Handshake completado: IP={ip_origen}, CN={cn_cliente}, "
            f"Versión={version_negociada}, Suite={suite_negociada[0]}"
        )

        # P7: Comprobar autorización contra lista blanca
        autorizados = config["autorizacion"]["clientes_permitidos"]
        if cn_cliente not in autorizados:
            logging.warning(
                f"ACCESO DENEGADO: El cliente CN='{cn_cliente}' NO está autorizado. Cerrando sesión."
            )
            cerrar_tls_ordenado(tls_conn)
            tls_conn = None
            return

        logging.info(f"ACCESO PERMITIDO: Cliente CN='{cn_cliente}' autorizado.")

        # P11: Abrir conexión TCP en claro con el destino configurado (robot o servidor eco)
        dest_ip = config["destino"]["ip"]
        dest_port = config["destino"]["puerto"]
        try:
            robot_sock = socket.create_connection((dest_ip, dest_port), timeout=5)
            configurar_keepalive(robot_sock)
            logging.info(f"Conexión establecida con el destino TCP {dest_ip}:{dest_port}")
        except (ConnectionRefusedError, TimeoutError, OSError) as e:
            # P13: Registrar fallo y cierre TLS ordenado del cliente
            logging.error(
                f"Incapaz de conectar con el destino {dest_ip}:{dest_port}: {e}. Cerrando cliente."
            )
            cerrar_tls_ordenado(tls_conn)
            tls_conn = None
            return

        # Timeout corto de sondeo para ambos sockets (permite espera ilimitada y parada limpia)
        tls_conn.settimeout(0.5)
        robot_sock.settimeout(0.5)

        # P10, P12, P14: Reenvío bidireccional en dos hilos independientes
        hilo_c_r = threading.Thread(
            target=reenviar,
            args=(tls_conn, robot_sock, stop_event, f"Cliente({cn_cliente}) -> Destino"),
        )
        hilo_r_c = threading.Thread(
            target=reenviar,
            args=(robot_sock, tls_conn, stop_event, f"Destino -> Cliente({cn_cliente})"),
        )

        hilo_c_r.start()
        hilo_r_c.start()

        # Esperar hasta que cualquiera de los extremos cierre o la pasarela se apague
        stop_event.wait()

        # Esperar a que ambos hilos salgan de recv() antes de hacer unwrap()
        hilo_c_r.join(timeout=2.0)
        hilo_r_c.join(timeout=2.0)

        logging.info(f"Cerrando sesión para el cliente CN='{cn_cliente}'.")

    finally:
        if tls_conn is not None:
            cerrar_tls_ordenado(tls_conn)
        if robot_sock is not None:
            try:
                robot_sock.close()
            except OSError:
                pass
        with sesiones_lock:
            sesiones_activas[:] = [
                s for s in sesiones_activas if s[0] is not stop_event
            ]


# ---------------------------------------------------------------------------
# BUCLE PRINCIPAL DE LA PASARELA
# ---------------------------------------------------------------------------
def main():
    ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    DEFAULT_CONFIG = os.path.join(ROOT_DIR, "config", "config.json")

    parser = argparse.ArgumentParser(description="Pasarela transparente TLS 1.3 mTLS para UR3e")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="Ruta al fichero de configuración JSON")
    args = parser.parse_args()

    # Cargar configuración (P7, P11)
    try:
        with open(args.config, "r", encoding="utf-8") as f:
            config = json.load(f)
    except Exception as e:
        print(f"Error al leer {args.config}: {e}")
        sys.exit(1)

    # P9: Configurar logging (archivo y consola)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[
            logging.FileHandler(config["log"]["fichero"], encoding="utf-8"),
            logging.StreamHandler(sys.stdout),
        ],
    )

    logging.info("Iniciando Pasarela TLS...")

    # P2: Solicitar contraseña de la clave privada sin mostrarla
    contrasena = getpass.getpass("Introduce la contraseña de la clave de la pasarela: ")

    # Configuración del contexto SSL estricto
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3  # P3: Solo TLS 1.3
    ctx.verify_mode = ssl.CERT_REQUIRED           # P4: Autenticación mutua obligatoria

    # P5: Confiar únicamente en la CA del laboratorio
    try:
        ctx.load_verify_locations(cafile=config["pasarela"]["ca_cert"])
    except Exception as e:
        logging.error(f"Error al cargar el certificado de la CA: {e}")
        sys.exit(1)

    # Cargar identidad de la pasarela
    try:
        ctx.load_cert_chain(
            certfile=config["pasarela"]["cert"],
            keyfile=config["pasarela"]["key"],
            password=contrasena,
        )
    except ssl.SSLError as e:
        logging.error(f"Contraseña incorrecta o clave no válida para el certificado: {e}")
        sys.exit(1)

    ip_escucha = config["pasarela"]["ip"]
    puerto_escucha = config["pasarela"]["puerto"]

    # P1: Escuchar únicamente en la IP asignada y puerto configurado
    try:
        servidor = socket.create_server((ip_escucha, puerto_escucha), reuse_port=hasattr(socket, "SO_REUSEPORT"))   # En Ubuntu sirve con reuse_port=True
        servidor.settimeout(1.0)  # Permite responder rápido a Ctrl+C
    except Exception as e:
        logging.error(f"No se pudo escuchar en {ip_escucha}:{puerto_escucha}: {e}")
        sys.exit(1)

    logging.info(f"Pasarela escuchando en TLS 1.3 sobre {ip_escucha}:{puerto_escucha}")

    # Bucle de aceptación multihilo (P10, P16)
    try:
        while True:
            try:
                client_conn, client_addr = servidor.accept()
            except TimeoutError:
                continue

            stop_event = threading.Event()
            t = threading.Thread(
                target=gestionar_cliente,
                args=(client_conn, client_addr, ctx, config, stop_event),
            )
            with sesiones_lock:
                sesiones_activas.append((stop_event, t))
            t.start()

    except KeyboardInterrupt:
        logging.info("Interrupción por teclado (Ctrl+C). Iniciando cierre ordenado...")
    finally:
        # P16: Dejar de aceptar conexiones, cerrar sesiones activas con close_notify y terminar hilos
        servidor.close()

        with sesiones_lock:
            copia_sesiones = list(sesiones_activas)

        if copia_sesiones:
            logging.info(f"Cerrando {len(copia_sesiones)} sesión(es) activa(s)...")
            for ev, _ in copia_sesiones:
                ev.set()
            for _, hilo in copia_sesiones:
                hilo.join(timeout=3.0)

        logging.info("Pasarela finalizada de forma ordenada.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[INFO] Detenido por el usuario.")