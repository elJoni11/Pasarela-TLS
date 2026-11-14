"""
pasarela.py - Pasarela segura TLS 1.3 con autenticación mutua (mTLS)
para protección de comunicaciones con el robot UR3e.
Cumple los requisitos P1 a P16 del enunciado.
"""

import socket
import ssl
import threading
import json
import logging
import getpass
import sys

# ---------------------------------------------------------------------------
# UTILIDADES DE CIERRE ORDENADO Y LIMPIEZA (P14, P16)
# ---------------------------------------------------------------------------
def cerrar_tls_ordenado(tls_sock):
    """Envía la alerta close_notify si es posible y cierra el socket TLS."""
    try:
        # unwrap() envía el close_notify y devuelve el socket TCP subyacente
        raw_sock = tls_sock.unwrap()
        raw_sock.close()
    except (ssl.SSLError, OSError):
        # Si el otro extremo ya cerró abruptamente, forzamos el cierre directo
        tls_sock.close()

# ---------------------------------------------------------------------------
# HILOS DE REENVÍO BIDIRECCIONAL TRANSPARENTE (P10, P12, P15)
# ---------------------------------------------------------------------------
def reenviar(origen, destino, stop_event, direccion_nombre):
    """
    Copia bytes continuamente de 'origen' a 'destino'.
    Detecta desconexiones limpias (0 bytes) o excepciones.
    """
    try:
        while not stop_event.is_set():
            datos = origen.recv(4096)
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
# GESTOR DE SESIÓN POR CADA CLIENTE (P7, P8, P9, P11, P13)
# ---------------------------------------------------------------------------
def gestionar_cliente(raw_client_sock, client_addr, ctx, config):
    ip_origen = client_addr[0]
    logging.info(f"Nueva conexión TCP aceptada desde {client_addr}")

    # P8: Límite de tiempo para el handshake
    raw_client_sock.settimeout(config["pasarela"]["handshake_timeout"])

    try:
        # Handshake TLS del lado servidor
        tls_conn = ctx.wrap_socket(raw_client_sock, server_side=True)
    except ssl.SSLError as e:
        logging.warning(f"Handshake fallido desde {client_addr}: {e}")
        raw_client_sock.close()
        return
    except OSError as e:
        logging.warning(f"Fallo de conexión o timeout durante el handshake con {client_addr}: {e}")
        raw_client_sock.close()
        return

    # Quitar el timeout del handshake para no interrumpir el tráfico posterior
    tls_conn.settimeout(None)

    # P9: Extraer datos del certificado y conexión
    version_negociada = tls_conn.version()
    suite_negociada = tls_conn.cipher()
    peercert = tls_conn.getpeercert()

    # Extraer el Common Name (CN) del cliente
    sujeto = dict(campo[0] for campo in peercert.get("subject", []))
    cn_cliente = sujeto.get("commonName", "DESCONOCIDO")

    logging.info(f"Handshake completado: IP={ip_origen}, CN={cn_cliente}, "
                 f"Versión={version_negociada}, Suite={suite_negociada[0]}")

    # P7: Comprobar autorización contra lista de permitidos
    autorizados = config["autorizacion"]["clientes_permitidos"]
    if cn_cliente not in autorizados:
        logging.warning(f"ACCESO DENEGADO: El cliente CN='{cn_cliente}' NO está autorizado. Cerrando sesión.")
        cerrar_tls_ordenado(tls_conn)
        return

    logging.info(f"ACCESO PERMITIDO: Cliente CN='{cn_cliente}' autorizado.")

    # P11: Abrir conexión TCP con el destino (robot o eco)
    dest_ip = config["destino"]["ip"]
    dest_port = config["destino"]["puerto"]
    try:
        robot_sock = socket.create_connection((dest_ip, dest_port), timeout=5)
        robot_sock.settimeout(None)
        logging.info(f"Conexión establecida con el destino TCP {dest_ip}:{dest_port}")
    except (ConnectionRefusedError, TimeoutError, OSError) as e:
        # P13: Si no se puede conectar al destino, registrar y cerrar TLS ordenadamente
        logging.error(f"Incapaz de conectar con el destino {dest_ip}:{dest_port}: {e}. Cerrando cliente.")
        cerrar_tls_ordenado(tls_conn)
        return

    # P10, P12, P14: Reenvío con dos hilos y evento de parada
    stop_event = threading.Event()

    hilo_c_r = threading.Thread(
        target=reenviar,
        args=(tls_conn, robot_sock, stop_event, f"Cliente({cn_cliente}) -> Destino"),
        daemon=True
    )
    hilo_r_c = threading.Thread(
        target=reenviar,
        args=(robot_sock, tls_conn, stop_event, f"Destino -> Cliente({cn_cliente})"),
        daemon=True
    )

    hilo_c_r.start()
    hilo_r_c.start()

    # Esperar hasta que cualquiera de los dos lados finalice
    stop_event.wait()

    # P14: Cerrar el otro extremo y liberar recursos
    logging.info(f"Cerrando sesión para el cliente CN='{cn_cliente}'.")
    cerrar_tls_ordenado(tls_conn)
    robot_sock.close()

# ---------------------------------------------------------------------------
# BUCLE PRINCIPAL DE LA PASARELA
# ---------------------------------------------------------------------------
def main():
    # Cargar configuración (P7, P11)
    try:
        with open("config.json", "r") as f:
            config = json.load(f)
    except Exception as e:
        print(f"Error al leer config.json: {e}")
        sys.exit(1)

    # P9: Configurar logging (consola y archivo pasarela.log)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[
            logging.FileHandler(config["log"]["fichero"]),
            logging.StreamHandler(sys.stdout)
        ]
    )

    logging.info("Iniciando Pasarela TLS...")

    # P2: Pedir la contraseña de la clave privada por terminal sin mostrarla
    contrasena = getpass.getpass("Introduce la contraseña de la clave de la pasarela: ")

    # Configuración del contexto SSL estricto
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3  # P3: Exclusivamente TLS 1.3
    ctx.verify_mode = ssl.CERT_REQUIRED           # P4: Autenticación mutua (mTLS)

    # P5: Cargar únicamente la CA del laboratorio
    try:
        ctx.load_verify_locations(cafile=config["pasarela"]["ca_cert"])
    except Exception as e:
        logging.error(f"Error al cargar el certificado de la CA: {e}")
        sys.exit(1)

    # Cargar certificado propio y clave privada descifrada con la contraseña
    try:
        ctx.load_cert_chain(
            certfile=config["pasarela"]["cert"],
            keyfile=config["pasarela"]["key"],
            password=contrasena
        )
    except ssl.SSLError as e:
        logging.error(f"Contraseña incorrecta o clave no válida para el certificado: {e}")
        sys.exit(1)

    ip_escucha = config["pasarela"]["ip"]
    puerto_escucha = config["pasarela"]["puerto"]

    # P1: Escuchar solo en la IP asignada en el puerto 3000
    try:
        servidor = socket.create_server((ip_escucha, puerto_escucha), reuse_port=True)
    except Exception as e:
        logging.error(f"No se pudo escuchar en {ip_escucha}:{puerto_escucha}: {e}")
        sys.exit(1)

    logging.info(f"Pasarela escuchando en TLS 1.3 sobre {ip_escucha}:{puerto_escucha}")

    # Bucle de escucha multihilo (P10, P16)
    try:
        while True:
            client_conn, client_addr = servidor.accept()
            # Cada conexión se gestiona en un hilo independiente
            t = threading.Thread(
                target=gestionar_cliente,
                args=(client_conn, client_addr, ctx, config),
                daemon=True
            )
            t.start()
    except KeyboardInterrupt:
        logging.info("Interrupción por teclado (Ctrl+C). Cerrando pasarela...")
    finally:
        servidor.close()
        logging.info("Pasarela finalizada de forma ordenada.")

if __name__ == "__main__":
    main()