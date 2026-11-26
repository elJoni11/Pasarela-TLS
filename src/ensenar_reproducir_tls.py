#!/usr/bin/env python3
"""Cliente Enseñar y Reproducir UR3e sobre TLS 1.3 y modo TCP directo."""

import socket
import ssl
import struct
import time
import math
import os
import json
import threading
import getpass
import argparse
import pybullet
from UR3e_rg2.dynamic_ur3e import UR3eRG2

MAX_VEL_RAD_S = 0.3
MAX_ACC_RAD_S2 = 0.5
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_FILE = os.path.join(ROOT_DIR, "config", "robots.json")


def cargar_config(args):
    cfg = {
        "ip": "10.172.18.18",
        "puerto": 30001 if args.directo else 3000,
        "ca_cert": os.path.expanduser("~/pki/publico/ca.crt"),
        "cert": os.path.expanduser("~/pki/cliente-a/cliente-a.crt"),
        "key": os.path.expanduser("~/pki/cliente-a/cliente-a.key"),
    }
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                robots_cfg = json.load(f)
                if isinstance(robots_cfg, list) and len(robots_cfg) > 0:
                    r0 = robots_cfg[0]
                    cfg["ip"] = r0.get("ip", cfg["ip"])
                    if not args.directo:
                        cfg["puerto"] = r0.get("puerto", cfg["puerto"])
                    cfg["ca_cert"] = r0.get("ca_cert", cfg["ca_cert"])
                    cfg["cert"] = r0.get("cert", cfg["cert"])
                    cfg["key"] = r0.get("key", cfg["key"])
        except Exception:
            pass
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
    try:
        sock_tls.settimeout(1.0)
        sock_tls.unwrap().close()
    except (ssl.SSLError, OSError):
        try:
            sock_tls.close()
        except OSError:
            pass


class UR3eControllerTLS:
    def __init__(self, ip, puerto, contexto_tls=None):
        self.ip = ip
        self.puerto = puerto
        self.contexto_tls = contexto_tls  # Si es None -> modo TCP directo (C7)
        self.lock = threading.Lock()

        self.q_actual = [0.0] * 6
        self.is_power_on = False
        self.is_program_running = False
        self.is_emergency_stopped = False
        self.is_protective_stopped = False
        self.ultimo_error = None
        self.conectado = False
        self.activo = True

    def iniciar(self):
        self.hilo = threading.Thread(target=self._bucle_red, daemon=True)
        self.hilo.start()

    def enviar_script(self, comando: str):
        """Envío efímero (TLS 1.3 o TCP directo) midiendo el tiempo de operación (C10)."""
        sock_raw = None
        sock_tls = None
        try:
            if not comando.endswith("\n"):
                comando += "\n"
            t0 = time.perf_counter()
            sock_raw = socket.create_connection((self.ip, self.puerto), timeout=3.0)
            if self.contexto_tls is not None:
                sock_tls = self.contexto_tls.wrap_socket(sock_raw, server_hostname=self.ip)
                sock_tls.sendall(comando.encode("utf-8"))
                t1 = time.perf_counter()
                print(f"[MÉTRICA C10 - TLS] Script enviado en {(t1 - t0) * 1000.0:.2f} ms")
            else:
                sock_raw.sendall(comando.encode("utf-8"))
                t1 = time.perf_counter()
                print(f"[MÉTRICA C10 - DIRECTO] Script enviado en {(t1 - t0) * 1000.0:.2f} ms")
            return True
        except ssl.SSLCertVerificationError as e:
            print(f"[ERROR TLS] Certificado de pasarela inválido: {e.verify_message}")
            return False
        except ssl.SSLError as e:
            print(f"[ERROR TLS] Error/rechazo TLS al enviar script: {e.reason}")
            return False
        except Exception as e:
            print(f"[ERROR RED] Fallo al enviar comando cinemático: {e}")
            return False
        finally:
            if sock_tls:
                cerrar_tls_ordenado(sock_tls)
            elif sock_raw:
                sock_raw.close()

    def enviar_movej(self, q_objetivo: list):
        for val in q_objetivo:
            if abs(val) > 2 * math.pi:
                return False
        cmd = f"def seq():\n  movej({q_objetivo}, a={MAX_ACC_RAD_S2}, v={MAX_VEL_RAD_S})\nend\n"
        return self.enviar_script(cmd)

    def _bucle_red(self):
        """Telemetría persistente de estado sobre TLS 1.3 (o TCP directo)."""
        while self.activo:
            sock_raw = None
            sock_activo = None
            es_tls = self.contexto_tls is not None
            try:
                sock_raw = socket.create_connection((self.ip, self.puerto), timeout=5.0)
                if es_tls:
                    sock_activo = self.contexto_tls.wrap_socket(sock_raw, server_hostname=self.ip)
                    cert = sock_activo.getpeercert()
                    sujeto = dict(campo[0] for campo in cert.get("subject", []))
                    print(
                        f"\n[TLS] Conectado a pasarela ({sock_activo.version()} | "
                        f"{sock_activo.cipher()[0]} | CN={sujeto.get('commonName')} | "
                        f"Caduca={cert.get('notAfter')})"
                    )
                else:
                    sock_activo = sock_raw
                    print(f"\n[TCP] Conectado directamente a {self.ip}:{self.puerto}")

                sock_activo.settimeout(0.3)
                with self.lock:
                    self.conectado = True
                    self.ultimo_error = None

                buf = bytearray()
                while self.activo:
                    try:
                        datos = sock_activo.recv(8192)
                    except TimeoutError:
                        continue
                    if not datos:
                        print("\n[RED] Conexión cerrada por el extremo remoto tras el handshake.")
                        break

                    buf.extend(datos)
                    while len(buf) >= 5:
                        L, T = struct.unpack_from(">iB", buf, 0)
                        if L < 5 or L > 65536:
                            break
                        if len(buf) < L:
                            break

                        paquete = bytes(buf[:L])
                        del buf[:L]

                        if T == 16:
                            self._parsear_estado(paquete, L)
                        elif T == 20:
                            self._parsear_mensajes_robot(paquete, L)

            except ConnectionRefusedError:
                print("\n[ERROR TCP] Conexión rechazada por la pasarela/robot.")
            except TimeoutError:
                print("\n[ERROR TCP] Destino inalcanzable: tiempo de espera agotado.")
            except ssl.SSLCertVerificationError as e:
                print(f"\n[ERROR TLS] Certificado de pasarela inválido: {e.verify_message}")
                break
            except ssl.SSLError as e:
                print(f"\n[ERROR TLS] Certificado cliente rechazado por la pasarela: {e.reason}")
                with self.lock:
                    self.ultimo_error = f"Error TLS pasarela: {e.reason}"
                break
            except OSError as e:
                print(f"\n[ERROR RED] {e}")
            finally:
                if es_tls and isinstance(sock_activo, ssl.SSLSocket):
                    cerrar_tls_ordenado(sock_activo)
                elif sock_raw:
                    sock_raw.close()
                with self.lock:
                    self.conectado = False

            if self.activo:
                time.sleep(2.0)

    def _parsear_estado(self, paquete: bytes, longitud_total: int):
        pos = 5
        while pos + 5 <= longitud_total:
            tam_sub, tipo_sub = struct.unpack_from(">iB", paquete, pos)
            if tam_sub < 5 or (pos + tam_sub) > longitud_total:
                break

            if tipo_sub == 0 and tam_sub >= 47:
                datos = struct.unpack_from(">Q???????B", paquete, pos + 5)
                with self.lock:
                    self.is_power_on = datos[3]
                    self.is_emergency_stopped = datos[4]
                    self.is_protective_stopped = datos[5]
                    self.is_program_running = datos[6]

            elif tipo_sub == 1 and tam_sub == 251:
                q = [struct.unpack_from(">d", paquete, pos + 5 + (j * 41))[0] for j in range(6)]
                if len(q) == 6 and not all(v == 0.0 for v in q):
                    with self.lock:
                        self.q_actual = q
            pos += tam_sub

    def _parsear_mensajes_robot(self, paquete: bytes, L: int):
        if L >= 15:
            _, _, _, _, subtipo = struct.unpack_from(">iBQbb", paquete, 0)
            if subtipo in (6, 10):
                with self.lock:
                    self.ultimo_error = f"Excepción controlador (Subtipo {subtipo})"


modo_previsualizacion = False
q_previsualizacion = [0.0] * 6


def ejecutar_secuencia(robot: UR3eControllerTLS, puntos: list):
    print("\n--- EJECUCIÓN EN LAZO CERRADO (ROBOT REAL VÍA TLS) ---")
    for i, p in enumerate(puntos):
        print(f"Ejecutando paso {i + 1}/{len(puntos)}...")
        if not robot.enviar_movej(p):
            print("Fallo en el túnel al enviar el comando.")
            return

        t_envio = time.time()
        arrancado = False
        while time.time() - t_envio < 1.5:
            with robot.lock:
                if robot.is_program_running:
                    arrancado = True
                    break
            time.sleep(0.02)

        if not arrancado:
            with robot.lock:
                err = robot.ultimo_error
            if err:
                print(f"[¡BLOQUEO!] {err}")
            else:
                print("[AVISO] El script no se lanzó. Asegure 'Control Remoto'.")
            return

        while True:
            with robot.lock:
                en_marcha = robot.is_program_running
                prot_stop = robot.is_protective_stopped
                err = robot.ultimo_error
                q_act = list(robot.q_actual)
                e_stop = robot.is_emergency_stopped

            if prot_stop or err or e_stop:
                print("\n[¡EMERGENCIA!] Parada activa o Seta pulsada.")
                return

            if not en_marcha and arrancado:
                error_articular = max(abs(a - b) for a, b in zip(q_act, p))
                if error_articular < 0.01:
                    print(f"Paso {i + 1} completado OK.")
                    break
                print("\n[FALLO] Cinemática abortada.")
                return
            time.sleep(0.05)
    print("--- TAREA COMPLETADA ---")


def previsualizar_secuencia(puntos: list):
    global modo_previsualizacion, q_previsualizacion
    print("\n--- PREVISUALIZACIÓN VIRTUAL ---")
    modo_previsualizacion = True
    for i, p in enumerate(puntos):
        print(f"Mostrando waypoint {i + 1}...")
        q_previsualizacion = list(p)
        time.sleep(1.5)
    modo_previsualizacion = False


def hilo_consola(robot: UR3eControllerTLS, vis: UR3eRG2):
    secuencia = []

    while robot.activo:
        print("\n=== MENÚ TEACH & PLAY ===")
        print("1. Guardar punto actual")
        print("2. Guardar punto desde deslizadores")
        print("3. Previsualizar secuencia")
        print("4. Ejecutar secuencia")
        print("5. Borrar secuencia")
        print("6. Salir")

        try:
            opcion = input("Opción: ").strip()
        except (EOFError, KeyboardInterrupt):
            robot.activo = False
            break

        bloqueado = False
        with robot.lock:
            if robot.ultimo_error or robot.is_protective_stopped or robot.is_emergency_stopped:
                print(f"\n[ATENCIÓN] Sistema bloqueado: {robot.ultimo_error or 'Parada activa'}")
                robot.ultimo_error = None
                bloqueado = True

        if bloqueado:
            continue

        if opcion == "1":
            with robot.lock:
                q = list(robot.q_actual)
                encendido = robot.is_power_on
            if not encendido:
                print("\n[AVISO] El brazo robótico está apagado.")
            elif all(v == 0.0 for v in q):
                print("\n[AVISO] Telemetría inválida.")
            else:
                secuencia.append(q)
                print(f"Punto guardado. Waypoints: {len(secuencia)}")
        elif opcion == "2":
            secuencia.append(list(vis.get_param_values().values())[:6])
            print(f"Punto guiado guardado. Waypoints: {len(secuencia)}")
        elif opcion == "3":
            if secuencia:
                previsualizar_secuencia(secuencia)
        elif opcion == "4":
            if secuencia:
                ejecutar_secuencia(robot, secuencia)
        elif opcion == "5":
            secuencia.clear()
        elif opcion == "6":
            robot.activo = False
            break


def main():
    parser = argparse.ArgumentParser(description="Cliente UR3e Teach&Play (TLS 1.3 / TCP directo)")
    parser.add_argument("--ip", help="IP de la pasarela (o robot con --directo)")
    parser.add_argument("--puerto", type=int, help="Puerto (3000 pasarela / 30001 directo)")
    parser.add_argument("--ca", help="Ruta al certificado CA")
    parser.add_argument("--cert", help="Ruta al certificado cliente")
    parser.add_argument("--key", help="Ruta a la clave cliente")
    parser.add_argument("--directo", action="store_true", help="Conectar directo al robot sin TLS")
    args = parser.parse_args()

    cfg = cargar_config(args)

    contexto = None
    if not args.directo:
        contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        contexto.minimum_version = ssl.TLSVersion.TLSv1_3
        try:
            contexto.load_verify_locations(cafile=cfg["ca_cert"])
            pwd = getpass.getpass("\n[TLS] Contraseña del certificado cliente Teach&Play: ")
            contexto.load_cert_chain(certfile=cfg["cert"], keyfile=cfg["key"], password=pwd)
        except Exception as e:
            print(f"[FATAL] Error PKI: {e}")
            return

    vis = UR3eRG2()
    robot = UR3eControllerTLS(cfg["ip"], cfg["puerto"], contexto)
    robot.iniciar()

    t_consola = threading.Thread(target=hilo_consola, args=(robot, vis), daemon=True)
    t_consola.start()

    periodo_render = 1.0 / 60.0
    try:
        while robot.activo:
            t_inicio = time.time()

            if not pybullet.isConnected():
                print("\n[INFO] Ventana PyBullet cerrada. Cerrando túnel TLS...")
                break

            if modo_previsualizacion:
                vis.move_robot(0, list(q_previsualizacion))
            else:
                with robot.lock:
                    q_actual = list(robot.q_actual)
                if q_actual and not all(q == 0.0 for q in q_actual):
                    vis.move_robot(0, list(q_actual))
            time.sleep(max(0, periodo_render - (time.time() - t_inicio)))
    except (KeyboardInterrupt, pybullet.error):
        print("\n[INFO] Cerrando Teach&Play ordenadamente...")
    finally:
        robot.activo = False
        robot.hilo.join(timeout=2.0)
        if pybullet.isConnected():
            pybullet.disconnect()
        print("[OK] Teach&Play cerrado correctamente.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[INFO] Cancelado por el usuario.")