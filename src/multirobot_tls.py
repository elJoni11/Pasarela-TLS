#!/usr/bin/env python3
"""
Cliente Multirobot UR3e sobre TLS 1.3 y modo TCP directo.
"""

import socket
import ssl
import struct
import time
import json
import os
import threading
import getpass
import argparse
import pybullet
from UR3e_rg2.dynamic_ur3e import UR3eRG2

FPS_REFRESCO = 60.0
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_FILE = os.path.join(ROOT_DIR, "config", "robots.json")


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


class UR3eWorkerTLS(threading.Thread):
    def __init__(self, cfg: dict, lock: threading.Lock, estado_compartido: dict, contexto_tls=None, modo_directo=False):
        super().__init__(daemon=True)
        self.cfg = cfg
        self.robot_id = cfg["id"]
        self.ip = cfg["ip"]
        self.tipo_interfaz = cfg.get("tipo", "primaria")
        self.modo_directo = modo_directo

        puerto_cfg = cfg.get("puerto", 3000)
        if modo_directo and puerto_cfg == 3000:
            self.puerto = 30003 if self.tipo_interfaz == "realtime" else 30001
        else:
            self.puerto = puerto_cfg

        self.lock = lock
        self.estado_compartido = estado_compartido
        self.contexto_tls = contexto_tls
        self.activo = True

    def run(self):
        es_tls = (not self.modo_directo) and (self.contexto_tls is not None)
        etiqueta = "TLS" if es_tls else "DIRECTO"

        while self.activo:
            sock_raw = None
            sock_activo = None
            try:
                t_ini = time.perf_counter()
                sock_raw = socket.create_connection((self.ip, self.puerto), timeout=5.0)

                if es_tls:
                    sock_activo = self.contexto_tls.wrap_socket(sock_raw, server_hostname=self.ip)
                    t_fin = time.perf_counter()
                    cert = sock_activo.getpeercert()
                    sujeto = dict(campo[0] for campo in cert.get("subject", []))
                    print(
                        f"[TLS CONECTADO] Robot {self.robot_id} -> {self.ip}:{self.puerto} | "
                        f"Handshake={(t_fin - t_ini) * 1000.0:.2f} ms | "
                        f"{sock_activo.version()} | {sock_activo.cipher()[0]} | "
                        f"CN={sujeto.get('commonName')} | Caduca={cert.get('notAfter')}"
                    )
                else:
                    sock_activo = sock_raw
                    t_fin = time.perf_counter()
                    print(
                        f"[TCP DIRECTO] Robot {self.robot_id} -> {self.ip}:{self.puerto} | "
                        f"Conexión={(t_fin - t_ini) * 1000.0:.2f} ms"
                    )

                sock_activo.settimeout(0.3)
                with self.lock:
                    self.estado_compartido[self.robot_id]["conectado"] = True
                    self.estado_compartido[self.robot_id]["e_stop"] = False

                buffer = bytearray()
                n_tramas = 0
                tiempo_acum = 0.0
                cada_n = 250 if self.tipo_interfaz == "realtime" else 50

                while self.activo:
                    try:
                        t0_r = time.perf_counter()
                        datos = sock_activo.recv(16384)
                        t1_r = time.perf_counter()
                    except TimeoutError:
                        continue

                    if not datos:
                        if es_tls:
                            print(
                                f"[RED] Robot {self.robot_id}: pasarela cerró la conexión tras el handshake "
                                "(cliente no autorizado o robot no disponible)."
                            )
                        else:
                            print(f"[RED] Robot {self.robot_id}: el robot cerró la conexión TCP.")
                        break

                    n_tramas += 1
                    tiempo_acum += (t1_r - t0_r) * 1000.0
                    if n_tramas % cada_n == 0:
                        print(
                            f"  [MÉTRICA C10 - {etiqueta} R{self.robot_id}] "
                            f"Tiempo medio ({cada_n} lecturas): {tiempo_acum / cada_n:.3f} ms"
                        )
                        tiempo_acum = 0.0

                    buffer.extend(datos)
                    if self.tipo_interfaz == "realtime":
                        self._procesar_buffer_realtime(buffer)
                    else:
                        self._procesar_buffer_primaria(buffer)

            except ConnectionRefusedError:
                print(f"[ERROR TCP] Robot {self.robot_id}: conexión rechazada por {self.ip}:{self.puerto}.")
            except TimeoutError:
                print(f"[ERROR TCP] Robot {self.robot_id}: destino inalcanzable (timeout).")
            except ssl.SSLCertVerificationError as e:
                print(f"[ERROR TLS] Robot {self.robot_id}: certificado de pasarela inválido ({e.verify_message}).")
                break
            except ssl.SSLError as e:
                print(f"[ERROR TLS] Robot {self.robot_id}: certificado cliente rechazado ({e.reason}).")
                break
            except OSError as err:
                with self.lock:
                    if self.estado_compartido[self.robot_id]["conectado"]:
                        print(f"[DESCONEXIÓN] Robot {self.robot_id}: enlace perdido ({err}).")
            finally:
                if es_tls and isinstance(sock_activo, ssl.SSLSocket):
                    cerrar_tls_ordenado(sock_activo)
                elif sock_raw:
                    try:
                        sock_raw.close()
                    except OSError:
                        pass
                with self.lock:
                    self.estado_compartido[self.robot_id]["conectado"] = False

            if self.activo:
                time.sleep(2.0)

    def _procesar_buffer_realtime(self, buffer: bytearray):
        while len(buffer) >= 4:
            (L,) = struct.unpack_from(">i", buffer, 0)
            if L < 300 or L > 65536:
                break
            if len(buffer) < L:
                break

            paquete = bytes(buffer[:L])
            del buffer[:L]

            (robot_mode,) = struct.unpack_from(">d", paquete, 756)
            (safety_mode,) = struct.unpack_from(">d", paquete, 764)
            with self.lock:
                self.estado_compartido[self.robot_id]["e_stop"] = int(safety_mode) > 2
            if int(robot_mode) == 7:
                q_rad = struct.unpack_from(">6d", paquete, 252)
                with self.lock:
                    self.estado_compartido[self.robot_id]["q"] = list(q_rad)

    def _procesar_buffer_primaria(self, buffer: bytearray):
        while len(buffer) >= 5:
            L, T = struct.unpack_from(">iB", buffer, 0)
            if L < 5 or L > 65536:
                break
            if len(buffer) < L:
                break

            paquete = bytes(buffer[:L])
            del buffer[:L]

            if T == 16:
                pos, q_rad, robot_mode = 5, None, -1
                while pos + 5 <= L:
                    tam_sub, tipo_sub = struct.unpack_from(">iB", paquete, pos)
                    if tam_sub < 5 or (pos + tam_sub) > L:
                        break
                    if tipo_sub == 0 and tam_sub >= 47:
                        datos = struct.unpack_from(">Q???????B", paquete, pos + 5)
                        robot_mode = datos[8]
                        with self.lock:
                            self.estado_compartido[self.robot_id]["e_stop"] = datos[4] or datos[5]
                    elif tipo_sub == 1:
                        q_rad = [struct.unpack_from(">d", paquete, pos + 5 + (j * 41))[0] for j in range(6)]
                    pos += tam_sub
                if q_rad and len(q_rad) == 6 and robot_mode == 7:
                    with self.lock:
                        self.estado_compartido[self.robot_id]["q"] = q_rad


def main():
    parser = argparse.ArgumentParser(description="Cliente UR3e Multirobot (TLS 1.3 / TCP directo)")
    parser.add_argument("--config", default=CONFIG_FILE, help="Fichero JSON con lista de robots")
    parser.add_argument("--ca", help="Ruta al certificado CA")
    parser.add_argument("--cert", help="Ruta al certificado cliente")
    parser.add_argument("--key", help="Ruta a la clave cliente")
    parser.add_argument("--directo", action="store_true", help="Conectar directo a los robots por TCP sin TLS (C7)")
    parser.add_argument("--sin-cert", action="store_true", help="No presentar certificado cliente (prueba de rechazo)")
    parser.add_argument("--sin-gui", action="store_true", help="Ejecutar sin ventana gráfica PyBullet")
    args = parser.parse_args()

    if not os.path.exists(args.config):
        print(f"[ERROR] No existe {args.config}")
        return

    with open(args.config, "r", encoding="utf-8") as f:
        robots_cfg = json.load(f)

    if not isinstance(robots_cfg, list) or len(robots_cfg) == 0:
        print(f"[ERROR] {args.config} no contiene una lista válida de robots.")
        return

    contexto = None
    if not args.directo:
        ca_file = os.path.expanduser(args.ca or robots_cfg[0].get("ca_cert", "~/pki/publico/ca.crt"))
        cert_file = os.path.expanduser(args.cert or robots_cfg[0].get("cert", "~/pki/cliente-a/cliente-a.crt"))
        key_file = os.path.expanduser(args.key or robots_cfg[0].get("key", "~/pki/cliente-a/cliente-a.key"))

        contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        contexto.minimum_version = ssl.TLSVersion.TLSv1_3
        try:
            contexto.load_verify_locations(cafile=ca_file)
            if not args.sin_cert:
                pwd = getpass.getpass("\n[TLS] Contraseña de la clave del cliente multirobot: ")
                contexto.load_cert_chain(certfile=cert_file, keyfile=key_file, password=pwd)
            else:
                print("[AVISO] Modo prueba sin certificado cliente (--sin-cert).")
        except Exception as e:
            print(f"[FATAL] Error cargando PKI: {e}")
            return

    vis = None if args.sin_gui else UR3eRG2()
    estado_compartido = {}
    lock = threading.Lock()
    workers = []

    for r in robots_cfg:
        r_id = r["id"]
        if vis is not None and r_id > 0:
            real_id = vis.spawn_robot(r["base_pos"])
            r["id"] = real_id
            r_id = real_id

        estado_compartido[r_id] = {"q": [0.0] * 6, "conectado": False, "e_stop": False}
        w = UR3eWorkerTLS(r, lock, estado_compartido, contexto_tls=contexto, modo_directo=args.directo)
        w.start()
        workers.append(w)

    periodo = 1.0 / FPS_REFRESCO
    modo_txt = "TCP DIRECTO" if args.directo else "TLS 1.3"
    print(f"\nVisualizador Multirobot ({modo_txt}) activo.")
    alerta_previa = False

    try:
        while any(w.is_alive() for w in workers):
            t0 = time.time()
            if vis is not None and not pybullet.isConnected():
                print("\n[INFO] Ventana PyBullet cerrada. Cerrando conexiones TLS...")
                break

            hay_emergencia = False

            with lock:
                copia_estado = {}
                for k, v in estado_compartido.items():
                    if v["conectado"]:
                        copia_estado[k] = list(v["q"])
                        if v["e_stop"]:
                            hay_emergencia = True

            if vis is not None:
                for r_id, q_vector in copia_estado.items():
                    if q_vector and not all(q == 0.0 for q in q_vector):
                        vis.move_robot(r_id, list(q_vector))

            if hay_emergencia and not alerta_previa:
                print("\n[ALERTA] Emergencia física activada (Multirobot).")
            alerta_previa = hay_emergencia
            time.sleep(max(0, periodo - (time.time() - t0)))

    except (KeyboardInterrupt, pybullet.error):
        print("\n[INFO] Cerrando Multirobot ordenadamente...")
    finally:
        for w in workers:
            w.activo = False
        for w in workers:
            w.join(timeout=2.0)
        if vis is not None and pybullet.isConnected():
            pybullet.disconnect()
        print("[OK] Cliente Multirobot cerrado correctamente.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[INFO] Cancelado por el usuario.")