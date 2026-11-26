#!/usr/bin/env python3
"""
Servidor TCP de pruebas para la Fase 3.
Escucha en 127.0.0.1:5000 y devuelve tal cual los bytes recibidos.
"""
import socket
import threading

HOST = "127.0.0.1"
PORT = 5000

def atender_conexion(conn, addr):
    print(f"[ECO] Conexión establecida desde {addr}")
    try:
        while True:
            datos = conn.recv(4096)
            if not datos:
                print(f"[ECO] Cliente {addr} ha cerrado la conexión.")
                break
            print(f"[ECO] Recibidos {len(datos)} bytes: {datos[:30]}...")
            conn.sendall(datos)  # Devuelve exactamente lo que recibe
    except OSError as e:
        print(f"[ECO] Error o corte de conexión con {addr}: {e}")
    finally:
        conn.close()

def main():
    with socket.create_server((HOST, PORT), reuse_port=hasattr(socket, "SO_REUSEPORT")) as server:     # En Linux sirve con reuse_port=True
        print(f"[ECO] Servidor de eco escuchando en TCP {HOST}:{PORT}")
        while True:
            conn, addr = server.accept()
            threading.Thread(target=atender_conexion, args=(conn, addr), daemon=True).start()

if __name__ == "__main__":
    main()