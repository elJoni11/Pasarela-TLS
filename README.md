# Pasarela TLS 1.3 (mTLS) para Robot UR3e

Práctica 3 de **Redes de Comunicación Industriales** — Máster en Automatización, Electrónica y Control Industrial (Universidad de Deusto).

Este proyecto securiza la comunicación TCP/IP con un robot **Universal Robots UR3e** (real o simulado en URSim) mediante una **pasarela transparente TLS 1.3 con autenticación mutua (mTLS)** y autorización por *Common Name* (CN), sin modificar el protocolo de aplicación del robot.

> 📖 **Documentación completa:** abre [`README.html`](./README.html) en tu navegador para ver la guía detallada, diagramas, filtros de Wireshark y tabla de diagnóstico de errores.

---

## Estructura del repositorio

```text
.
├── README.md                    # Resumen rápido (GitHub)
├── README.html                  # Guía técnica visual completa
├── .gitignore                   # Bloquea claves privadas, logs y .venv
├── config/
│   ├── config.json              # Configuración de la pasarela
│   └── robots.json              # Configuración del cliente
├── src/
│   ├── pasarela.py              # Pasarela TLS 1.3 mTLS (P1–P16)
│   ├── echo_server.py           # Servidor TCP de pruebas (Fase 3)
│   ├── cliente.py               # Lanzador unificado (TCP directo / TLS 1.3)
│   ├── primaria_tls.py          # Interfaz Primaria 10 Hz (TLS y --directo)
│   ├── tiempo_real_tls.py       # Interfaz Tiempo Real 125 Hz (TLS y --directo)
│   ├── multirobot_tls.py        # Multirrobot (TLS y --directo)
│   └── ensenar_reproducir_tls.py# Teach & Playback (TLS y --directo)
└── exes/
    ├── linux/                   # setup.sh, pki_generator.sh, refirmar.sh, lanzar_*.sh
    └── windows/                 # setup.bat, pki_generator.bat, refirmar.bat, lanzar_*.bat