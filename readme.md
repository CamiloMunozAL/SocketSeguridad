# 🔐 Sistema de Chat Seguro con Criptografía Híbrida

Un sistema de chat en tiempo real que implementa criptografía híbrida (RSA + AES) con autenticación OTP para garantizar comunicaciones completamente seguras.

Camilo Eduardo Muñoz Albornoz

## 📋 Tabla de Contenidos

- [🎯 Características](#-características)
- [🔧 Tecnologías Utilizadas](#-tecnologías-utilizadas)
- [📚 Conceptos Criptográficos](#-conceptos-criptográficos)
- [🚀 Instalación y Configuración](#-instalación-y-configuración)
- [💻 Uso del Sistema](#-uso-del-sistema)
- [🔒 Protocolo de Seguridad](#-protocolo-de-seguridad)
- [📁 Estructura del Proyecto](#-estructura-del-proyecto)
-

## 🎯 Características

### ✅ **Seguridad Implementada**
- **🔐 Criptografía Híbrida**: Combina RSA-2048 para intercambio de claves y AES-128 para cifrado de mensajes
- **🔑 Autenticación OTP**: Códigos de un solo uso basados en tiempo (TOTP) que cambian cada 30 segundos
- **🛡️ Integridad de Mensajes**: Verificación automática de integridad usando AES-EAX
- **🔒 Sesiones Cifradas**: Cada usuario tiene una clave AES única para su sesión

### ✅ **Funcionalidades de Chat**
- **💬 Chat Público**: Mensajes visibles para todos los usuarios conectados
- **📨 Mensajes Privados**: Comunicación directa entre usuarios específicos (`@usuario mensaje`)
- **👥 Múltiples Usuarios**: Soporte concurrente para múltiples clientes
- **🔄 Tiempo Real**: Recepción instantánea de mensajes

### ✅ **Características Técnicas**
- **🧵 Multithreading**: Manejo concurrente de múltiples conexiones
- **🌐 Sockets TCP**: Comunicación confiable cliente-servidor
- **📦 Protocolo TLV**: Transmisión estructurada de datos (Type-Length-Value)
- **🔧 Thread-Safe**: Operaciones seguras en entorno multihilo

## 🔧 Tecnologías Utilizadas

| Tecnología | Versión | Propósito |
|------------|---------|-----------|
| **Python** | 3.8+ | Lenguaje de programación principal |
| **pycryptodome** | 3.15+ | Biblioteca criptográfica (RSA, AES) |
| **pyotp** | 2.6+ | Generación de códigos OTP/TOTP |
| **socket** | Built-in | Comunicación de red TCP/IP |
| **threading** | Built-in | Concurrencia y multithreading |
| **struct** | Built-in | Serialización de datos binarios |

## 📚 Conceptos Criptográficos

### 🔐 **Criptografía Híbrida RSA + AES**

```
¿POR QUÉ HÍBRIDA?
=================

RSA (Asimétrica):
✅ Segura para intercambio de claves
❌ Muy lenta para mensajes largos
❌ Limitada a ~214 bytes

AES (Simétrica): 
✅ Súper rápida (GB/segundo)
✅ Sin límite de tamaño
❌ Requiere clave compartida

SOLUCIÓN HÍBRIDA:
🎯 RSA para compartir clave AES de forma segura
🎯 AES para cifrar todos los mensajes del chat
```

### 🔑 **Flujo Criptográfico**

```mermaid
sequenceDiagram
    participant C as Cliente
    participant S as Servidor
    
    Note over S: 1. Genera par RSA
    S->>C: 2. Envía clave pública RSA
    Note over C: 3. Genera clave AES aleatoria
    C->>S: 4. Envía clave AES cifrada con RSA
    Note over S: 5. Descifra clave AES con RSA privada
    Note over C,S: 6. ¡Sesión AES establecida!
    C<<->>S: 7. Todos los mensajes cifrados con AES
```

### 🔐 **Autenticación TOTP (Time-based OTP)**

```
¿QUÉ ES TOTP?
=============
• Códigos de 6 dígitos que cambian cada 30 segundos
• Basados en tiempo actual + clave secreta compartida
• Imposibles de predecir sin la clave secreta
• Usados por Google Authenticator, Authy, etc.

VENTAJAS:
✅ Sin contraseñas estáticas
✅ Resistente a ataques de repetición
✅ Ventana de tiempo limitada
```

## 🚀 Instalación y Configuración

### 📋 **Requisitos Previos**
```bash
# Python 3.8 o superior
python --version

# pip actualizado
pip install --upgrade pip
```

### 📦 **Instalación de Dependencias**
```bash
# Instalar bibliotecas requeridas
pip install pycryptodome pyotp

# O usando requirements.txt (si existe)
pip install -r requirements.txt
```

### ⚙️ **Configuración de Red**
Edita el archivo `common.py` con tu configuración de red:

```python
# Cambia por tu IP local
SERVER_IP = "192.168.0.15"  # Tu IP de red local
SERVER_PORT = 5000          # Puerto libre en tu sistema
```

## 💻 Uso del Sistema

### 🖥️ **1. Iniciar el Servidor**
```bash
# Terminal 1: Ejecutar servidor
cd SocketSeguridad
python server.py
```

**Salida esperada:**
```
[SERVIDOR]:🔑 Clave pública RSA generada (450 bytes)
[SERVIDOR]:🌐 Servidor escuchando en 192.168.0.15:5000
```

### 👤 **2. Conectar Clientes**
```bash
# Terminal 2: Primer cliente
python client.py

# Terminal 3: Segundo cliente (opcional)
python client.py
```

### 🔐 **3. Proceso de Autenticación**
```
[CLIENTE]:🔌 Conectando a 192.168.0.15:5000...
[CLIENTE]:✅ Conexión TCP establecida
Ingrese su nombre de usuario: juan
[CLIENTE]:📤 Nombre de usuario enviado: juan
[CLIENTE]:🔐 Generando código OTP: 123456
[CLIENTE]:✅ Handshake criptográfico exitoso
```

### 💬 **4. Comandos de Chat**

| Comando | Descripción | Ejemplo |
|---------|-------------|---------|
| `mensaje` | Chat público | `Hola a todos` |
| `@usuario mensaje` | Mensaje privado | `@juan ¿Cómo estás?` |
| `/exit` | Salir del chat | `/exit` |

## 🔒 Protocolo de Seguridad

### 📡 **Protocolo de Conexión Completa**

```
FASE 1: AUTENTICACIÓN
=====================
1. Cliente → Servidor: username
2. Servidor → Cliente: "OTP?"
3. Cliente → Servidor: código_totp
4. Servidor: Verifica OTP ✅

FASE 2: HANDSHAKE CRIPTOGRÁFICO
===============================
5. Servidor → Cliente: clave_pública_rsa
6. Cliente: Genera clave_aes_aleatoria
7. Cliente → Servidor: aes_key_cifrada_con_rsa
8. Servidor: Descifra con clave_privada_rsa
9. Servidor → Cliente: "SESSION_OK"

FASE 3: CHAT CIFRADO
====================
10. ∀ mensajes: cifrados con AES-128-EAX
11. Protocolo TLV: [4_bytes_tamaño][mensaje_cifrado]
12. Verificación de integridad automática
```

### 🛡️ **Medidas de Seguridad Implementadas**

| Capa | Protección | Implementación |
|------|------------|----------------|
| **Autenticación** | TOTP | Códigos temporales cada 30s |
| **Intercambio** | RSA-2048 | Clave pública/privada |
| **Cifrado** | AES-128-EAX | Simétrico con autenticación |
| **Integridad** | Message Tag | Detección de modificaciones |
| **Concurrencia** | Thread Locks | Operaciones thread-safe |
| **Protocolo** | TLV | Transmisión estructurada |

## 📁 Estructura del Proyecto

```
SocketSeguridad/
├── 📄 server.py          # Servidor multihilo con RSA/AES
├── 📄 client.py          # Cliente con autenticación OTP
├── 📄 crypto_utils.py    # Utilidades criptográficas
├── 📄 common.py          # Configuración de red compartida
├── 📄 README.md          # Este archivo
└── 📄 requirements.txt   # Dependencias (opcional)
```

### 📄 **Descripción de Archivos**

| Archivo | Líneas | Descripción |
|---------|--------|-------------|
| `server.py` | ~400 | Servidor TCP multihilo, manejo de clientes, broadcasting |
| `client.py` | ~250 | Cliente con UI interactiva, threading para E/S |
| `crypto_utils.py` | ~200 | RSA, AES, generación de claves, demos |
| `common.py` | ~5 | Configuración centralizada IP/Puerto |


## 📄 Licencia

Este proyecto es de uso educativo para el curso de Sistemas Distribuidos.

---
