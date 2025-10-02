"""
CLIENTE DE CHAT SEGURO
======================

Este archivo implementa el lado cliente del sistema de chat.
El cliente se conecta al servidor y realiza:
1. Autenticación con OTP (One-Time Password)
2. Handshake criptográfico para establecer sesión segura
3. Envío y recepción de mensajes cifrados

LIBRERÍAS UTILIZADAS:
=====================
• socket: Comunicación de red TCP/IP
• struct: Serialización binaria de datos
• threading: Ejecución concurrente (enviar y recibir simultáneamente)
• pyotp: Generación de códigos de autenticación temporal
"""

import socket      # Para comunicación TCP/IP
import struct      # Para manejo de datos binarios
import threading   # Para hilos concurrentes
import pyotp       # Para códigos OTP (One-Time Password)
from common import SERVER_IP, SERVER_PORT
from crypto_utils import rsa_encrypt, generate_aes_key, aes_decrypt, aes_encrypt

# Clave compartida para generar códigos OTP
# En un sistema real, cada usuario tendría su propia clave secreta
SECRET = "JBSWY3DPEHPK3PXP"

def recv_exact(conn, n):
    """
    Función auxiliar para recibir exactamente N bytes de una conexión
    Args:
        conn: Socket de conexión
        n: Número exacto de bytes a recibir
        
    Returns:
        bytes: Exactamente n bytes recibidos
        
    Raises:
        ConnectionError: Si la conexión se cierra antes de recibir n bytes
    """
    buf = b""  # Buffer para acumular bytes recibidos
    while len(buf) < n:
        # Intenta recibir los bytes restantes
        chunk = conn.recv(n - len(buf))
        if not chunk:
            # Si recv() retorna bytes vacíos, la conexión se cerró
            raise ConnectionError("Conexión cerrada prematuramente")
        buf += chunk  # Acumula los bytes recibidos
    return buf

class ChatClient:
    """
    Cliente de chat con criptografía híbrida y autenticación OTP
    
    RESPONSABILIDADES:
    ==================
    1. Autenticación con código OTP temporal
    2. Establecimiento de sesión criptográfica (RSA + AES)
    3. Envío de mensajes cifrados
    4. Recepción de mensajes cifrados
    5. Interfaz de usuario para el chat
    
    FLUJO DE VIDA DEL CLIENTE:
    ==========================
    Constructor → start() → [autenticación] → [handshake] → [chat] → cleanup
    """
    
    def __init__(self, server_ip=SERVER_IP, server_port=SERVER_PORT):
        """
        Inicializa el cliente con configuración de red y criptografía
        
        • Socket TCP para conexión con servidor
        • Generador TOTP para códigos de autenticación
        • Variables para manejo de sesión criptográfica
        • Mecanismo de threading para concurrencia
        """
        # Configuración de red
        self.server_ip = server_ip      # IP del servidor a conectar
        self.server_port = server_port  # Puerto del servidor
        
        # Socket TCP/IP para comunicación
        # AF_INET = IPv4, SOCK_STREAM = TCP (confiable, ordenado)
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        
        # Variables de sesión
        self.username = None      # Nombre de usuario una vez autenticado
        self.session_key = None   # Clave AES para cifrado de mensajes
        
        # Control de hilos
        # Event permite coordinar múltiples hilos de ejecución
        self.stop_event = threading.Event()  # Señal para terminar hilos
        
        # Generador de códigos OTP (Time-based One-Time Password)
        # TOTP genera códigos que cambian cada 30 segundos
        self.totp = pyotp.TOTP(SECRET)

    def send_encrypted(self, message: str):
        """
        Cifra un mensaje con AES y lo envía al servidor
        
        PROTOCOLO DE ENVÍO:
        ===================
        1. Verifica que hay sesión criptográfica establecida
        2. Cifra el mensaje con AES usando la clave de sesión
        3. Codifica el resultado en UTF-8 para transmisión
        4. Envía longitud + datos (protocolo TLV: Type-Length-Value)
        
        TLV:
        Es un protocolo que envía:
        - Length (4 bytes): Tamaño del mensaje
        - Value (N bytes): El mensaje en sí
        
        Esto permite al receptor saber exactamente cuántos bytes esperar.
        
        Args:
            message: Mensaje en texto plano a cifrar y enviar
        """
        # Verificación de seguridad: ¿hay sesión establecida?
        if not self.session_key:
            print("[CLIENTE]:Clave de sesión no establecida, no se puede enviar mensaje cifrado")
            return
        
        # PASO 1: Cifrar mensaje con AES
        enc_msg_b64 = aes_encrypt(self.session_key, message)
        
        # PASO 2: Convertir base64 a bytes para transmisión por socket
        enc_msg_bytes = enc_msg_b64.encode('utf-8')
        
        # PASO 3: Enviar según protocolo TLV
        # '>I' = unsigned int de 4 bytes en formato big-endian
        self.socket.sendall(struct.pack('>I', len(enc_msg_bytes)))
        self.socket.sendall(enc_msg_bytes)

    def start(self):
        """
        Método principal que ejecuta todo el flujo del cliente
        
        FASES DEL PROTOCOLO:
        ====================
        1. Conexión TCP al servidor
        2. Envío de nombre de usuario
        3. Autenticación con código OTP
        4. Recepción de clave pública RSA del servidor
        5. Generación de clave AES para la sesión
        6. Cifrado de clave AES con RSA y envío al servidor
        7. Confirmación de sesión establecida
        8. Inicio del chat con mensajes cifrados
        """
        try:
            # FASE 1: Establecer conexión TCP
            print(f"[CLIENTE]:Conectando a {self.server_ip}:{self.server_port}...")
            self.socket.connect((self.server_ip, self.server_port))
            print("[CLIENTE]:✅ Conexión TCP establecida")
            
            # FASE 2: Autenticación de usuario
            self.username = input("Ingrese su nombre de usuario: ").strip()
            self.socket.sendall(self.username.encode('utf-8'))
            print(f"[CLIENTE]:📤 Nombre de usuario enviado: {self.username}")

            # FASE 3: Autenticación OTP
            prompt = self.socket.recv(1024).decode('utf-8')
            if not prompt.startswith("OTP?"):
                print(f"[CLIENTE]:❌ Respuesta inesperada del servidor: {prompt}")
                return
            
            # Generar código OTP actual
            otp_code = self.totp.now()
            print(f"[CLIENTE]:🔐 Generando código OTP: {otp_code}")
            self.socket.sendall(str(otp_code).encode('utf-8'))

            # FASE 4: Recibir clave pública RSA del servidor
            # Protocolo: primero 4 bytes con tamaño, luego la clave
            size_raw = recv_exact(self.socket, 4)
            size = struct.unpack('>I', size_raw)[0]  # Deserializar tamaño
            pub_key = recv_exact(self.socket, size)   # Recibir clave completa
            print(f"[CLIENTE]:🔑 Clave pública RSA recibida ({len(pub_key)} bytes)")

            # FASE 5: Generar clave AES para esta sesión
            session_key = generate_aes_key(16)  # AES-128 (16 bytes)
            print(f"[CLIENTE]:🎲 Clave AES generada: {session_key.hex()}")
            
            # FASE 6: Cifrar clave AES con RSA y enviarla
            enc = rsa_encrypt(pub_key, session_key)
            print(f"[CLIENTE]:🔒 Clave AES cifrada con RSA ({len(enc)} bytes)")
            
            # Enviar clave cifrada usando protocolo TLV
            self.socket.sendall(struct.pack('>I', len(enc)))
            self.socket.sendall(enc)

            # FASE 7: Esperar confirmación del servidor
            resp = self.socket.recv(1024)
            if not resp:
                print("[CLIENTE]:❌ Sin respuesta del servidor")
                return
                
            if resp == b'SESSION_OK':
                self.session_key = session_key
                print("[CLIENTE]:✅ Handshake criptográfico exitoso")
                print(f"[CLIENTE]:🔐 Sesión AES establecida: {session_key.hex()}")
            else:
                print(f"[CLIENTE]:❌ Error estableciendo sesión: {resp}")
                return

            # FASE 8: Iniciar chat cifrado
            print("\n" + "="*50)
            print("💬 CHAT SEGURO INICIADO")
            print("Comandos disponibles:")
            print("  • Mensaje público: Hola a todos")
            print("  • Mensaje privado: @usuario mensaje")
            print("  • Salir: /exit")
            print("="*50)

            # Iniciar hilo para escuchar mensajes del servidor
            listener = threading.Thread(target=self.listen, daemon=True)
            listener.start()
            
            # Loop principal para enviar mensajes
            try:
                while not self.stop_event.is_set():
                    message = input("")  # Esperar input del usuario
                    if not message:
                        continue  # Ignorar mensajes vacíos
                        
                    if message.lower() == "/exit":
                        print("[CLIENTE]:👋 Desconectando...")
                        self.stop_event.set()
                        break
                        
                    try:
                        self.send_encrypted(message)
                    except Exception as e:
                        print(f"[CLIENTE]:❌ Error enviando mensaje: {e}")
                        break
                        
            except KeyboardInterrupt:
                print("\n[CLIENTE]:👋 Cliente detenido por el usuario")
                
        except ConnectionRefusedError:
            print(f"[CLIENTE]:❌ No se pudo conectar a {self.server_ip}:{self.server_port}")
            print("Verifica que el servidor esté ejecutándose")
        except Exception as e:
            print(f"[CLIENTE]:❌ Error inesperado: {e}")
        finally:
            # Limpieza: cerrar socket y terminar hilos
            try:
                self.socket.close()
            except:
                pass
            print("[CLIENTE]:🔌 Conexión cerrada")

    def listen(self):
        """
        Hilo separado para escuchar mensajes del servidor continuamente
        
        PROTOCOLO DE RECEPCIÓN:
        =======================
        1. Lee 4 bytes (tamaño del mensaje cifrado)
        2. Lee exactamente ese número de bytes (mensaje cifrado)
        3. Descifra el mensaje con AES
        4. Muestra el mensaje en pantalla
        5. Repite hasta que se cierre la conexión
        """
        try:
            while not self.stop_event.is_set():
                # PASO 1: Leer tamaño del mensaje
                size_raw = recv_exact(self.socket, 4)
                msg_size = struct.unpack('>I', size_raw)[0]

                # PASO 2: Leer mensaje cifrado completo
                enc_msg_bytes = recv_exact(self.socket, msg_size)
                
                # PASO 3: Descifrar mensaje
                enc_msg_str = enc_msg_bytes.decode('utf-8')  # bytes → string
                plain = aes_decrypt(self.session_key, enc_msg_str)
                
                # PASO 4: Mostrar mensaje en pantalla
                # \r mueve cursor al inicio, ' '*50 limpia línea anterior
                print(f"\r{' '*50}\r{plain}")
                
                # PASO 5: Restaurar prompt para input si seguimos activos
                if not self.stop_event.is_set():
                    print("-> ", end='', flush=True)
                    
        except Exception as e:
            # Error en recepción (conexión perdida, servidor caído, etc.)
            print(f"\n[CLIENTE]:❌ Error recibiendo mensaje: {e}")
            self.stop_event.set()  # Señalar a otros hilos que terminen

# Punto de entrada del programa
if __name__ == "__main__":
    # Crear y ejecutar cliente
    client = ChatClient()
    client.start()
