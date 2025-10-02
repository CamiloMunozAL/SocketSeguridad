"""
SERVIDOR DE CHAT SEGURO 
====================================
PROTOCOLO DE CONEXIÓN:
1. Cliente se conecta → Servidor asigna hilo
2. Cliente envía username → Servidor verifica disponibilidad
3. Servidor pide OTP → Cliente envía código TOTP
4. Servidor envía clave pública RSA → Cliente la recibe
5. Cliente envía clave AES cifrada → Servidor la descifra
6. ¡Chat seguro establecido!
"""

from common import SERVER_IP, SERVER_PORT
from crypto_utils import generate_rsa_keys, rsa_decrypt, aes_decrypt, aes_encrypt

import socket      # 🌐 Comunicación de red
import threading   # 🧵 Múltiples hilos simultáneos
import pyotp      # 🔐 Generación/verificación OTP
import struct     # 📦 Empaquetado binario de datos

# Clave compartida para OTP
SECRET = "JBSWY3DPEHPK3PXP"

def recv_exact(conn, n):
    """    
    Recibe exactamente n bytes de una conexión.
    Args:
        conn: Socket de conexión
        n: Número EXACTO de bytes a recibir
        
    Returns:
        bytes: Exactamente n bytes o nada
        
    Raises:
        ConnectionError: Si conexión se cierra prematuramente
    """
    buf = b""  # Buffer acumulador
    
    # Recibir hasta completar n bytes
    while len(buf) < n:
        # Recibir los bytes faltantes
        chunk = conn.recv(n - len(buf))
        
        # Si no hay datos = conexión cerrada
        if not chunk:
            raise ConnectionError("Conexión cerrada prematuramente")
        
        # Acumular en buffer
        buf += chunk
    
    return buf  # Garantizado: len(buf) == n

class ChatServer:
    """
    🖥️ SERVIDOR PRINCIPAL DE CHAT SEGURO
    ====================================
    
    RESPONSABILIDADES:
    -----------------
    1. Gestionar socket servidor TCP
    2. Generar y mantener claves RSA
    3. Administrar lista de clientes conectados
    4. Mantener sesiones AES de cada usuario
    5. Distribuir mensajes cifrados (broadcast)
    6. Enviar mensajes privados cifrados
    7. Sincronizar acceso multi-hilo
    """
    
    def __init__(self, ip=SERVER_IP, port=SERVER_PORT):
        """
        CONSTRUCTOR DEL SERVIDOR
        ===========================
        
        INICIALIZACIÓN:
        --------------
        1. Crear socket TCP
        2. Configurar reutilización de puerto
        3. Inicializar estructuras thread-safe
        4. Generar par de claves RSA
        5. Configurar verificador OTP
        """
        self.ip = ip
        self.port = port
        
        # 🌐 Crear socket TCP/IPv4
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        
        # 🔄 Permitir reutilizar puerto inmediatamente
        # Sin esto: "Address already in use" al reiniciar servidor
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        # 📊 Estructuras de datos thread-safe
        self.clients = {}   # username → conexión
        self.sessions = {}  # username → clave_AES
        self.lock = threading.Lock()  # Mutex para sincronización

        # 🔐 Configurar autenticación OTP
        self.totp = pyotp.TOTP(SECRET)

        # 🔑 Generar par de claves RSA al arrancar
        self.private_key, self.public_key = generate_rsa_keys()
        print(f"[SERVIDOR]:🔑 Clave pública RSA generada ({len(self.public_key)} bytes)")

    def start(self):
        """
        🚀 ARRANCA EL SERVIDOR
        ======================
        
        FLUJO:
        ------
        1. Enlazar socket a IP:puerto
        2. Escuchar conexiones entrantes (cola de 5)
        3. Por cada conexión nueva:
           - Crear hilo ClientHandler
           - Dejar que maneje al cliente independientemente
        4. Repetir hasta Ctrl+C
        """
        # 🔗 Enlazar socket a dirección específica
        self.server_socket.bind((self.ip, self.port))
        
        # 👂 Escuchar conexiones (cola máxima de 5)
        self.server_socket.listen(5)
        print(f"[SERVIDOR]:🌐 Servidor escuchando en {self.ip}:{self.port}")
        
        try:
            # ♾️ Loop infinito de aceptación
            while True:
                # 🤝 Aceptar nueva conexión (BLOQUEA hasta que llegue)
                conn, addr = self.server_socket.accept()
                print(f"[SERVIDOR]:📞 Conexión entrante desde {addr}")
                
                # 🧵 Crear hilo para manejar este cliente
                handler = ClientHandler(self, conn, addr)
                thread = threading.Thread(target=handler.run, daemon=True)
                thread.start()
                
        except KeyboardInterrupt:
            print("\n[SERVIDOR]:⛔ Servidor detenido por el usuario")
        finally:
            self.server_socket.close()

    def register(self, username, conn):
        """
        REGISTRA NUEVO CLIENTE       
        
        Args:
            username: Nombre de usuario único deseado
            conn: Socket de conexión del cliente
            
        Returns:
            bool: True si se registró exitosamente, False si ya existe
        """
        with self.lock:  # 🔒 Sección crítica thread-safe
            # Verificar si ya existe
            if username in self.clients:
                return False  # Username ocupado
            
            # Registrar cliente
            self.clients[username] = conn
            return True  # Registro exitoso

    def unregister(self, username):
        """
        DESREGISTRA CLIENTE AL DESCONECTARSE
        =====================================
        
        LIMPIEZA COMPLETA:
        -----------------
        1. Remover de lista de clientes activos
        2. Eliminar su sesión AES
        3. Thread-safe para evitar inconsistencias
        
        Args:
            username: Usuario a desregistrar
        """
        with self.lock:  # 🔒 Operación atómica
            self.clients.pop(username, None)   # Remover cliente
            self.sessions.pop(username, None)  # Limpiar sesión

    def broadcast(self, message, exclude_conn=None):
        """
        ENVÍA MENSAJE A TODOS LOS CLIENTES
        ====================================
        
        PROCESO:
        -------
        1. Obtener lista de todos los clientes conectados
        2. Para cada cliente (excepto el remitente):
           - Obtener su clave AES de sesión
           - Cifrar mensaje con su clave
           - Enviar mensaje cifrado
        3. Si falla envío = desconectar cliente automáticamente
        
        Args:
            message: Mensaje a enviar a todos
            exclude_conn: Conexión a excluir (típicamente el remitente)
        """
        with self.lock:  # 🔒 Snapshot thread-safe
            # Crear copia de la lista para iteración segura
            clients_snapshot = list(self.clients.items())
        
        # Enviar a cada cliente (fuera del lock para mejor rendimiento)
        for username, conn in clients_snapshot:
            # Saltar el remitente
            if conn is exclude_conn:
                continue
            
            # Obtener clave AES del usuario
            aes_key = self.sessions.get(username)
            if not aes_key:
                continue  # Sin sesión = saltar
            
            try:
                # 🔐 Enviar mensaje cifrado
                self.send_encrypted(conn, aes_key, message)
            except Exception as e:
                # Cliente desconectado = limpiar automáticamente
                try:
                    conn.close()
                except:
                    pass
                
                # Remover de listas
                with self.lock:
                    self.clients.pop(username, None)
                    self.sessions.pop(username, None)
                
                print(f"[SERVIDOR]:❌ Error enviando a {username}, desconectado. Error: {e}")

    def send_private(self, target, message):
        """
        ENVÍA MENSAJE PRIVADO A USUARIO ESPECÍFICO
        =============================================
        
        FLUJO:
        ------
        1. Buscar conexión del usuario destino
        2. Obtener su clave AES de sesión
        3. Cifrar y enviar mensaje privado
        4. Retornar éxito/fallo para feedback
        
        Args:
            target: Username del destinatario
            message: Mensaje privado a enviar
            
        Returns:
            bool: True si se envió exitosamente, False si no existe
        """
        with self.lock:  # 🔒 Acceso thread-safe
            conn = self.clients.get(target)
            aes_key = self.sessions.get(target)
        
        # Verificar que existe y tiene sesión activa
        if conn and aes_key:
            try:
                # 🔐 Enviar mensaje cifrado
                self.send_encrypted(conn, aes_key, message)
                return True  # Envío exitoso
            except Exception as e:
                # Cliente desconectado = limpiar
                try:
                    conn.close()
                except:
                    pass
                
                with self.lock:
                    self.clients.pop(target, None)
                    self.sessions.pop(target, None)
                
                print(f"[SERVIDOR]:❌ Error enviando a {target}, desconectado. Error: {e}")
        
        return False  # Usuario no encontrado

    def send_encrypted(self, conn, aes_key, message: str):
        """
        ENVÍA MENSAJE CIFRADO CON AES
        ===============================
        
        PROTOCOLO DE ENVÍO:
        ------------------
        [4 bytes: tamaño][N bytes: mensaje_cifrado_base64]
        
        Args:
            conn: Socket de conexión
            aes_key: Clave AES para cifrar
            message: Mensaje en texto plano
            
        Raises:
            Exception: Si falla el envío (cliente desconectado)
        """
        try:
            # 🔐 Cifrar mensaje con AES (retorna base64)
            enc_msg_b64 = aes_encrypt(aes_key, message)
            
            # 📝 Convertir base64 a bytes para socket
            enc_msg_bytes = enc_msg_b64.encode('utf-8')
            
            # 📦 Enviar longitud + datos
            # '>I' = unsigned int big-endian (4 bytes)
            conn.sendall(struct.pack('>I', len(enc_msg_bytes)))
            conn.sendall(enc_msg_bytes)
            
        except Exception as e:
            print(f"[SERVIDOR]:❌ Error enviando mensaje cifrado: {e}")
            raise  # Re-lanzar para manejo en nivel superior

class ClientHandler:
    """
    🧵 MANEJADOR INDIVIDUAL DE CADA CLIENTE
    =====================================
    
    CICLO DE VIDA:
    -------------
    1. Autenticación (username + OTP)
    2. Handshake criptográfico (RSA + AES)
    3. Loop de mensajes cifrados
    4. Limpieza al desconectarse
    """
    
    def __init__(self, server: ChatServer, conn, addr):
        """
        CONSTRUCTOR DEL MANEJADOR
        ============================
        
        Args:
            server: Referencia al servidor principal
            conn: Socket de conexión del cliente
            addr: Dirección IP:puerto del cliente
        """
        self.server = server      # Referencia al servidor
        self.conn = conn          # Socket del cliente
        self.addr = addr          # Dirección del cliente
        self.username = None      # Se establece tras autenticación
        self.session_key = None   # Se establece tras handshake

    def run(self):
        """
        FLUJO PRINCIPAL DEL MANEJADOR
        ===============================
        
        PROTOCOLO COMPLETO PASO A PASO:
        ------------------------------
        
        FASE 1: AUTENTICACIÓN
        1. Cliente → username
        2. Servidor → "OTP?"
        3. Cliente → código_otp
        4. Servidor → verificar OTP
        
        FASE 2: HANDSHAKE CRIPTOGRÁFICO
        5. Servidor → clave_pública_RSA
        6. Cliente → clave_AES_cifrada_con_RSA
        7. Servidor → descifrar clave_AES
        8. Servidor → "SESSION_OK"
        
        FASE 3: CHAT CIFRADO
        9. Loop infinito de mensajes AES
        10. Procesar comandos (@usuario, broadcast)
        """
        try:
            # =====================================
            # 📋 FASE 1: AUTENTICACIÓN DE USUARIO
            # =====================================
            
            # 🏷️ Paso 1: Recibir nombre de usuario
            data = self.conn.recv(1024)
            if not data:
                return  # Cliente desconectado antes de enviar username
            
            username = data.decode('utf-8').strip()
            if not username:
                return  # Username vacío
            
            # 🔐 Paso 2: Solicitar código OTP
            self.conn.sendall(b'OTP?')
            
            # 📱 Paso 3: Recibir código OTP del cliente
            data = self.conn.recv(1024)
            if not data:
                return  # Cliente desconectado
            
            otp_code = data.decode('utf-8').strip()

            # ✅ Paso 4: Verificar código OTP
            if not self.server.totp.verify(otp_code):
                print(f"[SERVIDOR]:❌ OTP inválido para {username}: {otp_code}")
                self.conn.sendall(b'OTP_INVALID')
                self.conn.close()
                return

            # 📋 Paso 5: Registrar usuario (verificar que no existe)
            if not self.server.register(username, self.conn):
                error_msg = f"[SERVIDOR]:❌ Username '{username}' ya está en uso."
                self.conn.sendall(error_msg.encode('utf-8'))
                self.conn.close()
                return

            self.username = username
            print(f"[SERVIDOR]:✅ Usuario '{username}' autenticado desde {self.addr}")

            # ==========================================
            # 🔐 FASE 2: HANDSHAKE CRIPTOGRÁFICO RSA/AES
            # ==========================================

            # 🔑 Paso 6: Enviar clave pública RSA al cliente
            pub = self.server.public_key
            # Protocolo: [4 bytes tamaño][N bytes clave_pública]
            self.conn.sendall(struct.pack('>I', len(pub)))
            self.conn.sendall(pub)

            # 📦 Paso 7: Recibir clave AES cifrada con RSA
            size_raw = recv_exact(self.conn, 4)
            size = struct.unpack('>I', size_raw)[0]
            enc_session_key = recv_exact(self.conn, size)

            # 🔓 Paso 8: Descifrar clave AES con nuestra clave privada RSA
            try:
                session_key = rsa_decrypt(self.server.private_key, enc_session_key)
                print(f"[SERVIDOR]:🔐 Clave AES descifrada para {username}: {session_key.hex()}")
            except Exception as e:
                print(f"[SERVIDOR]:❌ Error descifrando clave de sesión: {e}")
                self.conn.sendall(b'SESSION_FAIL')
                self.server.unregister(username)
                self.conn.close()
                return

            # ✅ Paso 9: Validar tamaño de clave AES
            if len(session_key) != 16:  # Esperamos AES-128
                print(f"[SERVIDOR]:❌ Clave AES inválida (tamaño {len(session_key)})")
                self.conn.sendall(b'SESSION_FAIL')
                self.server.unregister(username)
                self.conn.close()
                return

            # 💾 Paso 10: Guardar clave de sesión
            with self.server.lock:
                self.server.sessions[username] = session_key

            self.session_key = session_key

            # 🎉 Paso 11: Confirmar al cliente que todo está OK
            self.conn.sendall(b'SESSION_OK')
            print(f"[SERVIDOR]:🎉 Handshake completado con '{username}'")

            # 🎊 Paso 12: Mensajes de bienvenida
            welcome_msg = f"[SERVIDOR]:🎉 ¡Bienvenido al chat seguro, {username}!"
            self._send_encrypted(welcome_msg)
            
            join_msg = f"[SERVIDOR]:👋 {username} se ha unido al chat."
            self.server.broadcast(join_msg, exclude_conn=self.conn)

            # ===================================
            # 💬 FASE 3: LOOP DE CHAT CIFRADO
            # ===================================

            while True:
                # 📥 Recibir mensaje cifrado del cliente
                # Protocolo: [4 bytes tamaño][N bytes mensaje_cifrado]
                size_raw = self.conn.recv(4)
                if not size_raw:
                    break  # Cliente desconectado

                size = struct.unpack('>I', size_raw)[0]
                enc_msg = recv_exact(self.conn, size)

                # 🔓 Descifrar mensaje con AES
                try:
                    enc_msg_str = enc_msg.decode('utf-8')
                    message = aes_decrypt(self.session_key, enc_msg_str)
                    print(f"[SERVIDOR]:💬 {username}: '{message}'")

                    # 🎯 Procesar comandos de chat
                    if message.startswith('@'):
                        # 💬 Mensaje privado: @usuario mensaje
                        parts = message[1:].split(' ', 1)
                        if len(parts) == 2:
                            target, text = parts
                            ok = self.server.send_private(target, f"[PRIVADO] de {username}: {text}")
                            if not ok:
                                self._send_encrypted(f"[SERVIDOR]:❌ Usuario '{target}' no encontrado.")
                        else:
                            self._send_encrypted("[SERVIDOR]:❌ Formato: @usuario mensaje")
                    else:
                        # 📢 Mensaje público (broadcast)
                        self.server.broadcast(f"{username}: {message}", exclude_conn=self.conn)

                except Exception as e:
                    print(f"[SERVIDOR]:❌ Error descifrando mensaje de {username}: {e}")
                    self._send_encrypted("[SERVIDOR]:❌ Error procesando mensaje")

        except Exception as e:
            print(f"[SERVIDOR]:💥 Error en manejador {self.addr}: {e}")
            import traceback
            traceback.print_exc()  # Stack trace para debugging

        finally:
            # 🧹 LIMPIEZA AL DESCONECTARSE
            if self.username:
                self.server.unregister(self.username)
                leave_msg = f"[SERVIDOR]:👋 {self.username} ha salido del chat."
                self.server.broadcast(leave_msg, exclude_conn=self.conn)
                print(f"[SERVIDOR]:👋 Usuario '{self.username}' desconectado")

            try:
                self.conn.close()
            except:
                pass

    def _send_encrypted(self, message: str):
        """
        
        Wrapper conveniente para enviar mensajes a este cliente específico.
        
        Args:
            message: Mensaje a cifrar y enviar
        """
        try:
            self.server.send_encrypted(self.conn, self.session_key, message)
        except Exception as e:
            print(f"[SERVIDOR]:❌ Error enviando a {self.username}: {e}")

if __name__ == "__main__":
    # 🚀 Punto de entrada del programa
    server = ChatServer()
    server.start()