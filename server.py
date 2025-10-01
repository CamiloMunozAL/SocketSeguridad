#Servidor Chat basico
from common import SERVER_IP, SERVER_PORT
from crypto_utils import generate_rsa_keys, rsa_decrypt, aes_decrypt, aes_encrypt

import socket
import threading
import pyotp
import struct

#Clave compartida para OTP (TIME-BASED ONE-TIME PASSWORD)
SECRET = "JBSWY3DPEHPK3PXP"

def recv_exact(conn,n):
  """
  Lectura exactamente n bytes desde la conexión.
  
  Args:
      conn: Socket de conexión
      n: Número exacto de bytes a leer
      
  Returns:
      bytes: Exactamente n bytes leídos
      
  Raises:
      ConnectionError: Si la conexión se cierra antes de leer n bytes
  """
  buf=b""
  while len(buf)<n:
    chunk=conn.recv(n-len(buf))
    if not chunk:
      raise ConnectionError("Conexión cerrada prematuramente")
    buf+=chunk
  return buf

#Clase principal del servidor
class ChatServer:
  def __init__(self, ip=SERVER_IP, port=SERVER_PORT):
    """
    Inicializa el servidor de chat seguro
    
    COMPONENTES PRINCIPALES:
    ========================
    - Socket servidor para aceptar conexiones
    - Diccionarios thread-safe para clientes y sesiones
    - Generador TOTP para autenticación
    - Par de claves RSA para handshake criptográfico
    """
    self.ip=ip
    self.port=port
    self.server_socket=socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    #Diccionarios para gestionar clientes y sesiones
    self.clients={} #Username->conn
    self.sessions={} #Username->session_key (AES)
    self.lock=threading.Lock() #Para evitar condiciones de carrera

    #Configuracion OTP
    self.totp = pyotp.TOTP(SECRET)

    #Generacion par RSA de claves pública/privada al iniciar
    self.private_key, self.public_key = generate_rsa_keys()
    print(f"[SERVIDOR]:Clave pública RSA generada ({len(self.public_key)} bytes)")

  def start(self):
    """
    Inicia el servidor y acepta conexiones entrantes
    """
    self.server_socket.bind((self.ip, self.port))
    self.server_socket.listen(5)
    print(f"[SERVIDOR]:Servidor escuchando en {self.ip}:{self.port}")
    try:
      while True:
        conn, addr = self.server_socket.accept()
        print(f"[SERVIDOR]:Conexión entrante desde {addr}")
        handler=ClientHandler(self,conn,addr)
        thread=threading.Thread(target=handler.run,daemon=True)
        thread.start()
    except KeyboardInterrupt:
      print("\n[SERVIDOR]:Servidor detenido por el usuario")
    finally:
      self.server_socket.close()

  def register(self, username, conn):
    """
    Registra un nuevo cliente en el servidor
    
    Args:
        username: Nombre de usuario único
        conn: Socket de conexión del cliente
        
    Returns:
        bool: True si se registró exitosamente, False si el username ya existe
    """
    with self.lock:
      if username in self.clients:
        return False
      self.clients[username]=conn
      return True
    
  def unregister(self, username):
    """
    Desregistra un cliente del servidor
    
    Args:
        username: Nombre del usuario a desregistrar
    """
    with self.lock:
      self.clients.pop(username,None)
      self.sessions.pop(username,None)

  def broadcast(self, message, exclude_conn=None):
    """
    Envía mensaje cifrado AES a todos los clientes conectados
    
    Args:
        message: Mensaje a enviar (string)
        exclude_conn: Conexión a excluir (típicamente el remitente)
    """
    with self.lock:
      for username, conn in list(self.clients.items()):
        if conn is exclude_conn:
          continue
        
        aes_key=self.sessions.get(username)
        if not aes_key:
          continue
        try:
          self.send_encrypted(conn, aes_key, message)
        except Exception as e:
          try:
            conn.close()
          except:
            pass
          self.clients.pop(username,None)
          self.sessions.pop(username,None)
          print(f"[SERVIDOR]:Error enviando a {username}, desconectado. Error: {e}")

  def send_private(self,target,message):
    """
    Envía mensaje privado cifrado a un usuario específico
    
    Args:
        target: Username del destinatario
        message: Mensaje a enviar
        
    Returns:
        bool: True si se envió exitosamente, False si el usuario no existe
    """
    with self.lock:
      conn=self.clients.get(target)
      aes_key=self.sessions.get(target)
      if conn and aes_key:
        try:
          self.send_encrypted(conn, aes_key, message)
          return True
        except Exception as e:
          try:
            conn.close()
          except:
            pass
          self.clients.pop(target,None)
          self.sessions.pop(target,None)
          print(f"[SERVIDOR]:Error enviando a {target}, desconectado. Error: {e}")
      return False
    
  def send_encrypted(self, conn, aes_key, message:str):
    """
    Cifra mensaje con AES y lo envía de forma segura
    
    PROTOCOLO DE ENVÍO:
    ===================
    1. Cifra mensaje con AES (retorna base64)
    2. Convierte base64 a bytes para transmisión
    3. Envía longitud (4 bytes) + datos cifrados
    
    Args:
        conn: Socket de conexión
        aes_key: Clave AES para cifrar
        message: Mensaje en texto plano
    """
    try:
      enc_msg_b64=aes_encrypt(aes_key, message)
      enc_msg_bytes=enc_msg_b64.encode('utf-8')
      #Enviar longitud + datos
      conn.sendall(struct.pack('>I',len(enc_msg_bytes)))
      conn.sendall(enc_msg_bytes)
    except Exception as e:
      print(f"[SERVIDOR]:Error enviando mensaje cifrado: {e}")
      raise


#Clase para manejar cada cliente
class ClientHandler:
  def __init__(self, server:ChatServer, conn, addr):
    """
    Manejador individual para cada cliente conectado
    
    RESPONSABILIDADES:
    ==================
    - Autenticación OTP
    - Handshake criptográfico RSA/AES
    - Procesamiento de mensajes cifrados
    - Manejo de comandos de chat
    """
    self.server=server
    self.conn=conn
    self.addr=addr
    self.username=None
    self.session_key=None

  def run(self):
    """
    Flujo principal de manejo del cliente
    
    PROTOCOLO COMPLETO:
    ===================
    1. Recibir username
    2. Verificar código OTP
    3. Registrar usuario
    4. Handshake RSA (enviar clave pública)
    5. Recibir clave AES cifrada
    6. Descifrar clave AES con RSA
    7. Establecer sesión cifrada
    8. Loop de mensajes cifrados
    """
    try:
      #1. Pedir y verificar el nombre de usuario
      data = self.conn.recv(1024)  # ✅ CORRECCIÓN: Definir 'data' aquí
      if not data:
        return
      username = data.decode('utf-8').strip()
      if not username:
        return
      
      #2. Pedir y verificar el código TOTP
      self.conn.sendall(b'OTP?')
      data = self.conn.recv(1024)  # ✅ CORRECCIÓN: Usar 'data' consistentemente
      if not data:
        return
      otp_code = data.decode('utf-8').strip()

      if not self.server.totp.verify(otp_code):
        print(f"[SERVIDOR]:OTP inválido para {username}: {otp_code}")
        self.conn.sendall(b'OTP_INVALID')
        self.conn.close()
        return
      
      #3. Registrar usuario
      if not self.server.register(username,self.conn):
        self.conn.sendall(f"[SERVIDOR]:El nombre de usuario '{username}' ya está en uso. Conexión cerrada.\n".encode('utf-8'))
        self.conn.close()
        return
      
      self.username=username
      print(f"[SERVIDOR]:Usuario '{self.username}' conectado(OTP OK) registrado desde {self.addr}")
      
      #4. RSA handshake: enviar clave pública al cliente
      pub=self.server.public_key
      self.conn.sendall(struct.pack('>I',len(pub)))
      self.conn.sendall(pub)

      #5. Recibir clave de sesión cifrada con RSA
      size_raw=recv_exact(self.conn,4)
      size=struct.unpack('>I',size_raw)[0]
      enc_session_key=recv_exact(self.conn,size)

      #6. Descifrar clave de sesión con RSA
      try:
        session_key = rsa_decrypt(self.server.private_key, enc_session_key)
        print(f"[SERVIDOR]:Clave AES descifrada para {username}: {session_key.hex()}")
      except Exception as e:
        print(f"[SERVIDOR]:Error al descifrar la clave de sesión: {e}")
        self.conn.sendall(b'SESSION_FAIL')
        self.server.unregister(username)
        self.conn.close()
        return
      
      if len(session_key) != 16:
        print(f"[SERVIDOR]:Clave de sesión inválida (tamaño incorrecto) {len(session_key)}")
        self.conn.sendall(b'SESSION_FAIL')
        self.server.unregister(username)
        self.conn.close()
        return

      #7. Guardar clave de sesión asociada al usuario
      with self.server.lock:
        self.server.sessions[username] = session_key

      self.session_key=session_key
      #Confirmar al cliente que todo está OK
      self.conn.sendall(b'SESSION_OK')
      print(f"[SERVIDOR]:Handshake RSA/AES completado con '{self.username}'. Clave de sesión establecida.")

      #8. Mensaje de bienvenida cifrado
      welcome_msg=f"[SERVIDOR]:Bienvenido al chat, {self.username}!"
      self._send_encrypted(welcome_msg)
      self.server.broadcast(f"[SERVIDOR]:{self.username} se ha unido al chat.", exclude_conn=self.conn)

      #9. Loop principal de recepción de mensajes cifrados
      while True:
        #Recepción de mensaje cifrado (longitud + datos)
        size_raw=self.conn.recv(4)
        if not size_raw:
          break
        size=struct.unpack('>I',size_raw)[0]
        enc_msg=recv_exact(self.conn,size)

        #Descifrado del mensaje con AES
        try:
          enc_msg_str=enc_msg.decode('utf-8')
          message=aes_decrypt(self.session_key,enc_msg_str)
          print(f"[SERVIDOR]:Mensaje de '{self.username}': '{message}'")
          
          #Procesar comandos de chat
          if message.startswith('@'):
            # Mensaje privado: @usuario mensaje
            parts=message[1:].split(' ',1)
            if len(parts)==2:
              target,text=parts
              ok=self.server.send_private(target,f"[PRIVADO] de {self.username}: {text}")
              if not ok:
                self._send_encrypted(f"[SERVIDOR]:El usuario '{target}' no está conectado.")
            else:
              self._send_encrypted("[SERVIDOR]:Formato de mensaje privado incorrecto. Use @usuario mensaje")
          else:
            # Mensaje público
            self.server.broadcast(f"{self.username}: {message}", exclude_conn=self.conn)
            
        except Exception as e:
          print(f"[SERVIDOR]:Error descifrando mensaje de {self.username}: {e}")
          self._send_encrypted("[SERVIDOR]:Error procesando mensaje")
        
    except Exception as e:
      print(f"[SERVIDOR]:Error en el handler (manejando cliente) {self.addr}: {e}")
      import traceback
      traceback.print_exc()  # Para debug más detallado
    finally:
      if self.username:
        self.server.unregister(self.username)
        self.server.broadcast(f"[SERVIDOR]:{self.username} ha salido del chat.", exclude_conn=self.conn)
        print(f"[SERVIDOR]:Usuario '{self.username}' desconectado")
      try:
        self.conn.close()
      except:
        pass

  def _send_encrypted(self, message:str):
    """
    Envía mensaje cifrado a este cliente específico
    
    Args:
        message: Mensaje a enviar (se cifra automáticamente)
    """
    try:
      self.server.send_encrypted(self.conn, self.session_key, message)
    except Exception as e:
      print(f"[SERVIDOR]:Error enviando mensaje cifrado a {self.username}: {e}")

if __name__=="__main__":
  server=ChatServer()
  server.start()