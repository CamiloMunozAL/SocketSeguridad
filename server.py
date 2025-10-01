#Servidor Chat basico
from common import SERVER_IP, SERVER_PORT
from crypto_utilsv2 import generate_rsa_keys, rsa_decrypt

import socket
import threading
import pyotp
import struct

#Clave compartida para OTP
SECRET = "JBSWY3DPEHPK3PXP"

def recv_exact(conn,n):
  buf=b""
  while len(buf)<n:
    chunk=conn.recv(n-len(buf))
    if not chunk:
      raise ConnectionError("Conexión cerrada prematuramente")
    buf+=chunk
  return buf


class ChatServer:
  def __init__(self, ip=SERVER_IP, port=SERVER_PORT):
    self.ip=ip
    self.port=port
    self.server_socket=socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    self.clients={} #Username->conn
    self.sessions={} #Username->session_key
    self.lock=threading.Lock() #Para evitar condiciones de carrera
    self.totp = pyotp.TOTP(SECRET)

    #Generacion par RSA
    self.private_key, self.public_key = generate_rsa_keys()
    print(f"[SERVIDOR]:Clave pública RSA generada ({len(self.public_key)} bytes)")

  def start(self):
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
    with self.lock:
      if username in self.clients:
        return False
      self.clients[username]=conn
      return True
    
  def unregister(self, username):
    with self.lock:
      self.clients.pop(username,None)
      self.sessions.pop(username,None)

  def broadcast(self, message, exclude_conn=None):
    with self.lock:
      for username, conn in list(self.clients.items()):
        if conn is exclude_conn:
          continue
        try:
          conn.sendall(message.encode('utf-8'))
        except Exception as e:
          try:
            conn.close()
          except:
            pass
          self.clients.pop(username,None)
          self.sessions.pop(username,None)
          print(f"[SERVIDOR]:Error enviando a {username}, desconectado. Error: {e}")
          self.broadcast(f"[SERVIDOR]:{username} ha sido desconectado por error.\n")

  def send_private(self,target,message):
    with self.lock:
      conn=self.clients.get(target)
      if conn:
        try:
          conn.sendall(message.encode('utf-8'))
          return True
        except Exception as e:
          try:
            conn.close()
          except:
            pass
          self.clients.pop(target,None)
          self.sessions.pop(target,None)
          print(f"[SERVIDOR]:Error enviando a {target}, desconectado. Error: {e}")
          self.broadcast(f"[SERVIDOR]:{target} ha sido desconectado por error.\n")
      return False
    
class ClientHandler:
  def __init__(self, server:ChatServer, conn, addr):
    self.server=server
    self.conn=conn
    self.addr=addr
    self.username=None

  def run(self):
    try:
      #1. Pedir y verificar el nombre de usuario
      raw=self.conn.recv(1024)
      if not raw:
        return
      username=raw.decode('utf-8').strip()
      if not username:
        return
      
      #2. Pedir y verificar el código TOTP
      self.conn.sendall(b'OTP?')
      raw=self.conn.recv(1024)
      if not raw:
        return
      otp_code=raw.decode('utf-8').strip()

      if not self.server.totp.verify(otp_code):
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

      #5. recibir clave de sesion cifrada con RSA
      size_raw=recv_exact(self.conn,4)
      size=struct.unpack('>I',size_raw)[0]
      enc_session_key=recv_exact(self.conn,size)

      #6. descifrar clave de sesion con RSA
      try:
        session_key = rsa_decrypt(self.server.private_key, enc_session_key)
      except Exception as e:
        print(f"[SERVIDOR]:Error al descifrar la clave de sesión: {e}")
        self.conn.sendall(b'SESSION_FAIL')
        self.server.unregister(username)
        self.conn.close()
        return
      
      if len(session_key) != 16:
        print(f"[SERVIDOR]:Clave de sesión inválida (tamaño incorrecto) {len(session_key)}")

      #Guardar clave de sesión asociada al usuario
      with self.server.lock:
        self.server.sessions[username] = session_key

      #Confirmar al cliente que todo está OK
      self.conn.sendall(b'SESSION_OK')
      #Fin handshake RSA/AES, ahora la clave de sesión AES está en self.server.sessions[username]

      #Mensaje de bienvenida
      self.conn.sendall(f"[SERVIDOR]:Bienvenido al chat, {self.username}!\n".encode('utf-8'))
      self.server.broadcast(f"[SERVIDOR]:{self.username} se ha unido al chat.\n", exclude_conn=self.conn)

      #7. Loop principal de recepción de mensajes
      while True:
        data=self.conn.recv(4096)
        if not data:
          break
        message=data.decode('utf-8').strip()

        #Mensajes privados: empeza con @usuario mensaje
        if message.startswith('@'):
          parts=message[1:].split(' ',1)
          if len(parts)<2:
            self.conn.sendall("[SERVIDOR]:Formato de mensaje privado inválido. Usa @usuario mensaje\n".encode('utf-8'))
            continue
          target, msg=parts[0], parts[1]
          ok=self.server.send_private(target,f"[PRIVADO] de {self.username}: {msg}\n")
          if not ok:
            self.conn.sendall(f"[SERVIDOR]:El usuario '{target}' no está conectado.\n".encode('utf-8'))
        else:
          #Difusión normal
          self.server.broadcast(f"{self.username}: {message}\n", exclude_conn=self.conn)
    except Exception as e:
      print(f"[SERVIDOR]:Error en el handler (manejando cliente) {self.addr}: {e}")
    finally:
      if self.username:
        self.server.unregister(self.username)
        self.server.broadcast(f"[SERVIDOR]:{self.username} ha salido del chat.\n", exclude_conn=self.conn)
        print(f"[SERVIDOR]:Usuario '{self.username}' desconectado")
      try:
        self.conn.close()
      except:
        pass

if __name__=="__main__":
  server=ChatServer()
  server.start()