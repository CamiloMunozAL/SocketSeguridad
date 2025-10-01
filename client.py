# Cliente de Chat básico

import socket
import threading
import pyotp
from common import SERVER_IP, SERVER_PORT

#Clave compartida para OTP
SECRET = "JBSWY3DPEHPK3PXP"

class ChatClient:
  def __init__(self, server_ip=SERVER_IP, server_port=SERVER_PORT):
    self.server_ip=server_ip
    self.server_port=server_port
    self.socket=socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    self.username=None
    self.stop_event=threading.Event()
    self.totp = pyotp.TOTP(SECRET)

  def start(self):
    self.socket.connect((self.server_ip, self.server_port))
    # 1. Enviar nombre de usuario
    self.username=input("Ingrese su nombre de usuario: ").strip()
    self.socket.sendall(self.username.encode('utf-8'))


    # 2. Solicitar y enviar OTP
    prompt = self.socket.recv(1024).decode('utf-8')
    if not prompt.startswith("OTP?"):
      print("[CLIENTE]:Respuesta inesperada del servidor",prompt)
      return
    otp_code = self.totp.now()
    print(f"[CLIENTE]:Generando OTP actual: {otp_code}")
    self.socket.sendall(str(otp_code).encode('utf-8'))

    # 3. si otp invalido servidor cierra conexion
    try:
      # Hilo para recibir mensajes
      listener=threading.Thread(target=self.listen, daemon=True)
      listener.start()
      while not self.stop_event.is_set():
        message=input("")
        if not message:
          continue
        if message.lower() == "/exit":
          self.stop_event.set()
          break
        try:
          self.socket.sendall(message.encode('utf-8'))
        except Exception as e:
          print(f"[CLIENTE]:Error enviando mensaje: {e}")
          break
    except KeyboardInterrupt:
      print("\n[CLIENTE]:Cliente detenido por el usuario")
    finally:
      self.socket.close()
      print("[CLIENTE]:Conexión cerrada")

  def listen(self):
    try:
      while not self.stop_event.is_set():
        data=self.socket.recv(4096)
        if not data:
          print("[CLIENTE]:Conexión cerrada por el servidor")
          self.stop_event.set()
          break
        print(data.decode('utf-8'))
        if not self.stop_event.is_set():
          print("-> ", end='', flush=True)
    except Exception as e:
      print(f"[CLIENTE]:Error recibiendo mensaje: {e}")
      self.stop_event.set()

if __name__ == "__main__":
  client=ChatClient()
  client.start()
    