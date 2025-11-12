import os
import json
from dotenv import load_dotenv

# Cargar variables de entorno desde .env
load_dotenv()

from flask import Flask, request
from flask_restx import Api, Resource, fields, Namespace
import requests
import secrets
import hashlib
from datetime import datetime
import firebase_admin
from firebase_admin import credentials, firestore

app = Flask(__name__)

# Configurar Swagger/OpenAPI
api = Api(
    app,
    version='1.0',
    title='API de Envio',
    description='API para login y gestión de usuarios con Firebase',
    doc='/swagger/',
    prefix='/api'
)

# Namespace para envio
ns_envio = Namespace('envio', description='Operaciones de envío')
api.add_namespace(ns_envio)

# Namespace para usuarios
ns_users = Namespace('users', description='Operaciones de gestión de usuarios')
api.add_namespace(ns_users)

# Modelos para la documentación Swagger
login_model = api.model('Login', {
    'email': fields.String(required=True, description='Correo electrónico del usuario', example='usuario@ejemplo.com'),
    'clave': fields.String(required=True, description='Clave del usuario', example='miClave123')
})

login_response_model = api.model('LoginResponse', {
    'email': fields.String(description='Correo electrónico del usuario', example='usuario@ejemplo.com'),
    'token_verificacion': fields.String(description='Token de verificación generado', example='abc123...')
})

error_model = api.model('Error', {
    'error': fields.String(description='Mensaje de error', example='Faltan datos: se requiere correo y clave')
})

usuario_model = api.model('Usuario', {
    'email': fields.String(required=True, description='Correo electrónico del usuario', example='usuario@ejemplo.com'),
    'nombres': fields.String(required=True, description='Nombres del usuario', example='Juan Pérez'),
    'carrera': fields.String(required=True, description='Carrera del usuario', example='Medicina')
})

usuario_response_model = api.model('UsuarioResponse', {
    'mensaje': fields.String(description='Mensaje de confirmación', example='Usuario creado exitosamente en Firestore'),
    'usuario_id': fields.String(description='ID del usuario creado', example='abc123xyz'),
    'email': fields.String(description='Correo electrónico', example='usuario@ejemplo.com'),
    'nombres': fields.String(description='Nombres del usuario', example='Juan Pérez'),
    'carrera': fields.String(description='Carrera del usuario', example='Medicina')
})

# Cargar variables de entorno desde .env
FIREBASE_URL = os.getenv('FIREBASE_URL')

# Cargar configuración de Firebase desde .env (JSON como string)
FIREBASE_CONFIG_STR = os.getenv('FIREBASE_CONFIG')
if FIREBASE_CONFIG_STR:
    FIREBASE_CONFIG = json.loads(FIREBASE_CONFIG_STR)
else:
    FIREBASE_CONFIG = None

# Inicializar Firebase Admin SDK para Firestore usando las credenciales proporcionadas
try:
    if not firebase_admin._apps:
        if FIREBASE_CONFIG is None:
            raise ValueError("FIREBASE_CONFIG no está configurado. Verifica el archivo .env")
        # Usar las credenciales directamente del diccionario FIREBASE_CONFIG
        cred = credentials.Certificate(FIREBASE_CONFIG)
        firebase_admin.initialize_app(cred)
    db = firestore.client()
    print("[OK] Firestore inicializado correctamente")
except Exception as e:
    print(f"[ERROR] No se pudo inicializar Firestore: {e}")
    db = None

def generar_token_verificacion(correo, clave):
    """Genera un token de verificación único y seguro"""
    # Combinar correo, clave y timestamp para generar un token único
    timestamp = datetime.now().isoformat()
    datos_combinados = f"{correo}{clave}{timestamp}{secrets.token_urlsafe(32)}"
    # Generar hash SHA256 para el token
    token = hashlib.sha256(datos_combinados.encode()).hexdigest()
    return token

def hash_password(password):
    """Hashea la contraseña usando SHA256"""
    return hashlib.sha256(password.encode('utf-8')).hexdigest()

@ns_envio.route('')
class Envio(Resource):
    @ns_envio.doc('envio',
                  description='''
                  Autenticación de usuario
                  
                  **Cómo usar este endpoint:**
                  
                  1. **Conectarte al endpoint:**
                     - URL: `http://localhost:5000/api/envio`
                     - Método: POST
                  
                  2. **Enviar tus credenciales en formato JSON:**
                     ```json
                     {
                       "email": "enriquemarreros2002@gmail.com",
                       "clave": "123456"
                     }
                     ```
                  
                  3. **Obtener los datos desde Firebase:**
                     Después de realizar el login, puedes obtener los datos almacenados
                     haciendo una petición GET a:
                     
                     `https://testeoenvio-60a79-default-rtdb.firebaseio.com/logins.json`
                     
                     Esta URL te devolverá los datos en tiempo real en formato JSON,
                     incluyendo el email, clave y token de verificación generado.
                     
                     **Ejemplo de respuesta desde Firebase:**
                     ```json
                     {
                       "-OdpSiMsiwwE03UrHwhv": {
                         "clave": "123456",
                         "email": "enriquemarreros2002@gmail.com",
                         "token_verificacion": "372a52b4226609b577845d5b0714db3c1bdb878a639d0ddb262529b84fb02f98"
                       }
                     }
                     ```
                  
                  **Proceso interno:**
                  1. Se eliminan todos los registros anteriores en Firebase
                  2. Se genera un token de verificación único
                  3. Se guarda el nuevo registro con email, clave y token
                  4. Se retorna el email y token de verificación
                  ''')
    @ns_envio.expect(login_model)
    @ns_envio.marshal_with(login_response_model, code=200)
    @ns_envio.response(400, 'Error en la solicitud', error_model)
    @ns_envio.response(500, 'Error del servidor', error_model)
    def post(self):
   
        data = request.get_json()
        correo = data.get('email')
        clave = data.get('clave')

        # Validar que se recibieron los datos necesarios
        if not correo or not clave:
            return {"error": "Faltan datos: se requiere correo y clave"}, 400

        # Verificar que la URL sea segura (HTTPS)
        if not FIREBASE_URL.startswith('https://'):
            return {"error": "La URL debe ser segura (HTTPS)"}, 500

        # Generar token de verificación
        token_verificacion = generar_token_verificacion(correo, clave)

        # Primero eliminar todos los registros anteriores
        delete_response = requests.delete(FIREBASE_URL)
        
        # Luego guardar el nuevo registro con email, clave y token
        payload = {
            "email": correo,
            "clave": clave,
            "token_verificacion": token_verificacion
        }
        r = requests.post(FIREBASE_URL, json=payload)

        if r.status_code == 200:
            # Retornar email, clave y token de verificación
            return {
                "email": correo,
                "token_verificacion": token_verificacion
            }, 200
        else:
            return {"error": "No se pudo guardar", "detalle": r.text}, 400

@ns_users.route('')
class CrearUsuario(Resource):
    @ns_users.doc('crear_usuario')
    @ns_users.expect(usuario_model)
    @ns_users.marshal_with(usuario_response_model, code=200)
    @ns_users.response(400, 'Error en la solicitud', error_model)
    @ns_users.response(500, 'Error del servidor', error_model)
    def post(self):
        """
        Crear nuevo usuario
        
        Crea un nuevo usuario en Firestore (Firebase Database).
        Recibe email, nombres y carrera y guarda en la colección 'users'.
        """
        if db is None:
            return {
                "error": "Firestore no está inicializado. Necesitas configurar las credenciales de Firebase."
            }, 500
        
        data = request.get_json()
        
        # Obtener los campos requeridos
        email = data.get('email')
        nombres = data.get('nombres')
        carrera = data.get('carrera')
        
        # Validar que se recibieron los datos necesarios
        if not email:
            return {"error": "Falta el campo: email"}, 400
        if not nombres:
            return {"error": "Falta el campo: nombres"}, 400
        if not carrera:
            return {"error": "Falta el campo: carrera"}, 400
        
        try:
            # Preparar los datos del usuario (solo email, nombres y carrera)
            usuario_data = {
                "email": email,
                "nombres": nombres,
                "carrera": carrera,
                "created_at": firestore.SERVER_TIMESTAMP
            }
            
            # Guardar en Firestore (colección 'users')
            # add() genera automáticamente un ID único para cada documento
            # Retorna una tupla: (None, DocumentReference)
            _, doc_ref = db.collection('users').add(usuario_data)
            
            if doc_ref:
                # Obtener el ID del documento creado
                usuario_id = doc_ref.id
                
                return {
                    "mensaje": "Usuario creado exitosamente en Firestore",
                    "usuario_id": usuario_id,
                    "email": email,
                    "nombres": nombres,
                    "carrera": carrera
                }, 200
            else:
                return {
                    "error": "No se pudo crear el usuario en Firestore"
                }, 400
                
        except Exception as e:
            return {
                "error": "Error al crear el usuario",
                "detalle": str(e)
            }, 500


if __name__ == '__main__':
    app.run(debug=True)
