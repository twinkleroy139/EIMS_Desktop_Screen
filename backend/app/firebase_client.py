import json
import firebase_admin
from firebase_admin import credentials, firestore
from app.config import settings


def get_db():
    if not firebase_admin._apps:
        if settings.firebase_service_account_json:
            cred_dict = json.loads(settings.firebase_service_account_json)
            cred = credentials.Certificate(cred_dict)
        elif settings.firebase_service_account_path:
            cred = credentials.Certificate(settings.firebase_service_account_path)
        else:
            cred = credentials.ApplicationDefault()
        firebase_admin.initialize_app(cred)
    return firestore.client()