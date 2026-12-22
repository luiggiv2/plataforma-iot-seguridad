"""
Servicio de Autenticación para API Keys
"""
import secrets
import hashlib
import json
from datetime import datetime, timedelta
from typing import Optional, List
from sqlalchemy.orm import Session
from sqlalchemy import and_

from app.models.api_key import APIKey
from app.utils.logger import setup_logger

logger = setup_logger(__name__)


class AuthService:
    """Servicio para gestión de autenticación y API keys"""
    
    @staticmethod
    def generate_api_key() -> str:
        """
        Genera una API key segura
        
        Returns:
            str: API key en formato: iot_sec_<64 caracteres hexadecimales>
        """
        random_bytes = secrets.token_bytes(32)
        key_hash = hashlib.sha256(random_bytes).hexdigest()
        return f"iot_sec_{key_hash}"
    
    @staticmethod
    def create_api_key(
        db: Session,
        name: str,
        owner: str,
        description: str = None,
        organization: str = None,
        permissions: List[str] = None,
        expires_in_days: int = None,
        rate_limit_per_minute: int = 60,
        rate_limit_per_hour: int = 1000,
        rate_limit_per_day: int = 10000,
        allowed_ips: List[str] = None
    ) -> APIKey:
        """
        Crea una nueva API key
        
        Args:
            db: Sesión de base de datos
            name: Nombre descriptivo de la API key
            owner: Propietario de la API key
            description: Descripción opcional
            organization: Organización opcional
            permissions: Lista de permisos
            expires_in_days: Días hasta expiración (None = sin expiración)
            rate_limit_per_minute: Límite de requests por minuto
            rate_limit_per_hour: Límite de requests por hora
            rate_limit_per_day: Límite de requests por día
            allowed_ips: Lista de IPs permitidas
        
        Returns:
            APIKey: Objeto de API key creado
        """
        try:
            # Generar clave
            key = AuthService.generate_api_key()
            
            # Calcular fecha de expiración
            expires_at = None
            if expires_in_days:
                expires_at = datetime.utcnow() + timedelta(days=expires_in_days)
            
            # Crear objeto
            api_key = APIKey(
                key=key,
                name=name,
                description=description,
                owner=owner,
                organization=organization,
                is_active=True,
                permissions=json.dumps(permissions) if permissions else json.dumps(["*"]),
                rate_limit_per_minute=rate_limit_per_minute,
                rate_limit_per_hour=rate_limit_per_hour,
                rate_limit_per_day=rate_limit_per_day,
                expires_at=expires_at,
                allowed_ips=json.dumps(allowed_ips) if allowed_ips else None
            )
            
            db.add(api_key)
            db.commit()
            db.refresh(api_key)
            
            logger.info(f"API key creada: {name} (owner: {owner})")
            return api_key
            
        except Exception as e:
            db.rollback()
            logger.error(f"Error al crear API key: {e}")
            raise
    
    @staticmethod
    def validate_api_key(db: Session, key: str, required_permission: str = None) -> Optional[APIKey]:
        """
        Valida una API key y opcionalmente verifica permisos
        
        Args:
            db: Sesión de base de datos
            key: API key a validar
            required_permission: Permiso requerido (opcional)
        
        Returns:
            APIKey si es válida, None si no
        """
        try:
            # Buscar API key
            api_key = db.query(APIKey).filter(APIKey.key == key).first()
            
            if not api_key:
                logger.warning(f"API key no encontrada: {key[:20]}...")
                return None
            
            # Verificar validez
            if not api_key.is_valid():
                logger.warning(f"API key inválida o expirada: {api_key.name}")
                return None
            
            # Verificar permiso si se requiere
            if required_permission and not api_key.has_permission(required_permission):
                logger.warning(f"API key sin permiso {required_permission}: {api_key.name}")
                return None
            
            # Actualizar uso
            api_key.increment_usage()
            db.commit()
            
            return api_key
            
        except Exception as e:
            logger.error(f"Error al validar API key: {e}")
            return None
    
    @staticmethod
    def revoke_api_key(db: Session, key_id: int) -> bool:
        """
        Revoca una API key
        
        Args:
            db: Sesión de base de datos
            key_id: ID de la API key
        
        Returns:
            bool: True si se revocó exitosamente
        """
        try:
            api_key = db.query(APIKey).filter(APIKey.id == key_id).first()
            
            if not api_key:
                return False
            
            api_key.is_active = False
            api_key.revoked_at = datetime.utcnow()
            
            db.commit()
            logger.info(f"API key revocada: {api_key.name}")
            return True
            
        except Exception as e:
            db.rollback()
            logger.error(f"Error al revocar API key: {e}")
            return False
    
    @staticmethod
    def list_api_keys(
        db: Session,
        owner: str = None,
        is_active: bool = None,
        skip: int = 0,
        limit: int = 100
    ) -> List[APIKey]:
        """
        Lista API keys con filtros
        
        Args:
            db: Sesión de base de datos
            owner: Filtrar por propietario
            is_active: Filtrar por estado activo
            skip: Número de registros a saltar
            limit: Límite de registros
        
        Returns:
            List[APIKey]: Lista de API keys
        """
        try:
            query = db.query(APIKey)
            
            if owner:
                query = query.filter(APIKey.owner == owner)
            
            if is_active is not None:
                query = query.filter(APIKey.is_active == is_active)
            
            return query.offset(skip).limit(limit).all()
            
        except Exception as e:
            logger.error(f"Error al listar API keys: {e}")
            return []
    
    @staticmethod
    def update_api_key(
        db: Session,
        key_id: int,
        name: str = None,
        description: str = None,
        permissions: List[str] = None,
        is_active: bool = None,
        rate_limit_per_minute: int = None,
        rate_limit_per_hour: int = None,
        rate_limit_per_day: int = None
    ) -> Optional[APIKey]:
        """
        Actualiza una API key
        
        Args:
            db: Sesión de base de datos
            key_id: ID de la API key
            name: Nuevo nombre
            description: Nueva descripción
            permissions: Nuevos permisos
            is_active: Nuevo estado
            rate_limit_per_minute: Nuevo límite por minuto
            rate_limit_per_hour: Nuevo límite por hora
            rate_limit_per_day: Nuevo límite por día
        
        Returns:
            APIKey actualizada o None
        """
        try:
            api_key = db.query(APIKey).filter(APIKey.id == key_id).first()
            
            if not api_key:
                return None
            
            if name:
                api_key.name = name
            if description is not None:
                api_key.description = description
            if permissions:
                api_key.permissions = json.dumps(permissions)
            if is_active is not None:
                api_key.is_active = is_active
            if rate_limit_per_minute:
                api_key.rate_limit_per_minute = rate_limit_per_minute
            if rate_limit_per_hour:
                api_key.rate_limit_per_hour = rate_limit_per_hour
            if rate_limit_per_day:
                api_key.rate_limit_per_day = rate_limit_per_day
            
            db.commit()
            db.refresh(api_key)
            
            logger.info(f"API key actualizada: {api_key.name}")
            return api_key
            
        except Exception as e:
            db.rollback()
            logger.error(f"Error al actualizar API key: {e}")
            return None
    
    @staticmethod
    def check_rate_limit(db: Session, api_key: APIKey) -> dict:
        """
        Verifica los límites de rate limiting
        
        Args:
            db: Sesión de base de datos
            api_key: API key a verificar
        
        Returns:
            dict: Estado del rate limiting
        """
        # TODO: Implementar verificación real con Redis o cache
        # Por ahora retorna siempre permitido
        return {
            "allowed": True,
            "limit_per_minute": api_key.rate_limit_per_minute,
            "limit_per_hour": api_key.rate_limit_per_hour,
            "limit_per_day": api_key.rate_limit_per_day,
            "remaining_minute": api_key.rate_limit_per_minute,
            "remaining_hour": api_key.rate_limit_per_hour,
            "remaining_day": api_key.rate_limit_per_day
        }