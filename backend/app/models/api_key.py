"""
Modelo de API Key para autenticación de integraciones externas
"""
from datetime import datetime
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text
from sqlalchemy.orm import relationship

from app.database import Base


class APIKey(Base):
    """
    Modelo de API Key
    
    Representa una clave de API para autenticación de integraciones externas.
    Permite controlar el acceso a la API REST y rastrear el uso.
    """
    __tablename__ = "api_keys"
    
    # Identificación
    id = Column(Integer, primary_key=True, index=True)
    
    # Clave y nombre
    key = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    
    # Propietario/Organización
    owner = Column(String(255), nullable=False)
    organization = Column(String(255), nullable=True)
    
    # Estado
    is_active = Column(Boolean, default=True, nullable=False)
    
    # Permisos (JSON string con lista de permisos)
    permissions = Column(Text, nullable=True)  # JSON: ["read:devices", "write:alerts", etc.]
    
    # Rate limiting
    rate_limit_per_minute = Column(Integer, default=60)
    rate_limit_per_hour = Column(Integer, default=1000)
    rate_limit_per_day = Column(Integer, default=10000)
    
    # Estadísticas de uso
    total_requests = Column(Integer, default=0)
    last_used_at = Column(DateTime, nullable=True)
    
    # Fechas
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    
    # IP whitelist (opcional)
    allowed_ips = Column(Text, nullable=True)  # JSON: ["192.168.1.1", "10.0.0.0/24"]
    
    def __repr__(self):
        return f"<APIKey(id={self.id}, name={self.name}, owner={self.owner}, active={self.is_active})>"
    
    def to_dict(self, include_key=False):
        """Convierte la API key a diccionario"""
        data = {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "owner": self.owner,
            "organization": self.organization,
            "is_active": self.is_active,
            "permissions": self.permissions,
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "rate_limit_per_hour": self.rate_limit_per_hour,
            "rate_limit_per_day": self.rate_limit_per_day,
            "total_requests": self.total_requests,
            "last_used_at": self.last_used_at.isoformat() if self.last_used_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
            "allowed_ips": self.allowed_ips
        }
        
        # Solo incluir la clave si se solicita explícitamente (por seguridad)
        if include_key:
            data["key"] = self.key
        
        return data
    
    def is_valid(self) -> bool:
        """Verifica si la API key es válida"""
        if not self.is_active:
            return False
        
        if self.revoked_at:
            return False
        
        if self.expires_at and self.expires_at < datetime.utcnow():
            return False
        
        return True
    
    def has_permission(self, permission: str) -> bool:
        """Verifica si la API key tiene un permiso específico"""
        if not self.permissions:
            return False
        
        import json
        try:
            perms = json.loads(self.permissions)
            return permission in perms or "*" in perms
        except:
            return False
    
    def increment_usage(self):
        """Incrementa el contador de uso"""
        self.total_requests += 1
        self.last_used_at = datetime.utcnow()