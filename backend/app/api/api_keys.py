"""
API REST para gestión de API Keys
"""
from fastapi import APIRouter, Depends, HTTPException, Header, status
from sqlalchemy.orm import Session
from typing import List, Optional
from pydantic import BaseModel, Field

from app.database import get_db
from app.services.auth_service import AuthService
from app.models.api_key import APIKey
from app.utils.error_handling import internal_error

router = APIRouter(prefix="/api/keys", tags=["API Keys"])


# ============================================================================
# Schemas de Pydantic
# ============================================================================

class APIKeyCreate(BaseModel):
    """Schema para crear API key"""
    name: str = Field(..., description="Nombre descriptivo")
    owner: str = Field(..., description="Propietario de la API key")
    description: Optional[str] = Field(None, description="Descripción opcional")
    organization: Optional[str] = Field(None, description="Organización")
    permissions: Optional[List[str]] = Field(default=["*"], description="Lista de permisos")
    expires_in_days: Optional[int] = Field(None, description="Días hasta expiración")
    rate_limit_per_minute: int = Field(default=60, description="Límite por minuto")
    rate_limit_per_hour: int = Field(default=1000, description="Límite por hora")
    rate_limit_per_day: int = Field(default=10000, description="Límite por día")
    allowed_ips: Optional[List[str]] = Field(None, description="IPs permitidas")


class APIKeyUpdate(BaseModel):
    """Schema para actualizar API key"""
    name: Optional[str] = None
    description: Optional[str] = None
    permissions: Optional[List[str]] = None
    is_active: Optional[bool] = None
    rate_limit_per_minute: Optional[int] = None
    rate_limit_per_hour: Optional[int] = None
    rate_limit_per_day: Optional[int] = None


class APIKeyResponse(BaseModel):
    """Schema de respuesta de API key"""
    id: int
    name: str
    description: Optional[str]
    owner: str
    organization: Optional[str]
    is_active: bool
    permissions: str
    rate_limit_per_minute: int
    rate_limit_per_hour: int
    rate_limit_per_day: int
    total_requests: int
    last_used_at: Optional[str]
    created_at: str
    expires_at: Optional[str]
    revoked_at: Optional[str]
    allowed_ips: Optional[str]
    
    class Config:
        from_attributes = True


class APIKeyWithKey(APIKeyResponse):
    """Schema de respuesta con la clave incluida"""
    key: str


# ============================================================================
# Dependencias
# ============================================================================

def verify_admin_key(x_api_key: str = Header(...), db: Session = Depends(get_db)):
    """Verifica que la API key tenga permisos de administrador"""
    api_key = AuthService.validate_api_key(db, x_api_key, "admin:api_keys")
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API key inválida o sin permisos de administrador"
        )
    return api_key


# ============================================================================
# Endpoints
# ============================================================================

@router.post("/", response_model=APIKeyWithKey, status_code=status.HTTP_201_CREATED)
def create_api_key(
    key_data: APIKeyCreate,
    db: Session = Depends(get_db),
    admin_key: APIKey = Depends(verify_admin_key)
):
    """
    Crea una nueva API key
    
    Requiere permisos de administrador.
    """
    try:
        api_key = AuthService.create_api_key(
            db=db,
            name=key_data.name,
            owner=key_data.owner,
            description=key_data.description,
            organization=key_data.organization,
            permissions=key_data.permissions,
            expires_in_days=key_data.expires_in_days,
            rate_limit_per_minute=key_data.rate_limit_per_minute,
            rate_limit_per_hour=key_data.rate_limit_per_hour,
            rate_limit_per_day=key_data.rate_limit_per_day,
            allowed_ips=key_data.allowed_ips
        )
        
        # Retornar con la clave incluida (solo en creación)
        response = api_key.to_dict(include_key=True)
        return response
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error al crear API key", e)


@router.get("/", response_model=List[APIKeyResponse])
def list_api_keys(
    owner: Optional[str] = None,
    is_active: Optional[bool] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    admin_key: APIKey = Depends(verify_admin_key)
):
    """
    Lista todas las API keys
    
    Requiere permisos de administrador.
    """
    try:
        api_keys = AuthService.list_api_keys(
            db=db,
            owner=owner,
            is_active=is_active,
            skip=skip,
            limit=limit
        )
        
        return [key.to_dict() for key in api_keys]
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error al listar API keys", e)


@router.get("/{key_id}", response_model=APIKeyResponse)
def get_api_key(
    key_id: int,
    db: Session = Depends(get_db),
    admin_key: APIKey = Depends(verify_admin_key)
):
    """
    Obtiene detalles de una API key específica
    
    Requiere permisos de administrador.
    """
    try:
        api_key = db.query(APIKey).filter(APIKey.id == key_id).first()
        
        if not api_key:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="API key no encontrada"
            )
        
        return api_key.to_dict()
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error al obtener API key", e)


@router.put("/{key_id}", response_model=APIKeyResponse)
def update_api_key(
    key_id: int,
    key_data: APIKeyUpdate,
    db: Session = Depends(get_db),
    admin_key: APIKey = Depends(verify_admin_key)
):
    """
    Actualiza una API key
    
    Requiere permisos de administrador.
    """
    try:
        api_key = AuthService.update_api_key(
            db=db,
            key_id=key_id,
            name=key_data.name,
            description=key_data.description,
            permissions=key_data.permissions,
            is_active=key_data.is_active,
            rate_limit_per_minute=key_data.rate_limit_per_minute,
            rate_limit_per_hour=key_data.rate_limit_per_hour,
            rate_limit_per_day=key_data.rate_limit_per_day
        )
        
        if not api_key:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="API key no encontrada"
            )
        
        return api_key.to_dict()
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error al actualizar API key", e)


@router.post("/{key_id}/revoke", response_model=dict)
def revoke_api_key(
    key_id: int,
    db: Session = Depends(get_db),
    admin_key: APIKey = Depends(verify_admin_key)
):
    """
    Revoca una API key
    
    Requiere permisos de administrador.
    """
    try:
        success = AuthService.revoke_api_key(db, key_id)
        
        if not success:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="API key no encontrada"
            )
        
        return {"message": "API key revocada exitosamente"}
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error al revocar API key", e)


@router.post("/validate", response_model=dict)
def validate_api_key(
    x_api_key: str = Header(...),
    db: Session = Depends(get_db)
):
    """
    Valida una API key
    
    Endpoint público para verificar si una API key es válida.
    """
    try:
        api_key = AuthService.validate_api_key(db, x_api_key)
        
        if not api_key:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API key inválida o expirada"
            )
        
        # Verificar rate limiting
        rate_limit = AuthService.check_rate_limit(db, api_key)
        
        return {
            "valid": True,
            "key_id": api_key.id,
            "owner": api_key.owner,
            "permissions": api_key.permissions,
            "rate_limit": rate_limit
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error al validar API key", e)


@router.get("/{key_id}/stats", response_model=dict)
def get_api_key_stats(
    key_id: int,
    db: Session = Depends(get_db),
    admin_key: APIKey = Depends(verify_admin_key)
):
    """
    Obtiene estadísticas de uso de una API key
    
    Requiere permisos de administrador.
    """
    try:
        api_key = db.query(APIKey).filter(APIKey.id == key_id).first()
        
        if not api_key:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="API key no encontrada"
            )
        
        return {
            "key_id": api_key.id,
            "name": api_key.name,
            "total_requests": api_key.total_requests,
            "last_used_at": api_key.last_used_at.isoformat() if api_key.last_used_at else None,
            "created_at": api_key.created_at.isoformat(),
            "is_active": api_key.is_active,
            "rate_limits": {
                "per_minute": api_key.rate_limit_per_minute,
                "per_hour": api_key.rate_limit_per_hour,
                "per_day": api_key.rate_limit_per_day
            }
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error al obtener estadísticas", e)