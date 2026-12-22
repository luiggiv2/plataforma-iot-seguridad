"""
Servicio de Webhooks para notificaciones de eventos
"""
import json
import hmac
import hashlib
import requests
from datetime import datetime
from typing import Optional, List, Dict, Any
from sqlalchemy.orm import Session

from app.models.webhook import Webhook, WebhookEvent, WebhookStatus
from app.utils.logger import setup_logger

logger = setup_logger(__name__)


class WebhookService:
    """Servicio para gestión y envío de webhooks"""
    
    def __init__(self):
        self.timeout = 30  # segundos
    
    @staticmethod
    def create_webhook(
        db: Session,
        name: str,
        url: str,
        owner: str,
        events: List[str],
        description: Optional[str] = None,
        secret: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        max_retries: int = 3,
        retry_delay: int = 60
    ) -> Webhook:
        """
        Crea un nuevo webhook
        
        Args:
            db: Sesión de base de datos
            name: Nombre del webhook
            url: URL de destino
            owner: Propietario del webhook
            events: Lista de eventos suscritos
            description: Descripción opcional
            secret: Secret para firmar payloads
            headers: Headers HTTP adicionales
            max_retries: Número máximo de reintentos
            retry_delay: Delay entre reintentos en segundos
        
        Returns:
            Webhook: Objeto webhook creado
        """
        try:
            webhook = Webhook(
                name=name,
                description=description,
                url=url,
                events=json.dumps(events),
                secret=secret,
                headers=json.dumps(headers) if headers else None,
                status=WebhookStatus.ACTIVE,
                is_active=True,
                max_retries=max_retries,
                retry_delay=retry_delay,
                owner=owner
            )
            
            db.add(webhook)
            db.commit()
            db.refresh(webhook)
            
            logger.info(f"Webhook creado: {name} -> {url}")
            return webhook
            
        except Exception as e:
            db.rollback()
            logger.error(f"Error al crear webhook: {e}")
            raise
    
    def send_webhook(
        self,
        db: Session,
        webhook: Webhook,
        event: str,
        payload: Dict[str, Any]
    ) -> bool:
        """
        Envía un webhook
        
        Args:
            db: Sesión de base de datos
            webhook: Objeto webhook
            event: Tipo de evento
            payload: Datos del evento
        
        Returns:
            bool: True si se envió exitosamente
        """
        try:
            # Verificar que el webhook esté activo
            if not webhook.is_active or webhook.status != WebhookStatus.ACTIVE:
                logger.warning(f"Webhook inactivo: {webhook.name}")
                return False
            
            # Verificar suscripción al evento
            if not webhook.is_subscribed_to(event):
                logger.debug(f"Webhook {webhook.name} no suscrito a {event}")
                return False
            
            # Preparar payload
            full_payload = {
                "event": event,
                "timestamp": datetime.utcnow().isoformat(),
                "webhook_id": webhook.id,
                "data": payload
            }
            
            # Preparar headers
            headers = {
                "Content-Type": "application/json",
                "User-Agent": "IoT-Security-Platform/1.0",
                "X-Webhook-Event": event
            }
            
            # Agregar headers personalizados
            if webhook.headers:
                try:
                    custom_headers = json.loads(webhook.headers)
                    headers.update(custom_headers)
                except:
                    pass
            
            # Firmar payload si hay secret
            if webhook.secret:
                signature = self._sign_payload(full_payload, webhook.secret)
                headers["X-Webhook-Signature"] = signature
            
            # Enviar request
            response = requests.post(
                webhook.url,
                json=full_payload,
                headers=headers,
                timeout=self.timeout
            )
            
            # Verificar respuesta
            success = response.status_code in [200, 201, 202, 204]
            
            # Actualizar estadísticas
            webhook.increment_delivery(
                success=success,
                error=None if success else f"HTTP {response.status_code}: {response.text[:200]}"
            )
            db.commit()
            
            if success:
                logger.info(f"Webhook enviado exitosamente: {webhook.name} ({event})")
            else:
                logger.warning(f"Webhook falló: {webhook.name} ({event}) - {response.status_code}")
            
            return success
            
        except requests.exceptions.Timeout:
            error = "Timeout al enviar webhook"
            logger.error(f"{error}: {webhook.name}")
            webhook.increment_delivery(success=False, error=error)
            db.commit()
            return False
            
        except requests.exceptions.ConnectionError:
            error = "Error de conexión al enviar webhook"
            logger.error(f"{error}: {webhook.name}")
            webhook.increment_delivery(success=False, error=error)
            db.commit()
            return False
            
        except Exception as e:
            error = f"Error inesperado: {str(e)}"
            logger.error(f"Error al enviar webhook {webhook.name}: {e}")
            webhook.increment_delivery(success=False, error=error)
            db.commit()
            return False
    
    def broadcast_event(
        self,
        db: Session,
        event: str,
        payload: Dict[str, Any]
    ) -> Dict[str, int]:
        """
        Envía un evento a todos los webhooks suscritos
        
        Args:
            db: Sesión de base de datos
            event: Tipo de evento
            payload: Datos del evento
        
        Returns:
            dict: Estadísticas de envío
        """
        try:
            # Obtener webhooks activos
            webhooks = db.query(Webhook).filter(
                Webhook.is_active == True,
                Webhook.status == WebhookStatus.ACTIVE
            ).all()
            
            total = 0
            successful = 0
            failed = 0
            
            for webhook in webhooks:
                if webhook.is_subscribed_to(event):
                    total += 1
                    if self.send_webhook(db, webhook, event, payload):
                        successful += 1
                    else:
                        failed += 1
            
            logger.info(f"Evento {event} enviado a {total} webhooks ({successful} exitosos, {failed} fallidos)")
            
            return {
                "total": total,
                "successful": successful,
                "failed": failed
            }
            
        except Exception as e:
            logger.error(f"Error al broadcast evento {event}: {e}")
            return {"total": 0, "successful": 0, "failed": 0}
    
    @staticmethod
    def _sign_payload(payload: Dict[str, Any], secret: str) -> str:
        """
        Firma un payload con HMAC-SHA256
        
        Args:
            payload: Payload a firmar
            secret: Secret para firmar
        
        Returns:
            str: Firma hexadecimal
        """
        payload_str = json.dumps(payload, sort_keys=True)
        signature = hmac.new(
            secret.encode(),
            payload_str.encode(),
            hashlib.sha256
        ).hexdigest()
        return f"sha256={signature}"
    
    @staticmethod
    def verify_signature(payload: Dict[str, Any], signature: str, secret: str) -> bool:
        """
        Verifica la firma de un payload
        
        Args:
            payload: Payload recibido
            signature: Firma recibida
            secret: Secret para verificar
        
        Returns:
            bool: True si la firma es válida
        """
        expected_signature = WebhookService._sign_payload(payload, secret)
        return hmac.compare_digest(signature, expected_signature)
    
    @staticmethod
    def list_webhooks(
        db: Session,
        owner: Optional[str] = None,
        is_active: Optional[bool] = None,
        skip: int = 0,
        limit: int = 100
    ) -> List[Webhook]:
        """
        Lista webhooks con filtros
        
        Args:
            db: Sesión de base de datos
            owner: Filtrar por propietario
            is_active: Filtrar por estado activo
            skip: Número de registros a saltar
            limit: Límite de registros
        
        Returns:
            List[Webhook]: Lista de webhooks
        """
        try:
            query = db.query(Webhook)
            
            if owner:
                query = query.filter(Webhook.owner == owner)
            
            if is_active is not None:
                query = query.filter(Webhook.is_active == is_active)
            
            return query.offset(skip).limit(limit).all()
            
        except Exception as e:
            logger.error(f"Error al listar webhooks: {e}")
            return []
    
    @staticmethod
    def update_webhook(
        db: Session,
        webhook_id: int,
        name: Optional[str] = None,
        description: Optional[str] = None,
        url: Optional[str] = None,
        events: Optional[List[str]] = None,
        is_active: Optional[bool] = None,
        headers: Optional[Dict[str, str]] = None
    ) -> Optional[Webhook]:
        """
        Actualiza un webhook
        
        Args:
            db: Sesión de base de datos
            webhook_id: ID del webhook
            name: Nuevo nombre
            description: Nueva descripción
            url: Nueva URL
            events: Nuevos eventos
            is_active: Nuevo estado
            headers: Nuevos headers
        
        Returns:
            Webhook actualizado o None
        """
        try:
            webhook = db.query(Webhook).filter(Webhook.id == webhook_id).first()
            
            if not webhook:
                return None
            
            if name:
                webhook.name = name
            if description is not None:
                webhook.description = description
            if url:
                webhook.url = url
            if events:
                webhook.events = json.dumps(events)
            if is_active is not None:
                webhook.is_active = is_active
                if is_active and webhook.status == WebhookStatus.SUSPENDED:
                    webhook.status = WebhookStatus.ACTIVE
                    webhook.consecutive_failures = 0
            if headers is not None:
                webhook.headers = json.dumps(headers) if headers else None
            
            webhook.updated_at = datetime.utcnow()
            
            db.commit()
            db.refresh(webhook)
            
            logger.info(f"Webhook actualizado: {webhook.name}")
            return webhook
            
        except Exception as e:
            db.rollback()
            logger.error(f"Error al actualizar webhook: {e}")
            return None
    
    @staticmethod
    def delete_webhook(db: Session, webhook_id: int) -> bool:
        """
        Elimina un webhook
        
        Args:
            db: Sesión de base de datos
            webhook_id: ID del webhook
        
        Returns:
            bool: True si se eliminó exitosamente
        """
        try:
            webhook = db.query(Webhook).filter(Webhook.id == webhook_id).first()
            
            if not webhook:
                return False
            
            db.delete(webhook)
            db.commit()
            
            logger.info(f"Webhook eliminado: {webhook.name}")
            return True
            
        except Exception as e:
            db.rollback()
            logger.error(f"Error al eliminar webhook: {e}")
            return False