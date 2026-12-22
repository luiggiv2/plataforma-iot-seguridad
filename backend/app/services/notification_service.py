"""
Servicio de Gestión de Notificaciones

Este módulo proporciona funcionalidades para crear, enviar y gestionar
notificaciones del sistema sobre eventos de seguridad.

Características:
- Creación automática de notificaciones basadas en alertas
- Envío de notificaciones por múltiples canales (email, SMS, webhook, in-app)
- Gestión de estado y reintentos
- Plantillas de notificación personalizables
- Cola de notificaciones pendientes
"""

from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import requests

from app.models.notification import Notification, NotificationType, NotificationPriority, NotificationStatus
from app.models.alert import Alert, AlertSeverity
from app.config import settings
from app.utils.logger import setup_logger
import json


class NotificationService:
    """
    Servicio para gestión de notificaciones del sistema.
    
    Responsabilidades:
    - Crear notificaciones automáticas
    - Enviar notificaciones por diferentes canales
    - Gestionar estado y reintentos
    - Generar plantillas de mensajes
    """
    
    # Mapeo de severidad de alerta a prioridad de notificación
    SEVERITY_TO_PRIORITY = {
        AlertSeverity.CRITICAL: NotificationPriority.CRITICAL,
        AlertSeverity.HIGH: NotificationPriority.HIGH,
        AlertSeverity.MEDIUM: NotificationPriority.MEDIUM,
        AlertSeverity.LOW: NotificationPriority.LOW,
        AlertSeverity.INFO: NotificationPriority.LOW
    }
    
    # Plantillas de notificación por tipo de alerta
    NOTIFICATION_TEMPLATES = {
        "malicious_traffic": {
            "title": "🚨 Tráfico Malicioso Detectado",
            "message": "Se ha detectado tráfico malicioso en el dispositivo {device_name}. "
                      "Tipo: {alert_type}. Severidad: {severity}. "
                      "Se recomienda revisar inmediatamente."
        },
        "anomaly_detected": {
            "title": "⚠️ Anomalía Detectada",
            "message": "Se ha detectado un comportamiento anómalo en {device_name}. "
                      "Descripción: {description}"
        },
        "vulnerability_found": {
            "title": "🔓 Vulnerabilidad Encontrada",
            "message": "Se ha encontrado una vulnerabilidad en {device_name}. "
                      "CVE: {cve_id}. Severidad: {severity}. "
                      "Se recomienda aplicar parches de seguridad."
        },
        "suspicious_behavior": {
            "title": "👁️ Comportamiento Sospechoso",
            "message": "Se ha detectado comportamiento sospechoso en {device_name}. "
                      "{description}"
        },
        "device_compromised": {
            "title": "🔴 Dispositivo Comprometido",
            "message": "ALERTA CRÍTICA: El dispositivo {device_name} puede estar comprometido. "
                      "Se requiere acción inmediata. {description}"
        },
        "policy_violation": {
            "title": "📋 Violación de Política",
            "message": "El dispositivo {device_name} ha violado una política de seguridad. "
                      "{description}"
        }
    }
    
    def __init__(self, db: Session):
        """
        Inicializa el servicio de notificaciones.
        
        Args:
            db: Sesión de base de datos
        """
        self.db = db
        self.logger = setup_logger(__name__)
        self.logger.info("NotificationService inicializado")

    def notify_alert(self, alert: Alert) -> Dict[str, Any]:
        """
        Orquesta el envío de notificaciones para una alerta.

        Lógica de canales según severidad:
        - CRITICAL / HIGH → Telegram + Email
        - MEDIUM / LOW / INFO → Solo Email

        Cada canal se ejecuta en su propio try/except para que el fallo
        de uno no impida el envío por el otro.

        Args:
            alert: Alerta recién creada

        Returns:
            Dict con resultado por canal: {"email": bool, "telegram": bool}
        """
        if not settings.notification_send_on_alert:
            self.logger.info("notify_alert: envío deshabilitado (notification_send_on_alert=false)")
            return {"email": False, "telegram": False}

        results: Dict[str, Any] = {"email": False, "telegram": False}
        severity = alert.severity

        # Determinar canales según severidad
        send_telegram = severity in (AlertSeverity.CRITICAL, AlertSeverity.HIGH)
        send_email = True  # Siempre se intenta email

        # --- Email ---
        if send_email:
            try:
                notif = self.create_notification_from_alert(
                    alert,
                    notification_type=NotificationType.EMAIL,
                    recipient=settings.smtp_to_email or "admin@example.com",
                )
                results["email"] = self.send_notification(notif.id)
            except Exception as e:
                self.logger.error(f"notify_alert email falló: {e}")

        # --- Telegram ---
        if send_telegram:
            try:
                notif = self.create_notification_from_alert(
                    alert,
                    notification_type=NotificationType.TELEGRAM,
                    recipient=settings.telegram_chat_id or "",
                )
                results["telegram"] = self.send_notification(notif.id)
            except Exception as e:
                self.logger.error(f"notify_alert telegram falló: {e}")

        self.logger.info(f"notify_alert resultados para alerta {alert.id}: {results}")
        return results

    def create_notification_from_alert(
        self,
        alert: Alert,
        notification_type: NotificationType = NotificationType.IN_APP,
        recipient: str = "admin@example.com"
    ) -> Notification:
        """
        Crea una notificación automáticamente basada en una alerta.
        
        Args:
            alert: Alerta que genera la notificación
            notification_type: Tipo de notificación a crear
            recipient: Destinatario de la notificación
        
        Returns:
            Notificación creada
        """
        try:
            # Determinar prioridad basada en severidad de la alerta
            priority = self.SEVERITY_TO_PRIORITY.get(
                alert.severity,
                NotificationPriority.MEDIUM
            )
            
            # Obtener plantilla de mensaje
            template = self.NOTIFICATION_TEMPLATES.get(
                alert.alert_type.value,
                {
                    "title": "🔔 Nueva Alerta de Seguridad",
                    "message": "Se ha generado una nueva alerta: {title}"
                }
            )
            
            # Preparar datos para la plantilla
            device_name = "Desconocido"
            if hasattr(alert, 'device') and alert.device:
                device_name = alert.device.hostname or alert.device.ip_address
            
            template_data = {
                "device_name": device_name,
                "alert_type": alert.alert_type.value,
                "severity": alert.severity.value.upper(),
                "title": alert.title,
                "description": alert.description,
                "cve_id": getattr(alert, 'cve_id', 'N/A')
            }
            
            # Generar título y mensaje
            title = template["title"]
            message = template["message"].format(**template_data)
            
            # Crear extra_data
            extra_data = {
                "alert_id": alert.id,
                "alert_type": alert.alert_type.value,
                "severity": alert.severity.value,
                "device_id": alert.device_id,
                "created_at": datetime.utcnow().isoformat()
            }
            
            # Crear notificación
            notification = Notification(
                notification_type=notification_type,
                priority=priority,
                title=title,
                message=message,
                recipient=recipient,
                alert_id=alert.id,
                status=NotificationStatus.PENDING,
                extra_data=json.dumps(extra_data)
            )
            
            self.db.add(notification)
            # flush, no commit: forma parte de la transacción del request
            self.db.flush()
            self.db.refresh(notification)
            
            self.logger.info(
                f"Notificación creada: ID={notification.id}, "
                f"Tipo={notification_type}, Prioridad={priority}"
            )
            
            return notification
            
        except Exception as e:
            self.logger.error(f"Error creando notificación: {str(e)}")
            self.db.rollback()
            raise
    
    def send_notification(self, notification_id: int) -> bool:
        """
        Envía una notificación pendiente.
        
        Args:
            notification_id: ID de la notificación a enviar
        
        Returns:
            True si se envió exitosamente, False en caso contrario
        """
        try:
            notification = self.db.query(Notification).filter(
                Notification.id == notification_id
            ).first()
            
            if not notification:
                self.logger.error(f"Notificación {notification_id} no encontrada")
                return False
            
            # Verificar si ya se alcanzó el máximo de intentos
            if notification.attempts >= notification.max_attempts:
                notification.status = NotificationStatus.FAILED
                notification.failed_at = datetime.utcnow()
                notification.error_message = "Máximo de intentos alcanzado"
                self.db.commit()
                return False
            
            # Canal desactivado: no se intenta el envío ni se marca como enviada.
            if not self._canal_activo(notification):
                notification.status = NotificationStatus.NOT_SENT
                canal = "correo" if notification.notification_type == NotificationType.EMAIL else "Telegram"
                notification.error_message = (
                    f"El envío por {canal} está desactivado en la configuración. "
                    "El aviso solo se puede ver aquí, en la plataforma."
                )
                self.db.commit()
                self.logger.info(
                    f"Notificación {notification_id} registrada sin enviar "
                    f"(canal {notification.notification_type} desactivado)"
                )
                return False

            # Incrementar contador de intentos
            notification.attempts += 1
            
            # Simular envío según el tipo
            success = self._send_by_type(notification)
            
            if success:
                notification.status = NotificationStatus.SENT
                notification.sent_at = datetime.utcnow()
                self.logger.info(f"Notificación {notification_id} enviada exitosamente")
            else:
                if notification.attempts >= notification.max_attempts:
                    notification.status = NotificationStatus.FAILED
                    notification.failed_at = datetime.utcnow()
                self.logger.warning(
                    f"Fallo al enviar notificación {notification_id}. "
                    f"Intento {notification.attempts}/{notification.max_attempts}"
                )
            
            self.db.commit()
            return success
            
        except Exception as e:
            self.logger.error(f"Error enviando notificación {notification_id}: {str(e)}")
            self.db.rollback()
            return False
    
    @staticmethod
    def _canal_activo(notification: Notification) -> bool:
        """Correo y Telegram dependen de la configuración; el resto se trata como activo."""
        if notification.notification_type == NotificationType.EMAIL:
            return bool(settings.smtp_enabled)
        if notification.notification_type == NotificationType.TELEGRAM:
            return bool(settings.telegram_enabled)
        return True

    def _send_by_type(self, notification: Notification) -> bool:
        """
        Envía la notificación según su tipo.
        
        Args:
            notification: Notificación a enviar
        
        Returns:
            True si se envió exitosamente
        """
        try:
            if notification.notification_type == NotificationType.EMAIL:
                return self._send_email(notification)
            elif notification.notification_type == NotificationType.SMS:
                return self._send_sms(notification)
            elif notification.notification_type == NotificationType.WEBHOOK:
                return self._send_webhook(notification)
            elif notification.notification_type == NotificationType.IN_APP:
                return self._send_in_app(notification)
            elif notification.notification_type == NotificationType.PUSH:
                return self._send_push(notification)
            elif notification.notification_type == NotificationType.TELEGRAM:
                return self._send_telegram(notification)
            else:
                self.logger.warning(f"Tipo de notificación no soportado: {notification.notification_type}")
                return False
        except Exception as e:
            notification.error_message = str(e)
            self.logger.error(f"Error en _send_by_type: {str(e)}")
            return False
    
    def _send_email(self, notification: Notification) -> bool:
        """Envía notificación por email vía SMTP (Gmail)."""
        if not settings.smtp_enabled:
            self.logger.info(f"[EMAIL-DISABLED] SMTP deshabilitado. To: {notification.recipient}, Subject: {notification.title}")
            return False

        recipient = notification.recipient or settings.smtp_to_email
        if not recipient:
            self.logger.warning("[EMAIL] No hay destinatario configurado")
            return False

        msg = MIMEMultipart("alternative")
        msg["Subject"] = notification.title
        msg["From"] = settings.smtp_from_email
        msg["To"] = recipient

        text_body = notification.message
        html_body = (
            f"<html><body>"
            f"<h2>{notification.title}</h2>"
            f"<p>{notification.message}</p>"
            f"<hr><small>IoT Security Platform — Notificación automática</small>"
            f"</body></html>"
        )

        msg.attach(MIMEText(text_body, "plain"))
        msg.attach(MIMEText(html_body, "html"))

        with smtplib.SMTP(settings.smtp_host, settings.smtp_port) as server:
            server.starttls()
            server.login(settings.smtp_username, settings.smtp_password)
            server.sendmail(settings.smtp_from_email, [recipient], msg.as_string())

        self.logger.info(f"[EMAIL] Enviado a {recipient}: {notification.title}")
        return True
    
    def _send_sms(self, notification: Notification) -> bool:
        """Envía notificación por SMS (simulado)"""
        self.logger.info(f"[SMS] To: {notification.recipient}, Message: {notification.message[:50]}...")
        # TODO: Implementar envío real de SMS usando Twilio u otro servicio
        return True
    
    def _send_webhook(self, notification: Notification) -> bool:
        """Envía notificación por webhook (simulado)"""
        self.logger.info(f"[WEBHOOK] URL: {notification.recipient}")
        # TODO: Implementar envío real de webhook usando requests
        return True
    
    def _send_in_app(self, notification: Notification) -> bool:
        """Marca notificación como disponible en la aplicación"""
        self.logger.info(f"[IN-APP] Notification {notification.id} ready for user {notification.recipient}")
        return True
    
    def _send_push(self, notification: Notification) -> bool:
        """Envía notificación push (simulado)"""
        self.logger.info(f"[PUSH] To: {notification.recipient}, Title: {notification.title}")
        # TODO: Implementar envío real de push usando Firebase Cloud Messaging
        return True

    def _send_telegram(self, notification: Notification) -> bool:
        """Envía notificación vía Telegram Bot API."""
        if not settings.telegram_enabled:
            self.logger.info(f"[TELEGRAM-DISABLED] Telegram deshabilitado. Title: {notification.title}")
            return False

        chat_id = notification.recipient or settings.telegram_chat_id
        if not chat_id or not settings.telegram_bot_token:
            self.logger.warning("[TELEGRAM] Bot token o chat_id no configurado")
            return False

        text = f"<b>{notification.title}</b>\n\n{notification.message}"
        url = f"https://api.telegram.org/bot{settings.telegram_bot_token}/sendMessage"
        payload = {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
        }

        resp = requests.post(url, json=payload, timeout=10)
        resp.raise_for_status()

        self.logger.info(f"[TELEGRAM] Enviado a chat {chat_id}: {notification.title}")
        return True
    
    def get_pending_notifications(self, limit: int = 100) -> List[Notification]:
        """
        Obtiene notificaciones pendientes de envío.
        
        Args:
            limit: Número máximo de notificaciones a obtener
        
        Returns:
            Lista de notificaciones pendientes
        """
        return self.db.query(Notification).filter(
            Notification.status == NotificationStatus.PENDING,
            Notification.attempts < Notification.max_attempts
        ).order_by(
            Notification.priority.desc(),
            Notification.created_at.asc()
        ).limit(limit).all()
    
    def process_pending_notifications(self) -> Dict[str, int]:
        """
        Procesa todas las notificaciones pendientes.
        
        Returns:
            Diccionario con estadísticas del procesamiento
        """
        pending = self.get_pending_notifications()
        
        stats = {
            "total": len(pending),
            "sent": 0,
            "failed": 0
        }
        
        for notification in pending:
            if self.send_notification(notification.id):
                stats["sent"] += 1
            else:
                stats["failed"] += 1
        
        self.logger.info(
            f"Procesamiento completado: {stats['sent']} enviadas, "
            f"{stats['failed']} fallidas de {stats['total']} total"
        )
        
        return stats
    
    def mark_as_read(self, notification_id: int) -> bool:
        """
        Marca una notificación como leída.
        
        Args:
            notification_id: ID de la notificación
        
        Returns:
            True si se marcó exitosamente
        """
        try:
            notification = self.db.query(Notification).filter(
                Notification.id == notification_id
            ).first()
            
            if notification:
                notification.status = NotificationStatus.READ
                notification.read_at = datetime.utcnow()
                self.db.commit()
                return True
            return False
        except Exception as e:
            self.logger.error(f"Error marcando notificación como leída: {str(e)}")
            self.db.rollback()
            return False
    
    def get_user_notifications(
        self,
        recipient: str,
        unread_only: bool = False,
        limit: int = 50
    ) -> List[Notification]:
        """
        Obtiene notificaciones de un usuario.
        
        Args:
            recipient: Identificador del destinatario
            unread_only: Si True, solo devuelve no leídas
            limit: Número máximo de notificaciones
        
        Returns:
            Lista de notificaciones del usuario
        """
        query = self.db.query(Notification).filter(
            Notification.recipient == recipient
        )
        
        if unread_only:
            query = query.filter(
                Notification.status != NotificationStatus.READ
            )
        
        return query.order_by(
            Notification.created_at.desc()
        ).limit(limit).all()


def send_alert_notifications_task(alert_id: int):
    """
    Envía las notificaciones de una alerta en segundo plano.

    Diseñada para FastAPI BackgroundTasks: corre después del commit del
    request (FastAPI ejecuta las background tasks tras el teardown de las
    dependencias con yield), por lo que la alerta ya está persistida.
    Abre su propia sesión porque la del request ya está cerrada, y así
    el envío SMTP/Telegram (hasta ~20s) no agrega latencia al endpoint.
    """
    from app.database import SessionLocal

    logger = setup_logger(__name__)
    db = SessionLocal()
    try:
        alert = db.query(Alert).filter(Alert.id == alert_id).first()
        if not alert:
            logger.warning(f"Notificaciones background: alerta {alert_id} no encontrada")
            return
        results = NotificationService(db).notify_alert(alert)
        db.commit()
        logger.info(f"Notificaciones background para alerta {alert_id}: {results}")
    except Exception as e:
        db.rollback()
        logger.error(f"Error en notificaciones background para alerta {alert_id}: {e}")
    finally:
        db.close()