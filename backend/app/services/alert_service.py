"""
Servicio de Gestión y Clasificación Inteligente de Alertas

Este módulo proporciona funcionalidades para gestionar alertas de seguridad,
clasificarlas por prioridad, agruparlas y generar notificaciones inteligentes.

Características:
- Clasificación automática de severidad
- Priorización basada en múltiples factores
- Agrupación de alertas similares
- Detección de patrones de ataque
- Gestión del ciclo de vida de alertas
- Estadísticas y reportes

Autor: Sistema de Detección IoT
Fecha: 2026-02-18
"""

from typing import Dict, List, Optional, Tuple, Any
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from sqlalchemy import func, and_, or_

from app.models.alert import Alert, AlertType, AlertSeverity, AlertStatus
from app.models.device import Device
from app.models.vulnerability import Vulnerability
from app.models.traffic_analysis import TrafficAnalysis
from app.config import settings
from app.services.incidentes import ultima_vez_sql
from app.services.notification_service import NotificationService
from app.utils.logger import setup_logger


class AlertService:
    """
    Servicio para gestión inteligente de alertas de seguridad.
    
    Responsabilidades:
    - Crear y gestionar alertas
    - Clasificar severidad automáticamente
    - Priorizar alertas
    - Agrupar alertas relacionadas
    - Detectar patrones de ataque
    - Generar estadísticas
    """
    
    # Pesos para cálculo de prioridad
    SEVERITY_WEIGHTS = {
        'critical': 100,
        'high': 75,
        'medium': 50,
        'low': 25,
        'info': 10
    }
    
    # Tipos de alertas y sus severidades base
    # Usando los valores del enum AlertType del modelo
    ALERT_TYPE_SEVERITY = {
        'malicious_traffic': 'high',
        'anomaly_detected': 'medium',
        'vulnerability_found': 'high',
        'suspicious_behavior': 'medium',
        'device_compromised': 'critical',
        'policy_violation': 'medium'
    }
    
    def __init__(self, db: Session, background_tasks=None):
        """
        Inicializa el servicio de alertas.

        Args:
            db: Sesión de base de datos
            background_tasks: FastAPI BackgroundTasks (opcional). Si se
                proporciona, el envío de notificaciones (SMTP/Telegram) se
                difiere a después de la respuesta del request. Sin él
                (scripts, scheduler, tests), el envío es inline.
        """
        self.db = db
        self.background_tasks = background_tasks
        self.logger = setup_logger(__name__)
        self.logger.info("AlertService inicializado")
    
    def create_alert(
        self,
        device_id: int,
        alert_type: str,
        title: str,
        description: str,
        severity: Optional[str] = None,
        metadata: Optional[Dict] = None,
        _from_pattern_check: bool = False
    ) -> Alert:
        """
        Crea una nueva alerta con clasificación automática.

        Args:
            device_id: ID del dispositivo afectado
            alert_type: Tipo de alerta (string value del enum, ej: 'malicious_traffic')
            title: Título de la alerta
            description: Descripción detallada
            severity: Severidad (si no se proporciona, se calcula automáticamente)
            metadata: Metadata adicional
            _from_pattern_check: Internal flag para evitar recursión infinita

        Returns:
            Alerta creada
        """
        try:
            # Determinar severidad si no se proporciona
            if severity is None:
                severity = self._calculate_severity(alert_type, device_id, metadata)

            # Calcular prioridad
            priority = self._calculate_priority(severity, device_id, alert_type, metadata)

            # Convertir strings a Enums para el modelo
            alert_type_enum = self._resolve_alert_type(alert_type)
            severity_enum = self._resolve_severity(severity)

            # Crear alerta
            alert = Alert(
                device_id=device_id,
                alert_type=alert_type_enum,
                severity=severity_enum,
                title=title,
                description=description,
                status=AlertStatus.ACTIVE,
                priority=priority,
                alert_metadata=metadata or {},
                created_at=datetime.utcnow()
            )

            self.db.add(alert)
            # flush() asigna alert.id sin hacer commit: permite transacción atómica.
            # El commit final ocurre al final del bloque, después de todas las
            # operaciones secundarias, evitando estados parcialmente persistidos.
            self.db.flush()
            self.db.refresh(alert)

            self.logger.info(
                f"Alerta creada: ID={alert.id}, tipo={alert_type}, "
                f"severidad={severity}, prioridad={priority}"
            )

            self.notificar(alert)

            # Auto-generar recomendaciones (dentro de la misma transacción)
            if settings.auto_generate_recommendations:
                try:
                    from app.services.recommendation_service import RecommendationService
                    RecommendationService(self.db).generate_recommendations_from_alert(alert.id)
                    self.logger.info(f"Recomendaciones generadas para alerta {alert.id}")
                except Exception as e:
                    self.logger.error(f"Error generando recomendaciones para alerta {alert.id}: {e}")

            # Verificar patrones (dentro de la misma transacción)
            if not _from_pattern_check:
                self._check_alert_patterns(alert)

            # Solo flush: el commit lo hace el dueño de la sesión (get_db al
            # final del request, o la tarea programada). Así la alerta, sus
            # recomendaciones y la alerta de patrón son una transacción atómica.
            self.db.flush()
            return alert

        except Exception as e:
            self.logger.error(f"Error creando alerta: {e}")
            raise

    def notificar(self, alert: Alert) -> None:
        """Envía los avisos (efecto externo: su fallo no afecta a la base).

        Con BackgroundTasks el envío corre después del commit de la petición:
        SMTP/Telegram (hasta ~20 s) no la retrasan.
        """
        try:
            if self.background_tasks is not None and settings.notification_send_on_alert:
                from app.services.notification_service import send_alert_notifications_task
                self.background_tasks.add_task(send_alert_notifications_task, alert.id)
            else:
                # Inline: scripts/scheduler, o envío deshabilitado (no-op rápido)
                NotificationService(self.db).notify_alert(alert)
        except Exception as e:
            self.logger.error(f"Error enviando notificación para alerta {alert.id}: {e}")

    @staticmethod
    def _resolve_alert_type(alert_type) -> AlertType:
        """Convierte un string o AlertType a AlertType enum."""
        if isinstance(alert_type, AlertType):
            return alert_type
        try:
            return AlertType(alert_type)
        except ValueError:
            # Intentar buscar por nombre
            try:
                return AlertType[alert_type.upper()]
            except KeyError:
                # Fallback: usar SUSPICIOUS_BEHAVIOR para tipos desconocidos
                return AlertType.SUSPICIOUS_BEHAVIOR

    @staticmethod
    def _resolve_severity(severity) -> AlertSeverity:
        """Convierte un string o AlertSeverity a AlertSeverity enum."""
        if isinstance(severity, AlertSeverity):
            return severity
        try:
            return AlertSeverity(severity.lower())
        except (ValueError, AttributeError):
            return AlertSeverity.MEDIUM
    
    def _calculate_severity(
        self,
        alert_type: str,
        device_id: int,
        metadata: Optional[Dict] = None
    ) -> str:
        """
        Calcula la severidad de una alerta basándose en múltiples factores.
        
        Args:
            alert_type: Tipo de alerta
            device_id: ID del dispositivo
            metadata: Metadata adicional
        
        Returns:
            Nivel de severidad: critical, high, medium, low, info
        """
        # Severidad base según tipo
        base_severity = self.ALERT_TYPE_SEVERITY.get(alert_type, 'medium')
        
        # Factores que pueden aumentar la severidad
        severity_score = self.SEVERITY_WEIGHTS[base_severity]
        
        # Factor 1: Dispositivo crítico
        device = self.db.query(Device).filter(Device.id == device_id).first()
        if device:
            if device.risk_score > 80:
                severity_score += 20
            elif device.risk_score > 60:
                severity_score += 10
        
        # Factor 2: Vulnerabilidades críticas asociadas
        if metadata and 'cve_id' in metadata:
            vuln = self.db.query(Vulnerability).filter(
                Vulnerability.cve_id == metadata['cve_id']
            ).first()
            if vuln and vuln.severity == 'critical':
                severity_score += 15
        
        # Factor 3: Confianza de detección
        if metadata and 'confidence' in metadata:
            confidence = metadata['confidence']
            if isinstance(confidence, (int, float)) and confidence > 0.9:
                severity_score += 10
        
        # Factor 4: Alertas recientes similares
        recent_similar = self._count_recent_similar_alerts(device_id, alert_type, hours=24)
        if recent_similar > 5:
            severity_score += 15  # Posible ataque coordinado
        elif recent_similar > 2:
            severity_score += 5
        
        # Convertir score a severidad
        if severity_score >= 95:
            return 'critical'
        elif severity_score >= 70:
            return 'high'
        elif severity_score >= 45:
            return 'medium'
        elif severity_score >= 20:
            return 'low'
        else:
            return 'info'
    
    def _calculate_priority(
        self,
        severity: str,
        device_id: int,
        alert_type: str,
        metadata: Optional[Dict] = None
    ) -> int:
        """
        Calcula la prioridad numérica de una alerta (0-100).
        
        Args:
            severity: Severidad de la alerta
            device_id: ID del dispositivo
            alert_type: Tipo de alerta
            metadata: Metadata adicional
        
        Returns:
            Prioridad (0-100, mayor = más prioritario)
        """
        # Base: peso de severidad
        priority = self.SEVERITY_WEIGHTS[severity]
        
        # Ajuste por tipo de alerta
        critical_types = ['device_compromised', 'ddos_attack', 'data_exfiltration']
        if alert_type in critical_types:
            priority += 10
        
        # Ajuste por dispositivo
        device = self.db.query(Device).filter(Device.id == device_id).first()
        if device:
            # Dispositivos críticos tienen mayor prioridad
            if device.device_type in ['gateway', 'router', 'server']:
                priority += 15
            
            # Dispositivos con muchas vulnerabilidades
            from app.models.device_vulnerability import DeviceVulnerability, VulnerabilityStatus
            # Fase 9B.5S: los estados historicos en MAYUSCULAS tambien cuentan como
            # abiertos. El import es local para no crear un ciclo a nivel de modulo.
            from app.services.correlation_service import status_variants
            vuln_count = self.db.query(func.count(DeviceVulnerability.id)).filter(
                and_(
                    DeviceVulnerability.device_id == device_id,
                    DeviceVulnerability.status.in_(status_variants(VulnerabilityStatus.OPEN))
                )
            ).scalar() or 0
            
            if vuln_count > 5:
                priority += 10
            elif vuln_count > 2:
                priority += 5
        
        # Ajuste por tiempo (alertas más recientes son más prioritarias)
        # Este ajuste se puede hacer dinámicamente al consultar
        
        # Limitar a rango 0-100
        return min(100, max(0, priority))
    
    def _count_recent_similar_alerts(
        self,
        device_id: int,
        alert_type: str,
        hours: int = 24
    ) -> int:
        """
        Cuenta alertas similares recientes.
        
        Args:
            device_id: ID del dispositivo
            alert_type: Tipo de alerta
            hours: Ventana de tiempo en horas
        
        Returns:
            Número de alertas similares
        """
        time_threshold = datetime.utcnow() - timedelta(hours=hours)
        
        alert_type_enum = self._resolve_alert_type(alert_type)
        count = self.db.query(func.count(Alert.id)).filter(
            and_(
                Alert.device_id == device_id,
                Alert.alert_type == alert_type_enum,
                Alert.created_at >= time_threshold,
                Alert.status.in_([AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED])
            )
        ).scalar()
        
        return count or 0
    
    def _check_alert_patterns(self, alert: Alert):
        """
        Detecta patrones de ataque basándose en alertas recientes.
        
        Args:
            alert: Alerta recién creada
        """
        try:
            # Buscar alertas similares en las últimas 24 horas
            similar_count = self._count_recent_similar_alerts(
                alert.device_id,
                alert.alert_type,
                hours=24
            )
            
            # Si hay muchas alertas similares, podría ser un ataque coordinado
            if similar_count >= 5:
                self.logger.warning(
                    f"Patrón de ataque detectado: {similar_count} alertas de tipo "
                    f"{alert.alert_type} en dispositivo {alert.device_id}"
                )
                
                # Una sola por aparato y tipo: las siguientes solo ponen al día el número.
                alert_type_val = alert.alert_type.value if hasattr(alert.alert_type, 'value') else str(alert.alert_type)
                titulo = f"Ataque repetido: {similar_count} avisos en 24 horas"
                previa = next((p for p in self.db.query(Alert).filter(
                    Alert.device_id == alert.device_id,
                    Alert.alert_type == AlertType.SUSPICIOUS_BEHAVIOR,
                    Alert.status.in_([AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED]),
                    ultima_vez_sql() >= datetime.utcnow() - timedelta(hours=24),
                ) if (p.alert_metadata or {}).get('pattern_type') == alert_type_val), None)
                if previa:
                    previa.title, previa.last_seen = titulo, datetime.utcnow()
                    previa.alert_metadata = {**previa.alert_metadata, 'alert_count': similar_count}
                    return

                # Crear alerta de patrón de ataque (con flag para evitar recursión)
                nombre_tipo = {
                    "malicious_traffic": "tráfico sospechoso",
                    "vulnerability_found": "vulnerabilidad",
                    "suspicious_behavior": "comportamiento sospechoso",
                    "anomaly_detected": "actividad inusual",
                    "device_compromised": "dispositivo comprometido",
                    "policy_violation": "incumplimiento de política",
                }.get(alert_type_val, alert_type_val.replace("_", " "))
                self.create_alert(
                    device_id=alert.device_id,
                    alert_type='suspicious_behavior',
                    title=titulo,
                    description=f"""
                    Se han detectado {similar_count} alertas de {nombre_tipo}
                    en las últimas 24 horas. Esto podría indicar un ataque coordinado.

                    Se recomienda investigar inmediatamente y considerar aislar el dispositivo.
                    """,
                    severity='critical',
                    metadata={
                        'pattern_type': alert_type_val,
                        'alert_count': similar_count,
                        'time_window_hours': 24,
                        'related_alert_id': alert.id
                    },
                    _from_pattern_check=True
                )
        
        except Exception as e:
            self.logger.error(f"Error detectando patrones: {e}")
    
    def get_alert(self, alert_id: int) -> Optional[Alert]:
        """
        Obtiene una alerta por ID.
        
        Args:
            alert_id: ID de la alerta
        
        Returns:
            Alerta o None si no existe
        """
        return self.db.query(Alert).filter(Alert.id == alert_id).first()
    
    def get_alerts(
        self,
        device_id: Optional[int] = None,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        alert_type: Optional[str] = None,
        created_after: Optional[datetime] = None,
        limit: int = 100,
        offset: int = 0,
        order_by_priority: bool = True
    ) -> List[Alert]:
        """
        Obtiene alertas con filtros opcionales aplicados en SQL (no en Python).

        Args:
            device_id: Filtrar por dispositivo
            severity: Filtrar por severidad
            status: Filtrar por estado
            alert_type: Filtrar por tipo
            created_after: Solo las que empezaron o se repitieron desde esa fecha
            limit: Número máximo de resultados
            offset: Offset para paginación
            order_by_priority: Ordenar por prioridad (descendente)

        Returns:
            Lista de alertas
        """
        query = self.db.query(Alert)

        # Todos los filtros se aplican en SQL, no en Python
        if device_id:
            query = query.filter(Alert.device_id == device_id)

        if severity:
            query = query.filter(Alert.severity == severity.upper())

        if status:
            query = query.filter(Alert.status == status.upper())

        if alert_type:
            query = query.filter(Alert.alert_type == alert_type)

        if created_after:
            query = query.filter(ultima_vez_sql() >= created_after)
        
        # Ordenar
        if order_by_priority:
            query = query.order_by(Alert.priority.desc(), ultima_vez_sql().desc())
        else:
            query = query.order_by(ultima_vez_sql().desc())
        
        # Paginación
        query = query.limit(limit).offset(offset)

        return query.all()

    def count_alerts(
        self,
        device_id: Optional[int] = None,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        alert_type: Optional[str] = None,
        created_after: Optional[datetime] = None,
    ) -> int:
        """Cuenta alertas con los mismos filtros que get_alerts() para paginación."""
        from sqlalchemy import func as sqla_func
        query = self.db.query(sqla_func.count(Alert.id))
        if device_id:
            query = query.filter(Alert.device_id == device_id)
        if severity:
            query = query.filter(Alert.severity == severity.upper())
        if status:
            query = query.filter(Alert.status == status.upper())
        if alert_type:
            query = query.filter(Alert.alert_type == alert_type)
        if created_after:
            query = query.filter(ultima_vez_sql() >= created_after)
        return query.scalar() or 0

    def get_active_alerts(
        self,
        device_id: Optional[int] = None,
        min_severity: str = 'low'
    ) -> List[Alert]:
        """
        Obtiene alertas activas (active o acknowledged).
        
        Args:
            device_id: Filtrar por dispositivo
            min_severity: Severidad mínima
        
        Returns:
            Lista de alertas activas
        """
        # Mapeo de severidad a valor numérico para comparación
        severity_order = ['info', 'low', 'medium', 'high', 'critical']
        min_index = severity_order.index(min_severity)
        valid_severities = severity_order[min_index:]
        
        # Convert severity strings to enums
        valid_severity_enums = [self._resolve_severity(s) for s in valid_severities]
        query = self.db.query(Alert).filter(
            and_(
                Alert.status.in_([AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED]),
                Alert.severity.in_(valid_severity_enums)
            )
        )
        
        if device_id:
            query = query.filter(Alert.device_id == device_id)
        
        return query.order_by(Alert.priority.desc()).all()
    
    def update_alert_status(
        self,
        alert_id: int,
        new_status: str,
        notes: Optional[str] = None
    ) -> Optional[Alert]:
        """
        Actualiza el estado de una alerta.
        
        Args:
            alert_id: ID de la alerta
            new_status: Nuevo estado (active, acknowledged, resolved, false_positive)
            notes: Notas adicionales
        
        Returns:
            Alerta actualizada o None
        """
        try:
            alert = self.get_alert(alert_id)
            if not alert:
                return None
            
            old_status = alert.status
            # Resolve new_status to enum
            try:
                status_enum = AlertStatus(new_status.lower()) if isinstance(new_status, str) else new_status
            except ValueError:
                status_enum = AlertStatus(new_status)
            alert.status = status_enum
            alert.updated_at = datetime.utcnow()

            if status_enum in [AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE]:
                alert.resolved_at = datetime.utcnow()
                alert.resolved = True
            
            # Agregar notas al metadata.
            # Se reconstruye y REASIGNA el dict completo: SQLAlchemy no detecta
            # mutaciones in-place de una columna JSON (append/setitem), solo la
            # asignación del atributo. Sin esto, el historial no se persiste.
            if notes:
                meta = dict(alert.alert_metadata or {})
                history = list(meta.get('status_history', []))
                history.append({
                    'timestamp': datetime.utcnow().isoformat(),
                    'old_status': old_status.value if hasattr(old_status, 'value') else str(old_status),
                    'new_status': new_status,
                    'notes': notes
                })
                meta['status_history'] = history
                alert.alert_metadata = meta

            self.db.flush()
            self.db.refresh(alert)
            
            self.logger.info(
                f"Alerta {alert_id} actualizada: {old_status} -> {new_status}"
            )
            
            return alert

        except Exception as e:
            self.logger.error(f"Error actualizando alerta: {e}")
            raise
    
    def group_similar_alerts(
        self,
        time_window_hours: int = 24,
        min_group_size: int = 3
    ) -> List[Dict[str, Any]]:
        """
        Agrupa alertas similares para identificar patrones.
        
        Args:
            time_window_hours: Ventana de tiempo para agrupar
            min_group_size: Tamaño mínimo de grupo
        
        Returns:
            Lista de grupos de alertas
        """
        time_threshold = datetime.utcnow() - timedelta(hours=time_window_hours)
        
        # Agrupar por dispositivo y tipo de alerta
        groups = self.db.query(
            Alert.device_id,
            Alert.alert_type,
            Alert.severity,
            func.count(Alert.id).label('count'),
            func.min(Alert.created_at).label('first_occurrence'),
            func.max(Alert.created_at).label('last_occurrence')
        ).filter(
            and_(
                Alert.created_at >= time_threshold,
                Alert.status.in_([AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED])
            )
        ).group_by(
            Alert.device_id,
            Alert.alert_type,
            Alert.severity
        ).having(
            func.count(Alert.id) >= min_group_size
        ).all()
        
        result = []
        for group in groups:
            device = self.db.query(Device).filter(Device.id == group.device_id).first()
            
            result.append({
                'device_id': group.device_id,
                'device_name': device.hostname if device else f"Device-{group.device_id}",
                'alert_type': group.alert_type,
                'severity': group.severity,
                'count': group.count,
                'first_occurrence': group.first_occurrence,
                'last_occurrence': group.last_occurrence,
                'duration_hours': (group.last_occurrence - group.first_occurrence).total_seconds() / 3600
            })
        
        return result
    
    def get_alert_statistics(
        self,
        device_id: Optional[int] = None,
        days: int = 7
    ) -> Dict[str, Any]:
        """
        Genera estadísticas de alertas.
        
        Args:
            device_id: Filtrar por dispositivo
            days: Número de días para estadísticas
        
        Returns:
            Diccionario con estadísticas
        """
        time_threshold = datetime.utcnow() - timedelta(days=days)
        
        query = self.db.query(Alert).filter(Alert.created_at >= time_threshold)
        
        if device_id:
            query = query.filter(Alert.device_id == device_id)
        
        # Total de alertas
        total = query.count()
        
        # Por severidad
        by_severity = {}
        for sev in AlertSeverity:
            count = query.filter(Alert.severity == sev).count()
            by_severity[sev.value] = count

        # Por estado
        by_status = {}
        for st in AlertStatus:
            count = query.filter(Alert.status == st).count()
            by_status[st.value] = count
        
        # Por tipo
        type_counts = self.db.query(
            Alert.alert_type,
            func.count(Alert.id).label('count')
        ).filter(
            Alert.created_at >= time_threshold
        )
        
        if device_id:
            type_counts = type_counts.filter(Alert.device_id == device_id)
        
        type_counts = type_counts.group_by(Alert.alert_type).all()
        
        by_type = {t.alert_type: t.count for t in type_counts}
        
        # Dispositivos más afectados
        top_devices = self.db.query(
            Alert.device_id,
            func.count(Alert.id).label('alert_count')
        ).filter(
            Alert.created_at >= time_threshold
        ).group_by(
            Alert.device_id
        ).order_by(
            func.count(Alert.id).desc()
        ).limit(10).all()
        
        top_devices_list = []
        for dev in top_devices:
            device = self.db.query(Device).filter(Device.id == dev.device_id).first()
            top_devices_list.append({
                'device_id': dev.device_id,
                'device_name': device.hostname if device else f"Device-{dev.device_id}",
                'alert_count': dev.alert_count
            })
        
        # Tasa de resolución
        resolved_count = query.filter(Alert.status == AlertStatus.RESOLVED).count()
        resolution_rate = (resolved_count / total * 100) if total > 0 else 0
        
        # Tiempo promedio de resolución
        resolved_alerts = query.filter(
            and_(
                Alert.status == AlertStatus.RESOLVED,
                Alert.resolved_at.isnot(None)
            )
        ).all()
        
        if resolved_alerts:
            resolution_times = [
                (alert.resolved_at - alert.created_at).total_seconds() / 3600
                for alert in resolved_alerts
            ]
            avg_resolution_hours = sum(resolution_times) / len(resolution_times)
        else:
            avg_resolution_hours = 0
        
        return {
            'period_days': days,
            'total_alerts': total,
            'by_severity': by_severity,
            'by_status': by_status,
            'by_type': by_type,
            'top_devices': top_devices_list,
            'resolution_rate': round(resolution_rate, 2),
            'avg_resolution_hours': round(avg_resolution_hours, 2)
        }
    
    def get_critical_alerts_summary(self) -> Dict[str, Any]:
        """
        Obtiene un resumen de alertas críticas activas.
        
        Returns:
            Resumen de alertas críticas
        """
        critical_alerts = self.db.query(Alert).filter(
            and_(
                Alert.severity == AlertSeverity.CRITICAL,
                Alert.status.in_([AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED])
            )
        ).order_by(Alert.priority.desc()).all()
        
        summary = {
            'total_critical': len(critical_alerts),
            'alerts': []
        }
        
        for alert in critical_alerts[:10]:  # Top 10
            device = self.db.query(Device).filter(Device.id == alert.device_id).first()
            
            summary['alerts'].append({
                'id': alert.id,
                'device_id': alert.device_id,
                'device_name': device.hostname if device else f"Device-{alert.device_id}",
                'alert_type': alert.alert_type,
                'title': alert.title,
                'priority': alert.priority,
                'created_at': alert.created_at.isoformat(),
                'age_hours': (datetime.utcnow() - alert.created_at).total_seconds() / 3600
            })
        
        return summary
    
    def bulk_update_status(
        self,
        alert_ids: List[int],
        new_status: str,
        notes: Optional[str] = None
    ) -> int:
        """
        Actualiza el estado de múltiples alertas.
        
        Args:
            alert_ids: Lista de IDs de alertas
            new_status: Nuevo estado
            notes: Notas adicionales
        
        Returns:
            Número de alertas actualizadas
        """
        try:
            updated_count = 0
            
            for alert_id in alert_ids:
                alert = self.update_alert_status(alert_id, new_status, notes)
                if alert:
                    updated_count += 1
            
            self.logger.info(f"Actualizadas {updated_count} alertas a estado {new_status}")
            
            return updated_count
            
        except Exception as e:
            self.logger.error(f"Error en actualización masiva: {e}")
            raise

    def get_alert_by_id(self, alert_id: int) -> Optional[Alert]:
        """
        Obtiene una alerta por ID (alias de get_alert para compatibilidad API).

        Args:
            alert_id: ID de la alerta

        Returns:
            Alerta o None si no existe
        """
        return self.get_alert(alert_id)

    def get_alerts_by_severity(
        self,
        severity: AlertSeverity,
        days: int = 7,
        limit: int = 100
    ) -> List[Alert]:
        """
        Obtiene alertas filtradas por severidad.

        Args:
            severity: Severidad (AlertSeverity enum)
            days: Ventana de tiempo en días
            limit: Número máximo de resultados

        Returns:
            Lista de alertas
        """
        time_threshold = datetime.utcnow() - timedelta(days=days)
        return self.db.query(Alert).filter(
            and_(
                Alert.severity == severity,
                Alert.created_at >= time_threshold
            )
        ).order_by(Alert.created_at.desc()).limit(limit).all()

    def get_alerts_by_type(
        self,
        alert_type: AlertType,
        days: int = 7,
        limit: int = 100
    ) -> List[Alert]:
        """
        Obtiene alertas filtradas por tipo.

        Args:
            alert_type: Tipo de alerta (AlertType enum)
            days: Ventana de tiempo en días
            limit: Número máximo de resultados

        Returns:
            Lista de alertas
        """
        time_threshold = datetime.utcnow() - timedelta(days=days)
        return self.db.query(Alert).filter(
            and_(
                Alert.alert_type == alert_type,
                Alert.created_at >= time_threshold
            )
        ).order_by(Alert.created_at.desc()).limit(limit).all()