"""
Servicio de Generación de Recomendaciones Basadas en IA

Este módulo proporciona funcionalidades para generar recomendaciones inteligentes
y accionables basadas en alertas de seguridad, vulnerabilidades y análisis de tráfico.

Características:
- Generación automática de recomendaciones basadas en alertas
- Recomendaciones específicas por tipo de vulnerabilidad
- Priorización inteligente de acciones
- Pasos de acción detallados y referencias
- Gestión del ciclo de vida de recomendaciones
- Análisis de efectividad de recomendaciones

Autor: Sistema de Detección IoT
Fecha: 2026-02-18
"""

from typing import Dict, List, Optional, Tuple, Any
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from sqlalchemy import func, and_, or_

from app.models.recommendation import Recommendation
from app.models.alert import Alert, AlertType, AlertSeverity
from app.models.device import Device
from app.models.vulnerability import Vulnerability
from app.utils.logger import setup_logger


class RecommendationService:
    """
    Servicio para generación inteligente de recomendaciones de seguridad.
    
    Responsabilidades:
    - Generar recomendaciones basadas en alertas
    - Crear recomendaciones específicas por vulnerabilidad
    - Priorizar acciones según contexto
    - Gestionar ciclo de vida de recomendaciones
    - Analizar efectividad
    """
    
    # Plantillas de recomendaciones por tipo de alerta
    RECOMMENDATION_TEMPLATES = {
        AlertType.VULNERABILITY_FOUND: {
            'type': 'patch_management',
            'title': 'Actualizar firmware/software vulnerable',
            'base_priority': 1,
            'actions': [
                {
                    'step': 1,
                    'action': 'Verificar versión actual del firmware',
                    'details': 'Confirmar la versión instalada y compararla con la última disponible'
                },
                {
                    'step': 2,
                    'action': 'Descargar actualización oficial',
                    'details': 'Obtener el parche o actualización del sitio oficial del fabricante'
                },
                {
                    'step': 3,
                    'action': 'Realizar backup de configuración',
                    'details': 'Guardar configuración actual antes de aplicar cambios'
                },
                {
                    'step': 4,
                    'action': 'Aplicar actualización en horario de mantenimiento',
                    'details': 'Instalar actualización minimizando impacto en operaciones'
                },
                {
                    'step': 5,
                    'action': 'Verificar funcionamiento post-actualización',
                    'details': 'Confirmar que el dispositivo opera correctamente'
                }
            ]
        },
        AlertType.MALICIOUS_TRAFFIC: {
            'type': 'network_isolation',
            'title': 'Aislar dispositivo y bloquear tráfico malicioso',
            'base_priority': 1,
            'actions': [
                {
                    'step': 1,
                    'action': 'Aislar dispositivo de la red principal',
                    'details': 'Mover a VLAN de cuarentena o desconectar temporalmente'
                },
                {
                    'step': 2,
                    'action': 'Bloquear IPs/dominios maliciosos en firewall',
                    'details': 'Agregar reglas de bloqueo para destinos identificados'
                },
                {
                    'step': 3,
                    'action': 'Analizar logs de conexión',
                    'details': 'Revisar historial completo de comunicaciones del dispositivo'
                },
                {
                    'step': 4,
                    'action': 'Escanear dispositivo en busca de malware',
                    'details': 'Ejecutar análisis de seguridad completo'
                },
                {
                    'step': 5,
                    'action': 'Restablecer a configuración segura',
                    'details': 'Factory reset si es necesario y reconfigurar de forma segura'
                }
            ]
        },
        AlertType.ANOMALY_DETECTED: {
            'type': 'monitoring_enhancement',
            'title': 'Incrementar monitoreo y análisis de comportamiento',
            'base_priority': 2,
            'actions': [
                {
                    'step': 1,
                    'action': 'Habilitar logging detallado',
                    'details': 'Aumentar nivel de registro de eventos del dispositivo'
                },
                {
                    'step': 2,
                    'action': 'Configurar alertas adicionales',
                    'details': 'Establecer umbrales más estrictos de detección'
                },
                {
                    'step': 3,
                    'action': 'Revisar configuración actual',
                    'details': 'Verificar que no haya cambios no autorizados'
                },
                {
                    'step': 4,
                    'action': 'Monitorear patrones durante 48 horas',
                    'details': 'Observar comportamiento para confirmar o descartar amenaza'
                },
                {
                    'step': 5,
                    'action': 'Documentar hallazgos',
                    'details': 'Registrar observaciones para análisis futuro'
                }
            ]
        },
        AlertType.SUSPICIOUS_BEHAVIOR: {
            'type': 'access_control',
            'title': 'Revisar y fortalecer controles de acceso',
            'base_priority': 2,
            'actions': [
                {
                    'step': 1,
                    'action': 'Auditar cuentas de usuario',
                    'details': 'Revisar todas las cuentas con acceso al dispositivo'
                },
                {
                    'step': 2,
                    'action': 'Cambiar credenciales',
                    'details': 'Actualizar contraseñas y claves de acceso'
                },
                {
                    'step': 3,
                    'action': 'Habilitar autenticación multifactor',
                    'details': 'Implementar MFA si está disponible'
                },
                {
                    'step': 4,
                    'action': 'Revisar logs de acceso',
                    'details': 'Identificar intentos de acceso no autorizados'
                },
                {
                    'step': 5,
                    'action': 'Implementar principio de mínimo privilegio',
                    'details': 'Restringir permisos al mínimo necesario'
                }
            ]
        },
        AlertType.DEVICE_COMPROMISED: {
            'type': 'incident_response',
            'title': 'Ejecutar procedimiento de respuesta a incidentes',
            'base_priority': 1,
            'actions': [
                {
                    'step': 1,
                    'action': 'DESCONECTAR INMEDIATAMENTE de la red',
                    'details': 'Aislar completamente el dispositivo comprometido'
                },
                {
                    'step': 2,
                    'action': 'Preservar evidencia forense',
                    'details': 'Capturar logs, memoria y estado actual para análisis'
                },
                {
                    'step': 3,
                    'action': 'Notificar al equipo de seguridad',
                    'details': 'Escalar incidente según procedimientos establecidos'
                },
                {
                    'step': 4,
                    'action': 'Realizar análisis forense',
                    'details': 'Determinar alcance y método de compromiso'
                },
                {
                    'step': 5,
                    'action': 'Reimplementar desde cero',
                    'details': 'Factory reset completo y reconfiguración segura'
                },
                {
                    'step': 6,
                    'action': 'Monitorear dispositivos relacionados',
                    'details': 'Verificar que la amenaza no se haya propagado'
                }
            ]
        },
        AlertType.POLICY_VIOLATION: {
            'type': 'policy_enforcement',
            'title': 'Aplicar políticas de seguridad',
            'base_priority': 3,
            'actions': [
                {
                    'step': 1,
                    'action': 'Identificar política violada',
                    'details': 'Determinar qué política de seguridad fue incumplida'
                },
                {
                    'step': 2,
                    'action': 'Corregir configuración',
                    'details': 'Ajustar configuración para cumplir con políticas'
                },
                {
                    'step': 3,
                    'action': 'Implementar controles preventivos',
                    'details': 'Establecer medidas para evitar futuras violaciones'
                },
                {
                    'step': 4,
                    'action': 'Documentar incidente',
                    'details': 'Registrar violación y acciones correctivas'
                },
                {
                    'step': 5,
                    'action': 'Revisar políticas si es necesario',
                    'details': 'Evaluar si las políticas requieren actualización'
                }
            ]
        }
    }
    
    # Referencias útiles por tipo de recomendación
    REFERENCE_LIBRARY = {
        'patch_management': [
            {
                'title': 'NIST Guide to Patch Management',
                'url': 'https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-40r4.pdf',
                'type': 'guide'
            },
            {
                'title': 'CIS Controls - Patch Management',
                'url': 'https://www.cisecurity.org/controls/continuous-vulnerability-management',
                'type': 'standard'
            }
        ],
        'network_isolation': [
            {
                'title': 'Network Segmentation Best Practices',
                'url': 'https://www.nist.gov/publications/guide-operational-technology-ot-security',
                'type': 'guide'
            },
            {
                'title': 'VLAN Security Best Practices',
                'url': 'https://www.cisco.com/c/en/us/support/docs/lan-switching/8021q/17056-741-4.html',
                'type': 'documentation'
            }
        ],
        'incident_response': [
            {
                'title': 'NIST Incident Response Guide',
                'url': 'https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf',
                'type': 'guide'
            },
            {
                'title': 'SANS Incident Response Process',
                'url': 'https://www.sans.org/white-papers/33901/',
                'type': 'whitepaper'
            }
        ],
        'access_control': [
            {
                'title': 'NIST Access Control Guidelines',
                'url': 'https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-162.pdf',
                'type': 'guide'
            },
            {
                'title': 'Multi-Factor Authentication Best Practices',
                'url': 'https://www.cisa.gov/mfa',
                'type': 'guide'
            }
        ],
        'monitoring_enhancement': [
            {
                'title': 'Security Monitoring Best Practices',
                'url': 'https://www.nist.gov/publications/guide-computer-security-log-management',
                'type': 'guide'
            }
        ],
        'policy_enforcement': [
            {
                'title': 'Security Policy Framework',
                'url': 'https://www.sans.org/information-security-policy/',
                'type': 'framework'
            }
        ]
    }
    
    def __init__(self, db: Session):
        """
        Inicializa el servicio de recomendaciones.
        
        Args:
            db: Sesión de base de datos
        """
        self.db = db
        self.logger = setup_logger(__name__)
        self.logger.info("RecommendationService inicializado")
    
    def generate_recommendation_for_alert(
        self,
        alert_id: int,
        custom_actions: Optional[List[Dict]] = None
    ) -> Recommendation:
        """
        Genera una recomendación basada en una alerta.
        
        Args:
            alert_id: ID de la alerta
            custom_actions: Acciones personalizadas (opcional)
        
        Returns:
            Recomendación creada
        """
        try:
            # Obtener alerta
            alert = self.db.query(Alert).filter(Alert.id == alert_id).first()
            if not alert:
                raise ValueError(f"Alerta {alert_id} no encontrada")
            
            # Obtener plantilla según tipo de alerta
            template = self.RECOMMENDATION_TEMPLATES.get(alert.alert_type)
            if not template:
                # Plantilla genérica si no hay específica
                template = {
                    'type': 'general_security',
                    'title': 'Revisar y mitigar amenaza detectada',
                    'base_priority': 2,
                    'actions': [
                        {
                            'step': 1,
                            'action': 'Analizar alerta en detalle',
                            'details': 'Revisar toda la información disponible sobre la amenaza'
                        },
                        {
                            'step': 2,
                            'action': 'Implementar medidas correctivas',
                            'details': 'Aplicar acciones apropiadas según el tipo de amenaza'
                        },
                        {
                            'step': 3,
                            'action': 'Verificar efectividad',
                            'details': 'Confirmar que la amenaza ha sido mitigada'
                        }
                    ]
                }
            
            # Calcular prioridad basada en severidad de alerta
            priority = self._calculate_priority(alert, template['base_priority'])
            
            # Generar descripción contextual
            description = self._generate_description(alert)
            
            # Usar acciones personalizadas o de plantilla
            actions = custom_actions if custom_actions else template['actions']
            
            # Obtener referencias relevantes
            references = self.REFERENCE_LIBRARY.get(template['type'], [])
            
            # Crear recomendación
            recommendation = Recommendation(
                alert_id=alert_id,
                device_id=alert.device_id,
                vulnerability_id=alert.vulnerability_id,
                recommendation_type=template['type'],
                priority=priority,
                title=template['title'],
                description=description,
                action_items=actions,
                references=references,
                status='pending',
                created_at=datetime.utcnow()
            )
            
            self.db.add(recommendation)
            # flush, no commit: se persiste en la transacción del dueño de la
            # sesión (request o tarea programada), junto con su alerta
            self.db.flush()
            self.db.refresh(recommendation)
            
            self.logger.info(
                f"Recomendación creada: ID={recommendation.id}, "
                f"tipo={template['type']}, prioridad={priority}"
            )
            
            return recommendation
            
        except Exception as e:
            # No rollback aquí: arrasaría la alerta flusheada por el llamador.
            # El rollback es responsabilidad del dueño de la sesión (get_db).
            self.logger.error(f"Error generando recomendación: {e}")
            raise
    
    def _calculate_priority(self, alert: Alert, base_priority: int) -> int:
        """
        Calcula la prioridad de una recomendación.
        
        Args:
            alert: Alerta relacionada
            base_priority: Prioridad base de la plantilla
        
        Returns:
            Prioridad (1-5, 1=más alta)
        """
        priority = base_priority
        
        # Ajustar por severidad de alerta
        if alert.severity == AlertSeverity.CRITICAL:
            priority = 1
        elif alert.severity == AlertSeverity.HIGH and priority > 1:
            priority = max(1, priority - 1)
        elif alert.severity == AlertSeverity.LOW and priority < 5:
            priority = min(5, priority + 1)
        
        # Ajustar por prioridad de alerta
        if hasattr(alert, 'priority') and alert.priority:
            if alert.priority >= 90:
                priority = 1
            elif alert.priority >= 70:
                priority = min(2, priority)
        
        return priority
    
    def _generate_description(self, alert: Alert) -> str:
        """
        Genera una descripción contextual para la recomendación.
        
        Args:
            alert: Alerta relacionada
        
        Returns:
            Descripción generada
        """
        device = alert.device
        device_info = f"dispositivo {device.hostname}" if device else "el dispositivo afectado"
        
        description = f"Esta recomendación se genera en respuesta a la alerta '{alert.title}' "
        description += f"detectada en {device_info}. "
        
        if alert.severity == AlertSeverity.CRITICAL:
            description += "⚠️ ACCIÓN INMEDIATA REQUERIDA. "
        elif alert.severity == AlertSeverity.HIGH:
            description += "Se requiere atención prioritaria. "
        
        if alert.vulnerability_id:
            vuln = alert.vulnerability
            if vuln:
                description += f"Está relacionada con la vulnerabilidad {vuln.cve_id}. "
        
        description += "Siga los pasos de acción detallados para mitigar la amenaza de manera efectiva."
        
        return description
    
    def generate_vulnerability_recommendation(
        self,
        vulnerability_id: int,
        device_id: int
    ) -> Recommendation:
        """
        Genera recomendación específica para una vulnerabilidad.
        Primero crea una alerta asociada a la vulnerabilidad, luego genera la recomendación.
        
        Args:
            vulnerability_id: ID de la vulnerabilidad
            device_id: ID del dispositivo afectado
        
        Returns:
            Recomendación creada
        """
        try:
            vuln = self.db.query(Vulnerability).filter(
                Vulnerability.id == vulnerability_id
            ).first()
            
            if not vuln:
                raise ValueError(f"Vulnerabilidad {vulnerability_id} no encontrada")
            
            device = self.db.query(Device).filter(Device.id == device_id).first()
            if not device:
                raise ValueError(f"Dispositivo {device_id} no encontrado")
            
            # Crear alerta asociada a la vulnerabilidad si no existe una reciente
            from app.models.alert import Alert
            
            # Buscar alerta existente para esta vulnerabilidad en las últimas 24 horas
            from datetime import datetime, timedelta
            from app.models.alert import AlertStatus
            recent_alert = self.db.query(Alert).filter(
                and_(
                    Alert.device_id == device_id,
                    Alert.vulnerability_id == vulnerability_id,
                    Alert.created_at >= datetime.utcnow() - timedelta(days=1),
                    Alert.status.in_([AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED])
                )
            ).first()
            
            if not recent_alert:
                # Crear nueva alerta para la vulnerabilidad
                severity_map = {
                    'critical': AlertSeverity.CRITICAL,
                    'high': AlertSeverity.HIGH,
                    'medium': AlertSeverity.MEDIUM,
                    'low': AlertSeverity.LOW
                }
                
                alert = Alert(
                    alert_type=AlertType.VULNERABILITY_FOUND,
                    severity=severity_map.get(vuln.severity.lower(), AlertSeverity.MEDIUM),
                    title=f'Vulnerabilidad {vuln.cve_id} detectada',
                    description=vuln.description[:500] if vuln.description else f'Vulnerabilidad {vuln.cve_id}',
                    device_id=device_id,
                    vulnerability_id=vulnerability_id,
                    status=AlertStatus.ACTIVE,
                    priority=int(vuln.cvss_score * 10),  # Prioridad basada en CVSS
                    alert_metadata={'source': 'vulnerability_scan', 'cvss_score': vuln.cvss_score}
                )
                self.db.add(alert)
                self.db.flush()  # Para obtener el ID sin hacer commit
                self.logger.info(f"Alerta creada para vulnerabilidad {vuln.cve_id}: ID={alert.id}")
            else:
                alert = recent_alert
                self.logger.info(f"Usando alerta existente para vulnerabilidad {vuln.cve_id}: ID={alert.id}")
            
            # Determinar prioridad basada en CVSS
            if vuln.cvss_score >= 9.0:
                priority = 1
            elif vuln.cvss_score >= 7.0:
                priority = 2
            elif vuln.cvss_score >= 4.0:
                priority = 3
            else:
                priority = 4
            
            # Generar acciones específicas
            # Obtener URL de NVD desde references si existe
            nvd_url = f'https://nvd.nist.gov/vuln/detail/{vuln.cve_id}'
            if vuln.references and len(vuln.references) > 0:
                for ref in vuln.references:
                    if isinstance(ref, dict) and 'url' in ref:
                        nvd_url = ref['url']
                        break
            
            actions = [
                {
                    'step': 1,
                    'action': f'Revisar CVE {vuln.cve_id}',
                    'details': f'Consultar detalles completos en {nvd_url}'
                },
                {
                    'step': 2,
                    'action': 'Verificar si existe parche disponible',
                    'details': f'Buscar actualización para {device.manufacturer} {device.model}'
                },
                {
                    'step': 3,
                    'action': 'Evaluar impacto de la actualización',
                    'details': 'Revisar notas de versión y compatibilidad'
                },
                {
                    'step': 4,
                    'action': 'Aplicar parche o implementar mitigación',
                    'details': 'Actualizar firmware o aplicar workaround temporal'
                },
                {
                    'step': 5,
                    'action': 'Verificar que la vulnerabilidad fue corregida',
                    'details': 'Realizar escaneo de seguridad post-actualización'
                }
            ]
            
            # Agregar referencias específicas de la vulnerabilidad
            references = self.REFERENCE_LIBRARY.get('patch_management', []).copy()
            references.insert(0, {
                'title': f'CVE {vuln.cve_id} Details',
                'url': nvd_url,
                'type': 'cve'
            })
            
            # Agregar referencias adicionales del CVE si existen
            if vuln.references:
                for ref in vuln.references[:3]:  # Máximo 3 referencias adicionales
                    if isinstance(ref, dict) and 'url' in ref:
                        references.append({
                            'title': ref.get('source', 'Additional Reference'),
                            'url': ref['url'],
                            'type': 'reference'
                        })
            
            description = (
                f"Vulnerabilidad {vuln.cve_id} detectada en {device.hostname}. "
                f"CVSS Score: {vuln.cvss_score}/10.0. "
                f"{vuln.description[:200]}..." if len(vuln.description) > 200 else vuln.description
            )
            
            recommendation = Recommendation(
                alert_id=alert.id,  # Alerta creada o existente para la vulnerabilidad
                device_id=device_id,
                vulnerability_id=vulnerability_id,
                recommendation_type='vulnerability_remediation',
                priority=priority,
                title=f'Remediar vulnerabilidad {vuln.cve_id}',
                description=description,
                action_items=actions,
                references=references,
                status='pending',
                created_at=datetime.utcnow()
            )
            
            self.db.add(recommendation)
            # flush, no commit: se persiste en la transacción del dueño de la
            # sesión (request o tarea programada), junto con su alerta
            self.db.flush()
            self.db.refresh(recommendation)
            
            self.logger.info(
                f"Recomendación de vulnerabilidad creada: ID={recommendation.id}, "
                f"CVE={vuln.cve_id}"
            )
            
            return recommendation
            
        except Exception as e:
            # Sin rollback: lo maneja el dueño de la sesión (get_db / tarea).
            self.logger.error(f"Error generando recomendación de vulnerabilidad: {e}")
            raise
    
    def get_recommendations(
        self,
        device_id: Optional[int] = None,
        status: Optional[str] = None,
        priority: Optional[int] = None,
        recommendation_type: Optional[str] = None,
        limit: int = 100
    ) -> List[Recommendation]:
        """
        Obtiene recomendaciones con filtros opcionales.
        
        Args:
            device_id: Filtrar por dispositivo
            status: Filtrar por estado
            priority: Filtrar por prioridad
            recommendation_type: Filtrar por tipo
            limit: Número máximo de resultados
        
        Returns:
            Lista de recomendaciones
        """
        query = self.db.query(Recommendation)
        
        if device_id:
            query = query.filter(Recommendation.device_id == device_id)
        
        if status:
            query = query.filter(Recommendation.status == status)
        
        if priority:
            query = query.filter(Recommendation.priority == priority)
        
        if recommendation_type:
            query = query.filter(Recommendation.recommendation_type == recommendation_type)
        
        # Ordenar por prioridad y fecha
        query = query.order_by(
            Recommendation.priority.asc(),
            Recommendation.created_at.desc()
        )
        
        return query.limit(limit).all()
    
    def get_pending_recommendations(
        self,
        device_id: Optional[int] = None,
        max_priority: int = 5,
        limit: int = 100
    ) -> List[Recommendation]:
        """
        Obtiene recomendaciones pendientes.
        
        Args:
            device_id: Filtrar por dispositivo
            max_priority: Prioridad máxima a incluir (1-5)
            limit: Número máximo de resultados
        
        Returns:
            Lista de recomendaciones pendientes
        """
        query = self.db.query(Recommendation).filter(
            and_(
                Recommendation.status == 'pending',
                Recommendation.priority <= max_priority
            )
        )
        
        if device_id:
            query = query.filter(Recommendation.device_id == device_id)
        
        return query.order_by(Recommendation.priority.asc()).limit(limit).all()
    
    def update_recommendation_status(
        self,
        recommendation_id: int,
        new_status: str,
        applied: bool = False
    ) -> Optional[Recommendation]:
        """
        Actualiza el estado de una recomendación.
        
        Args:
            recommendation_id: ID de la recomendación
            new_status: Nuevo estado (pending, in_progress, completed, dismissed)
            applied: Si fue aplicada
        
        Returns:
            Recomendación actualizada o None
        """
        try:
            recommendation = self.db.query(Recommendation).filter(
                Recommendation.id == recommendation_id
            ).first()
            
            if not recommendation:
                return None
            
            old_status = recommendation.status
            recommendation.status = new_status
            recommendation.applied = applied
            
            if applied and not recommendation.applied_at:
                recommendation.applied_at = datetime.utcnow()
            
            self.db.commit()
            self.db.refresh(recommendation)
            
            self.logger.info(
                f"Recomendación {recommendation_id} actualizada: "
                f"{old_status} -> {new_status}, aplicada={applied}"
            )
            
            return recommendation
            
        except Exception as e:
            self.logger.error(f"Error actualizando recomendación: {e}")
            self.db.rollback()
            raise
    
    def get_recommendation_statistics(
        self,
        device_id: Optional[int] = None,
        days: int = 30
    ) -> Dict[str, Any]:
        """
        Genera estadísticas de recomendaciones.
        
        Args:
            device_id: Filtrar por dispositivo
            days: Número de días para estadísticas
        
        Returns:
            Diccionario con estadísticas
        """
        time_threshold = datetime.utcnow() - timedelta(days=days)
        
        query = self.db.query(Recommendation).filter(
            Recommendation.created_at >= time_threshold
        )
        
        if device_id:
            query = query.filter(Recommendation.device_id == device_id)
        
        total = query.count()
        
        # Por estado
        by_status = {}
        for status in ['pending', 'in_progress', 'completed', 'dismissed']:
            count = query.filter(Recommendation.status == status).count()
            by_status[status] = count
        
        # Por prioridad
        by_priority = {}
        for priority in range(1, 6):
            count = query.filter(Recommendation.priority == priority).count()
            by_priority[priority] = count
        
        # Por tipo
        type_counts = self.db.query(
            Recommendation.recommendation_type,
            func.count(Recommendation.id).label('count')
        ).filter(
            Recommendation.created_at >= time_threshold
        )
        
        if device_id:
            type_counts = type_counts.filter(Recommendation.device_id == device_id)
        
        type_counts = type_counts.group_by(Recommendation.recommendation_type).all()
        by_type = {t.recommendation_type: t.count for t in type_counts}
        
        # Tasa de aplicación
        applied_count = query.filter(Recommendation.applied == True).count()
        application_rate = (applied_count / total * 100) if total > 0 else 0
        
        # Tiempo promedio de aplicación
        applied_recs = query.filter(
            and_(
                Recommendation.applied == True,
                Recommendation.applied_at.isnot(None)
            )
        ).all()
        
        if applied_recs:
            application_times = [
                (rec.applied_at - rec.created_at).total_seconds() / 3600
                for rec in applied_recs
            ]
            avg_application_hours = sum(application_times) / len(application_times)
        else:
            avg_application_hours = 0
        
        return {
            'period_days': days,
            'total_recommendations': total,
            'by_status': by_status,
            'by_priority': by_priority,
            'by_type': by_type,
            'application_rate': round(application_rate, 2),
            'avg_application_hours': round(avg_application_hours, 2),
            'pending_high_priority': query.filter(
                and_(
                    Recommendation.status == 'pending',
                    Recommendation.priority <= 2
                )
            ).count()
        }
    
    def get_recommendation_by_id(self, recommendation_id: int) -> Optional[Recommendation]:
        """
        Obtiene una recomendación por su ID.

        Args:
            recommendation_id: ID de la recomendación

        Returns:
            Recomendación o None
        """
        return self.db.query(Recommendation).filter(
            Recommendation.id == recommendation_id
        ).first()

    def generate_recommendations_from_alert(
        self,
        alert_id: int
    ) -> List[Recommendation]:
        """
        Genera recomendaciones a partir de una alerta.
        Wrapper que retorna una lista para consistencia con la API.

        Args:
            alert_id: ID de la alerta

        Returns:
            Lista con la(s) recomendación(es) generada(s)
        """
        recommendation = self.generate_recommendation_for_alert(alert_id)
        return [recommendation]

    def get_recommendations_by_type(
        self,
        recommendation_type: str,
        limit: int = 100
    ) -> List[Recommendation]:
        """
        Obtiene recomendaciones filtradas por tipo.

        Args:
            recommendation_type: Tipo de recomendación
            limit: Máximo de resultados

        Returns:
            Lista de recomendaciones
        """
        return self.db.query(Recommendation).filter(
            Recommendation.recommendation_type == recommendation_type
        ).order_by(
            Recommendation.priority.asc(),
            Recommendation.created_at.desc()
        ).limit(limit).all()

    def get_top_recommendations(
        self,
        limit: int = 10
    ) -> List[Dict[str, Any]]:
        """
        Obtiene las recomendaciones más prioritarias pendientes.
        
        Args:
            limit: Número máximo de recomendaciones
        
        Returns:
            Lista de recomendaciones con información adicional
        """
        recommendations = self.db.query(Recommendation).filter(
            Recommendation.status == 'pending'
        ).order_by(
            Recommendation.priority.asc(),
            Recommendation.created_at.asc()
        ).limit(limit).all()
        
        result = []
        for rec in recommendations:
            device = rec.device
            alert = rec.alert
            
            rec_dict = rec.to_dict()
            rec_dict['device_name'] = device.hostname if device else None
            rec_dict['alert_title'] = alert.title if alert else None
            rec_dict['age_hours'] = (
                datetime.utcnow() - rec.created_at
            ).total_seconds() / 3600
            
            result.append(rec_dict)
        
        return result